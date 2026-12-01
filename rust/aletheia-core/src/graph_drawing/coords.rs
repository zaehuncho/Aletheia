use super::{
    Components, Diagnostic, Node, PlacedNode, Point, RoutedEdge, acyclic::Dag,
    ordering::ProperGraph,
};
use crate::cancellation::{Cancellation, Cancelled};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, VecDeque},
};

const NODE_GAP: i64 = 32;
const RANK_GAP: i64 = 36;
const LOOP_OFFSET: i64 = 8;
const LOOP_STEP: i64 = 5;
const LANE_STEP: i64 = 4;

#[derive(Clone, Copy)]
struct Extent {
    left: i64,
    right: i64,
}

pub(super) fn place(
    nodes: &[Node],
    dag: &Dag,
    graph: &ProperGraph,
    cancel: Cancellation<'_>,
) -> Result<(Vec<PlacedNode>, Vec<RoutedEdge>), Diagnostic> {
    if nodes.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut loop_counts = vec![0; nodes.len()];
    for arc in &dag.arcs {
        if arc.from == arc.to {
            loop_counts[arc.from] += 1;
        }
    }
    let mut extents: Vec<_> = nodes
        .iter()
        .zip(&loop_counts)
        .map(|(node, &loops)| {
            let width = i64::from(node.w);
            Extent {
                left: width / 2,
                right: width - width / 2 + loop_clearance(loops),
            }
        })
        .collect();
    extents.resize(graph.rank.len(), Extent { left: 1, right: 1 });
    let x = horizontal(graph, &extents, cancel)?;
    let routing = Routing::new(graph, dag, nodes, &x, &loop_counts, cancel)?;
    let placed = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| PlacedNode {
            id: node.id,
            x: x[index] - extents[index].left,
            y: routing.top[graph.rank[index]],
            w: node.w,
            h: node.h,
        })
        .collect();
    let edges = routing.edges(graph, dag, nodes, &x, cancel)?;
    Ok((placed, edges))
}

fn loop_clearance(count: i64) -> i64 {
    if count == 0 {
        0
    } else {
        LOOP_OFFSET + count * LOOP_STEP
    }
}

fn horizontal(
    graph: &ProperGraph,
    extents: &[Extent],
    cancel: Cancellation<'_>,
) -> Result<Vec<i64>, Diagnostic> {
    let blocked = alignment_conflicts(graph, cancel)?;
    let mut variants = Vec::with_capacity(4);
    for down in [true, false] {
        for right in [false, true] {
            let blocks = align(graph, &blocked, down, right, cancel)?;
            let packed = compact(graph, extents, &blocks, right, cancel)?.ok_or_else(|| {
                Diagnostic::new(
                    "layout.invalid.alignment",
                    "Aligned blocks have cyclic separation constraints.",
                )
            })?;
            variants.push((packed, right));
        }
    }

    // Brandes–Köpf balances the four alignments using the narrower drawing
    // as reference. All four place each pair of neighbors far enough apart.
    let width = variants
        .iter()
        .map(|(layout, _)| layout.width)
        .min()
        .unwrap_or(0);
    let mut balanced: Vec<_> = (0..extents.len())
        .map(|node| {
            let mut candidates = [0; 4];
            for (index, (layout, right)) in variants.iter().enumerate() {
                candidates[index] = layout.x[node] + if *right { width - layout.width } else { 0 };
            }
            candidates.sort_unstable();
            (candidates[1] + candidates[2]).div_euclid(2)
        })
        .collect();
    let origin = balanced
        .iter()
        .zip(extents)
        .map(|(&x, extent)| x - extent.left)
        .min()
        .unwrap_or(0);
    for x in &mut balanced {
        *x -= origin;
    }
    Ok(balanced)
}

/// Protect a maximal noncrossing sequence of virtual-to-virtual segments.
/// Ordinary segments crossing a protected segment cannot join an aligned block.
fn alignment_conflicts(
    graph: &ProperGraph,
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    let mut blocked = vec![false; graph.segments.len()];
    for layer in graph
        .layers
        .iter()
        .take(graph.layers.len().saturating_sub(1))
    {
        cancel.check()?;
        let inner: Vec<_> = layer
            .iter()
            .filter(|&&node| node >= graph.real_count)
            .filter_map(|&node| {
                let &index = graph.outgoing[node].first()?;
                let to = graph.segments[index].to;
                (to >= graph.real_count).then_some((
                    graph.position[node],
                    graph.position[to],
                    index,
                ))
            })
            .collect();
        if inner.is_empty() {
            continue;
        }
        let mut tails = Vec::<(usize, usize)>::new();
        let mut previous = vec![None; inner.len()];
        for (index, &(_, target, segment)) in inner.iter().enumerate() {
            blocked[segment] = true;
            let length = tails.partition_point(|&(end, _)| end < target);
            previous[index] = length.checked_sub(1).map(|before| tails[before].1);
            if length == tails.len() {
                tails.push((target, index));
            } else {
                tails[length] = (target, index);
            }
        }
        let mut protected = Vec::with_capacity(tails.len());
        let mut cursor = tails.last().map(|&(_, index)| index);
        while let Some(index) = cursor {
            let (from, to, segment) = inner[index];
            blocked[segment] = false;
            protected.push((from, to));
            cursor = previous[index];
        }
        protected.reverse();
        for (source, &node) in layer.iter().enumerate() {
            let after = protected.partition_point(|&(from, _)| from < source);
            let before = after.checked_sub(1).map(|index| protected[index].1);
            let later = protected
                .get(after)
                .filter(|&&(from, _)| from > source)
                .map(|&(_, to)| to);
            for &index in &graph.outgoing[node] {
                let target = graph.segments[index].to;
                if node < graph.real_count || target < graph.real_count {
                    let position = graph.position[target];
                    blocked[index] = before.is_some_and(|to| to > position)
                        || later.is_some_and(|to| to < position);
                }
            }
        }
    }
    Ok(blocked)
}

fn align(
    graph: &ProperGraph,
    blocked: &[bool],
    down: bool,
    right: bool,
    cancel: Cancellation<'_>,
) -> Result<Vec<usize>, Cancelled> {
    let mut blocks = Components::new(graph.rank.len());
    let mut adjacent = Vec::new();
    for step in 1..graph.layers.len() {
        cancel.check()?;
        let rank = if down {
            step
        } else {
            graph.layers.len() - 1 - step
        };
        let neighbor_rank = if down { rank - 1 } else { rank + 1 };
        let row = &graph.layers[rank];
        let neighbor_count = graph.layers[neighbor_rank].len();
        let mut last = None;
        for column in 0..row.len() {
            let node = row[if right {
                row.len() - 1 - column
            } else {
                column
            }];
            let segments = if down {
                &graph.incoming[node]
            } else {
                &graph.outgoing[node]
            };
            if segments.is_empty() {
                continue;
            }
            adjacent.clear();
            adjacent.extend(segments.iter().map(|&index| {
                let segment = graph.segments[index];
                let neighbor = if down { segment.from } else { segment.to };
                let position = graph.position[neighbor];
                let order = if right {
                    neighbor_count - 1 - position
                } else {
                    position
                };
                (order, neighbor, index)
            }));
            adjacent.sort_unstable();
            for &(position, neighbor, segment) in
                &adjacent[(adjacent.len() - 1) / 2..=adjacent.len() / 2]
            {
                if !blocked[segment] && last.is_none_or(|last| position > last) {
                    blocks.merge(node, neighbor);
                    last = Some(position);
                    break;
                }
            }
        }
    }
    Ok((0..graph.rank.len())
        .map(|node| blocks.root(node))
        .collect())
}

struct Packed {
    x: Vec<i64>,
    width: i64,
}

fn compact(
    graph: &ProperGraph,
    extents: &[Extent],
    blocks: &[usize],
    right: bool,
    cancel: Cancellation<'_>,
) -> Result<Option<Packed>, Cancelled> {
    let mut constraints = vec![Vec::new(); blocks.len()];
    let mut indegree = vec![0; blocks.len()];
    for layer in &graph.layers {
        cancel.check()?;
        for pair in layer.windows(2) {
            let (left, rightward) = (pair[0], pair[1]);
            let gap = extents[left].right + extents[rightward].left + NODE_GAP;
            let (before, after) = if right {
                (blocks[rightward], blocks[left])
            } else {
                (blocks[left], blocks[rightward])
            };
            constraints[before].push((after, gap));
            indegree[after] += 1;
        }
    }
    let mut ready = VecDeque::new();
    let mut roots = 0;
    for (node, &root) in blocks.iter().enumerate() {
        if root == node {
            roots += 1;
            if indegree[node] == 0 {
                ready.push_back(node);
            }
        }
    }
    let mut x = vec![0; blocks.len()];
    let mut processed = 0;
    // Solve the block separation inequalities by longest paths. This keeps
    // the variable-width spacing constraints explicit for both orientations.
    while let Some(node) = ready.pop_front() {
        cancel.check()?;
        processed += 1;
        for &(next, space) in &constraints[node] {
            x[next] = x[next].max(x[node] + space);
            indegree[next] -= 1;
            if indegree[next] == 0 {
                ready.push_back(next);
            }
        }
    }
    if processed != roots {
        return Ok(None);
    }
    let mut x: Vec<_> = blocks
        .iter()
        .map(|&root| if right { -x[root] } else { x[root] })
        .collect();
    let (mut left, mut right_edge) = (i64::MAX, i64::MIN);
    for (&center, extent) in x.iter().zip(extents) {
        left = left.min(center - extent.left);
        right_edge = right_edge.max(center + extent.right);
    }
    for center in &mut x {
        *center -= left;
    }
    Ok(Some(Packed {
        x,
        width: right_edge - left,
    }))
}

#[derive(Clone, Copy, Default)]
struct Channel {
    from: i64,
    to: i64,
    jog: Option<i64>,
    lane: i64,
}

struct Routing {
    top: Vec<i64>,
    heights: Vec<i64>,
    channels: Vec<Channel>,
}

impl Routing {
    fn new(
        graph: &ProperGraph,
        dag: &Dag,
        nodes: &[Node],
        x: &[i64],
        loops: &[i64],
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut channels = vec![Channel::default(); graph.segments.len()];
        let mut segments = Vec::new();
        for (node, &center) in x.iter().enumerate() {
            cancel.check()?;
            for outgoing in [true, false] {
                let adjacent = if outgoing {
                    &graph.outgoing[node]
                } else {
                    &graph.incoming[node]
                };
                segments.clear();
                segments.extend_from_slice(adjacent);
                segments.sort_unstable_by_key(|&segment| {
                    let arc = graph.segments[segment];
                    (
                        graph.position[if outgoing { arc.to } else { arc.from }],
                        segment,
                    )
                });
                for (index, &segment) in segments.iter().enumerate() {
                    let port = if let Some(real) = nodes.get(node) {
                        let width = i64::from(real.w);
                        center - width / 2
                            + (width * (index as i64 + 1)) / (segments.len() as i64 + 1)
                    } else {
                        center
                    };
                    if outgoing {
                        channels[segment].from = port;
                    } else {
                        channels[segment].to = port;
                    }
                }
            }
        }
        let mut parallel = BTreeMap::new();
        for (arc, track) in dag.arcs.iter().zip(&graph.tracks) {
            if track.len() == 1 {
                let ordinal = parallel.entry((arc.from, arc.to)).or_insert(0_i64);
                let channel = &mut channels[track.start];
                if *ordinal != 0 && channel.from == channel.to {
                    channel.jog = Some(channel.from + *ordinal * LANE_STEP);
                }
                *ordinal += 1;
            }
        }
        let mut intervals = vec![Vec::new(); graph.layers.len() - 1];
        for (index, channel) in channels.iter().enumerate() {
            let low = channel.from.min(channel.to);
            let high = channel.from.max(channel.to).max(channel.jog.unwrap_or(low));
            if low != high {
                intervals[graph.rank[graph.segments[index].from]].push((low, high, index));
            }
        }
        let mut lane_counts = Vec::with_capacity(intervals.len());
        for gap in &mut intervals {
            cancel.check()?;
            gap.sort_unstable();
            let mut active = BinaryHeap::new();
            let mut available = BinaryHeap::new();
            let mut used = 0;
            for &(from, to, index) in gap.iter() {
                while let Some(Reverse((end, lane))) = active.peek().copied() {
                    if end >= from {
                        break;
                    }
                    active.pop();
                    available.push(Reverse(lane));
                }
                let lane = available.pop().map_or_else(
                    || {
                        let lane = used;
                        used += 1;
                        lane
                    },
                    |Reverse(lane)| lane,
                );
                channels[index].lane = lane;
                active.push(Reverse((to, lane)));
            }
            lane_counts.push(used);
        }

        let mut top = Vec::with_capacity(graph.layers.len());
        let mut heights = Vec::with_capacity(graph.layers.len());
        let mut next_y = 0;
        for (rank, row) in graph.layers.iter().enumerate() {
            let loop_count = row
                .iter()
                .filter_map(|&index| loops.get(index).copied())
                .max()
                .unwrap_or(0);
            let height = row
                .iter()
                .filter_map(|&index| nodes.get(index).map(|node| i64::from(node.h)))
                .max()
                .unwrap_or(0);
            next_y += loop_clearance(loop_count);
            top.push(next_y);
            heights.push(height);
            next_y += height + RANK_GAP + lane_counts.get(rank).copied().unwrap_or(0) * LANE_STEP;
        }
        Ok(Self {
            top,
            heights,
            channels,
        })
    }

    fn edges(
        &self,
        graph: &ProperGraph,
        dag: &Dag,
        nodes: &[Node],
        x: &[i64],
        cancel: Cancellation<'_>,
    ) -> Result<Vec<RoutedEdge>, Cancelled> {
        let mut used_loops = vec![0; nodes.len()];
        let mut edges = Vec::with_capacity(dag.arcs.len());
        for (arc, track) in dag.arcs.iter().zip(&graph.tracks) {
            cancel.check()?;
            let mut points = Vec::new();
            if arc.from == arc.to {
                let index = arc.from;
                used_loops[index] += 1;
                let gap = loop_clearance(used_loops[index]);
                let node = nodes[index];
                let top = self.top[graph.rank[index]];
                let mid = top + i64::from(node.h) / 2;
                let right = x[index] + i64::from(node.w) - i64::from(node.w) / 2;
                points.extend([
                    Point { x: right, y: mid },
                    Point {
                        x: right + gap,
                        y: mid,
                    },
                    Point {
                        x: right + gap,
                        y: top - gap,
                    },
                    Point {
                        x: x[index],
                        y: top - gap,
                    },
                    Point {
                        x: x[index],
                        y: top,
                    },
                ]);
            } else {
                for index in track.clone() {
                    cancel.check()?;
                    let segment = graph.segments[index];
                    let channel = self.channels[index];
                    let rank = graph.rank[segment.from];
                    let from_y = self.top[rank]
                        + nodes
                            .get(segment.from)
                            .map_or(self.heights[rank] / 2, |node| i64::from(node.h));
                    let to_y = self.top[rank + 1]
                        + if segment.to < nodes.len() {
                            0
                        } else {
                            self.heights[rank + 1] / 2
                        };
                    add_point(
                        &mut points,
                        Point {
                            x: channel.from,
                            y: from_y,
                        },
                    );
                    if channel.from != channel.to || channel.jog.is_some() {
                        let y = self.top[rank]
                            + self.heights[rank]
                            + RANK_GAP / 2
                            + channel.lane * LANE_STEP;
                        add_point(&mut points, Point { x: channel.from, y });
                        if let Some(jog) = channel.jog {
                            add_point(&mut points, Point { x: jog, y });
                            add_point(&mut points, Point { x: jog, y: y + 2 });
                            add_point(
                                &mut points,
                                Point {
                                    x: channel.to,
                                    y: y + 2,
                                },
                            );
                        } else {
                            add_point(&mut points, Point { x: channel.to, y });
                        }
                    }
                    add_point(
                        &mut points,
                        Point {
                            x: channel.to,
                            y: to_y,
                        },
                    );
                }
                if arc.back {
                    points.reverse();
                }
            }
            let (from, to) = if arc.back {
                (arc.to, arc.from)
            } else {
                (arc.from, arc.to)
            };
            edges.push(RoutedEdge {
                from: nodes[from].id,
                to: nodes[to].id,
                points,
                back: arc.back,
            });
        }
        Ok(edges)
    }
}

fn add_point(points: &mut Vec<Point>, point: Point) {
    if let Some(&last) = points.last() {
        if last == point {
            return;
        }
        if let Some(&before) = points.get(points.len().wrapping_sub(2)) {
            let between = |a: i64, b: i64, c: i64| (a.min(c)..=a.max(c)).contains(&b);
            if (before.x == last.x && last.x == point.x && between(before.y, last.y, point.y))
                || (before.y == last.y && last.y == point.y && between(before.x, last.x, point.x))
            {
                points.pop();
            }
        }
    }
    points.push(point);
}
