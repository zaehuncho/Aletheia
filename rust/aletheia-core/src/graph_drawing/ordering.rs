use super::{Diagnostic, acyclic::Dag};
use crate::cancellation::{Cancellation, Cancelled};
use std::ops::Range;

#[derive(Clone, Copy)]
pub(super) struct Segment {
    pub(super) from: usize,
    pub(super) to: usize,
}

pub(super) struct ProperGraph {
    pub(super) layers: Vec<Vec<usize>>,
    pub(super) rank: Vec<usize>,
    pub(super) position: Vec<usize>,
    pub(super) segments: Vec<Segment>,
    pub(super) tracks: Vec<Range<usize>>,
    pub(super) incoming: Vec<Vec<usize>>,
    pub(super) outgoing: Vec<Vec<usize>>,
    pub(super) real_count: usize,
}

impl ProperGraph {
    pub(super) fn new(
        dag: &Dag,
        ranks: Vec<usize>,
        max_virtual: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Diagnostic> {
        let mut virtual_count = 0;
        for arc in dag.arcs.iter().filter(|arc| arc.from != arc.to) {
            cancel.check()?;
            let Some(extra) = ranks[arc.to].checked_sub(ranks[arc.from] + 1) else {
                return Err(Diagnostic::new(
                    "layout.invalid.ranking",
                    "An edge could not be assigned increasing ranks.",
                ));
            };
            virtual_count += extra;
            if virtual_count > max_virtual {
                return Err(Diagnostic::new(
                    "layout.budget.virtual_nodes",
                    "Long-edge subdivision exceeded its limit.",
                ));
            }
        }
        let real_count = ranks.len();
        let mut layers = vec![Vec::new(); ranks.iter().max().map_or(0, |&rank| rank + 1)];
        for (node, &rank) in ranks.iter().enumerate() {
            layers[rank].push(node);
        }
        let mut graph = Self {
            layers,
            rank: ranks,
            position: vec![0; real_count + virtual_count],
            segments: Vec::with_capacity(dag.arcs.len() + virtual_count),
            tracks: Vec::with_capacity(dag.arcs.len()),
            incoming: vec![Vec::new(); real_count],
            outgoing: vec![Vec::new(); real_count],
            real_count,
        };
        for arc in &dag.arcs {
            cancel.check()?;
            let start = graph.segments.len();
            if arc.from != arc.to {
                let mut prior = arc.from;
                for rank in graph.rank[arc.from] + 1..graph.rank[arc.to] {
                    cancel.check()?;
                    let virtual_node = graph.rank.len();
                    graph.rank.push(rank);
                    graph.layers[rank].push(virtual_node);
                    graph.incoming.push(Vec::new());
                    graph.outgoing.push(Vec::new());
                    graph.segment(prior, virtual_node);
                    prior = virtual_node;
                }
                graph.segment(prior, arc.to);
            }
            graph.tracks.push(start..graph.segments.len());
        }
        graph.refresh_positions();
        Ok(graph)
    }

    fn segment(&mut self, from: usize, to: usize) {
        let id = self.segments.len();
        self.segments.push(Segment { from, to });
        self.outgoing[from].push(id);
        self.incoming[to].push(id);
    }

    fn refresh_positions(&mut self) {
        for layer in &self.layers {
            for (position, &node) in layer.iter().enumerate() {
                self.position[node] = position;
            }
        }
    }
}

pub(super) fn reduce_crossings(
    graph: &mut ProperGraph,
    sweeps: usize,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    if sweeps == 0 || graph.layers.len() < 2 {
        return cancel.check();
    }
    let mut best_crossings = crossing_count(graph, cancel)?;
    if best_crossings == 0 {
        return Ok(());
    }
    let mut best = graph.layers.clone();
    let mut barycenters = vec![(0_u64, 1_u64); graph.rank.len()];
    for sweep in 0..sweeps {
        let down = sweep.is_multiple_of(2);
        for step in 1..graph.layers.len() {
            cancel.check()?;
            let rank = if down {
                step
            } else {
                graph.layers.len() - 1 - step
            };
            let layer = &mut graph.layers[rank];
            for &node in layer.iter() {
                let adjacent = if down {
                    &graph.incoming[node]
                } else {
                    &graph.outgoing[node]
                };
                barycenters[node] = if adjacent.is_empty() {
                    (graph.position[node] as u64, 1)
                } else {
                    let sum = adjacent
                        .iter()
                        .map(|&index| {
                            let segment = graph.segments[index];
                            graph.position[if down { segment.from } else { segment.to }] as u64
                        })
                        .sum();
                    (sum, adjacent.len() as u64)
                };
            }
            layer.sort_unstable_by(|&a, &b| {
                let (a_sum, a_count) = barycenters[a];
                let (b_sum, b_count) = barycenters[b];
                (a_sum * b_count)
                    .cmp(&(b_sum * a_count))
                    .then_with(|| graph.position[a].cmp(&graph.position[b]))
            });
            for (position, &node) in layer.iter().enumerate() {
                graph.position[node] = position;
            }
        }
        let crossings = crossing_count(graph, cancel)?;
        if crossings < best_crossings {
            best_crossings = crossings;
            best.clone_from(&graph.layers);
            if best_crossings == 0 {
                break;
            }
        }
    }
    graph.layers = best;
    graph.refresh_positions();
    Ok(())
}

fn crossing_count(graph: &ProperGraph, cancel: Cancellation<'_>) -> Result<u64, Cancelled> {
    let mut count = 0;
    let mut tree = Vec::new();
    for layers in graph.layers.windows(2) {
        cancel.check()?;
        tree.resize(layers[1].len() + 1, 0_u64);
        tree.fill(0);
        let mut seen = 0;
        for &node in &layers[0] {
            let target = |segment: usize| graph.position[graph.segments[segment].to] + 1;
            // Edges sharing a source or destination do not cross each other.
            for &segment in &graph.outgoing[node] {
                let mut index = target(segment);
                let mut through = 0;
                while index > 0 {
                    through += tree[index];
                    index &= index - 1;
                }
                count += seen - through;
            }
            for &segment in &graph.outgoing[node] {
                let mut index = target(segment);
                while index < tree.len() {
                    tree[index] += 1;
                    index += index.isolate_lowest_one();
                }
                seen += 1;
            }
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_drawing::acyclic;

    #[test]
    fn barycenters_remove_crossings_without_counting_parallel_edges_as_crossings() {
        let dag = acyclic::orient(4, &[[0, 3], [0, 3], [1, 2]], Cancellation::NEVER).unwrap();
        let mut proper = ProperGraph::new(&dag, vec![0, 0, 1, 1], 0, Cancellation::NEVER).unwrap();
        assert_eq!(crossing_count(&proper, Cancellation::NEVER).unwrap(), 2);
        reduce_crossings(&mut proper, 24, Cancellation::NEVER).unwrap();
        assert_eq!(crossing_count(&proper, Cancellation::NEVER).unwrap(), 0);
    }
}
