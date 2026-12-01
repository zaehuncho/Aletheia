use super::{Components, acyclic::Dag};
use crate::cancellation::{Cancellation, Cancelled};

const MAX_TIGHT_MERGES: usize = 64;

pub(super) fn ranks(
    dag: &Dag,
    pivots: usize,
    cancel: Cancellation<'_>,
) -> Result<Vec<usize>, Cancelled> {
    let count = dag.order.len();
    let mut rank = vec![0_i64; count];
    for &node in &dag.order {
        cancel.check()?;
        for &index in &dag.outgoing[node] {
            let to = dag.arcs[index].to;
            rank[to] = rank[to].max(rank[node] + 1);
        }
    }
    if pivots != 0 {
        let longest_path = rank.clone();
        refine(dag, &mut rank, pivots, cancel)?;
        let cost = |rank: &[i64]| {
            dag.arcs
                .iter()
                .map(|arc| rank[arc.to] - rank[arc.from])
                .sum::<i64>()
        };
        if cost(&rank) > cost(&longest_path) {
            rank = longest_path;
        }
    }

    // Normalize disconnected components before removing globally empty ranks.
    let mut weak = Components::new(count);
    for arc in &dag.arcs {
        weak.merge(arc.from, arc.to);
    }
    let mut minima = vec![i64::MAX; count];
    for (node, &value) in rank.iter().enumerate() {
        let root = weak.root(node);
        minima[root] = minima[root].min(value);
    }
    for (node, value) in rank.iter_mut().enumerate() {
        *value -= minima[weak.root(node)];
    }
    let mut levels = rank.clone();
    levels.sort_unstable();
    levels.dedup();
    Ok(rank
        .into_iter()
        .map(|value| levels.partition_point(|&level| level < value))
        .collect())
}

fn refine(
    dag: &Dag,
    rank: &mut [i64],
    limit: usize,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut tree = feasible_forest(dag, rank, cancel)?;
    let mut balance = vec![0_i64; rank.len()];
    for arc in &dag.arcs {
        balance[arc.from] -= 1;
        balance[arc.to] += 1;
    }

    // Each network-simplex pivot removes a tight tree edge with negative
    // cut cost and substitutes the edge that first blocks movement of the cut.
    for _ in 0..limit {
        cancel.check()?;
        let forest = ForestOrder::new(dag, &tree, &balance);
        let Some(cut) = forest.leaving_cut(dag) else {
            break;
        };
        let contains = |node| cut.subtree.contains(&forest.position[node]);
        let Some((entering, slack)) = dag
            .arcs
            .iter()
            .enumerate()
            .filter_map(|(index, arc)| {
                let (from, to) = (contains(arc.from), contains(arc.to));
                let blocks = if cut.direction > 0 {
                    from && !to
                } else {
                    !from && to
                };
                blocks.then(|| (index, rank[arc.to] - rank[arc.from] - 1))
            })
            .min_by_key(|&(index, slack)| (slack, index))
        else {
            break;
        };
        for &node in &forest.nodes[cut.subtree] {
            rank[node] += cut.direction * slack;
        }
        tree[cut.leaving] = false;
        tree[entering] = true;
    }
    Ok(())
}

fn feasible_forest(
    dag: &Dag,
    rank: &mut [i64],
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    let mut components = Components::new(rank.len());
    let mut tree = vec![false; dag.arcs.len()];
    for attempt in 0..=MAX_TIGHT_MERGES {
        cancel.check()?;
        for (index, arc) in dag.arcs.iter().enumerate() {
            if rank[arc.to] == rank[arc.from] + 1 && components.merge(arc.from, arc.to) {
                tree[index] = true;
            }
        }
        if attempt == MAX_TIGHT_MERGES {
            break;
        }
        let join = dag
            .arcs
            .iter()
            .enumerate()
            .filter_map(|(index, arc)| {
                let from = components.root(arc.from);
                let to = components.root(arc.to);
                (from != to).then(|| (rank[arc.to] - rank[arc.from] - 1, index, from))
            })
            .min();
        let Some((slack, _, root)) = join else {
            break;
        };
        // Minimum crossing slack permits shifting this whole component
        // without invalidating any edge constraint.
        for (node, value) in rank.iter_mut().enumerate() {
            if components.root(node) == root {
                *value += slack;
            }
        }
    }
    Ok(tree)
}

struct ForestOrder {
    nodes: Vec<usize>,
    position: Vec<usize>,
    size: Vec<usize>,
    balance: Vec<i64>,
    parent: Vec<Option<(usize, usize)>>,
}

struct Cut {
    leaving: usize,
    direction: i64,
    subtree: std::ops::Range<usize>,
}

impl ForestOrder {
    fn new(dag: &Dag, tree: &[bool], balance: &[i64]) -> Self {
        let mut neighbors = vec![Vec::new(); balance.len()];
        for (index, arc) in dag
            .arcs
            .iter()
            .enumerate()
            .filter(|(index, _)| tree[*index])
        {
            neighbors[arc.from].push((arc.to, index));
            neighbors[arc.to].push((arc.from, index));
        }
        let mut nodes = Vec::with_capacity(balance.len());
        let mut position = vec![usize::MAX; balance.len()];
        let mut parent = vec![None; balance.len()];
        let mut todo = Vec::new();
        for root in 0..balance.len() {
            if position[root] != usize::MAX {
                continue;
            }
            todo.push((root, None));
            while let Some((node, via)) = todo.pop() {
                position[node] = nodes.len();
                nodes.push(node);
                parent[node] = via;
                for &(next, edge) in neighbors[node].iter().rev() {
                    if via.is_none_or(|(previous, _)| next != previous) {
                        todo.push((next, Some((node, edge))));
                    }
                }
            }
        }
        let mut size = vec![1; balance.len()];
        let mut balance = balance.to_vec();
        for &node in nodes.iter().rev() {
            if let Some((previous, _)) = parent[node] {
                size[previous] += size[node];
                balance[previous] += balance[node];
            }
        }
        Self {
            nodes,
            position,
            size,
            balance,
            parent,
        }
    }

    fn leaving_cut(&self, dag: &Dag) -> Option<Cut> {
        self.parent
            .iter()
            .enumerate()
            .filter_map(|(child, parent)| {
                let (_, leaving) = (*parent)?;
                let direction = if dag.arcs[leaving].to == child { 1 } else { -1 };
                let cost = direction * self.balance[child];
                (cost < 0).then_some((cost, leaving, child, direction))
            })
            .min()
            .map(|(_, leaving, child, direction)| {
                let start = self.position[child];
                Cut {
                    leaving,
                    direction,
                    subtree: start..start + self.size[child],
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_drawing::acyclic;

    #[test]
    fn simplex_pivots_improve_a_feasible_longest_path_ranking() {
        let edges = [
            [0, 1],
            [0, 6],
            [1, 2],
            [2, 3],
            [3, 4],
            [3, 5],
            [6, 4],
            [6, 5],
        ];
        let dag = acyclic::orient(7, &edges, Cancellation::NEVER).unwrap();
        let initial = ranks(&dag, 0, Cancellation::NEVER).unwrap();
        let refined = ranks(&dag, 32, Cancellation::NEVER).unwrap();
        let cost = |rank: &[usize]| {
            edges
                .iter()
                .map(|&[a, b]| {
                    assert!(rank[a] < rank[b]);
                    rank[b] - rank[a]
                })
                .sum::<usize>()
        };
        assert_eq!(cost(&initial), 12);
        assert_eq!(cost(&refined), 10);
    }
}
