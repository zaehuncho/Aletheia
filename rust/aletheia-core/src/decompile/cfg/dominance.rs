use super::{Budget, Error};
use std::ops::Range;

#[derive(Debug)]
pub(crate) struct Dominance {
    parents: Vec<Option<usize>>,
    intervals: Vec<Range<usize>>,
}

impl Dominance {
    pub(crate) fn immediate(&self, at: usize) -> Option<usize> {
        self.parents
            .get(at)
            .copied()
            .flatten()
            .filter(|&parent| parent != at)
    }

    pub(crate) fn contains(&self, at: usize) -> bool {
        self.parents.get(at).is_some_and(Option::is_some)
    }

    pub(crate) fn dominates(&self, dominator: usize, at: usize) -> bool {
        self.contains(at)
            && self
                .intervals
                .get(dominator)
                .is_some_and(|span| span.contains(&self.intervals[at].start))
    }

    pub(super) fn compute<'g>(
        count: usize,
        entry: usize,
        outgoing: impl Fn(usize) -> &'g [usize],
        incoming: impl Fn(usize) -> &'g [usize],
        budget: &mut Budget<'_>,
    ) -> Result<Self, Error> {
        budget.take(count)?;
        let order = reverse_postorder(count, entry, outgoing, budget)?;
        let mut rank = vec![0; count];
        for (position, &at) in order.iter().enumerate() {
            rank[at] = position;
        }
        // Cooper–Harvey–Kennedy. The entry's self-link is private to the
        // intersection algorithm. An unseen predecessor has no known parent.
        let mut parents = vec![None; count];
        parents[entry] = Some(entry);
        loop {
            let mut changed = false;
            for &at in &order[1..] {
                let predecessors = incoming(at);
                budget.take(predecessors.len().saturating_add(1))?;
                let mut known = predecessors
                    .iter()
                    .copied()
                    .filter(|&from| parents[from].is_some());
                let Some(mut common) = known.next() else {
                    continue;
                };
                for pred in known {
                    common = intersect(&parents, &rank, pred, common, budget)?;
                }
                changed |= parents[at] != Some(common);
                parents[at] = Some(common);
            }
            if !changed {
                break;
            }
        }
        let intervals = index_tree(entry, &parents, budget)?;
        Ok(Self { parents, intervals })
    }
}

pub(super) fn reverse_postorder<'g>(
    count: usize,
    entry: usize,
    outgoing: impl Fn(usize) -> &'g [usize],
    budget: &mut Budget<'_>,
) -> Result<Vec<usize>, Error> {
    let mut seen = vec![false; count];
    let mut stack = vec![(entry, outgoing(entry).iter())];
    let mut order = Vec::new();
    seen[entry] = true;
    while let Some((at, edges)) = stack.last_mut() {
        budget.take(1)?;
        if let Some(&next) = edges.next() {
            if !std::mem::replace(&mut seen[next], true) {
                stack.push((next, outgoing(next).iter()));
            }
        } else {
            order.push(*at);
            stack.pop();
        }
    }
    order.reverse();
    Ok(order)
}

fn intersect(
    parents: &[Option<usize>],
    rank: &[usize],
    mut left: usize,
    mut right: usize,
    budget: &mut Budget<'_>,
) -> Result<usize, Error> {
    while left != right {
        budget.take(1)?;
        if rank[left] > rank[right] {
            left = parents[left].expect("only defined dominators are intersected");
        } else {
            right = parents[right].expect("only defined dominators are intersected");
        }
    }
    Ok(left)
}

fn index_tree(
    entry: usize,
    parents: &[Option<usize>],
    budget: &mut Budget<'_>,
) -> Result<Vec<Range<usize>>, Error> {
    budget.take(parents.len())?;
    let mut children = vec![Vec::new(); parents.len()];
    for (at, parent) in parents.iter().enumerate() {
        if let Some(parent) = parent.filter(|_| at != entry) {
            children[parent].push(at);
        }
    }
    let mut intervals = vec![0..0; parents.len()];
    let mut stack = vec![(entry, children[entry].iter())];
    let mut next_visit = 1;
    while let Some((at, edges)) = stack.last_mut() {
        budget.take(1)?;
        if let Some(&child) = edges.next() {
            intervals[child].start = next_visit;
            next_visit += 1;
            stack.push((child, children[child].iter()));
        } else {
            intervals[*at].end = next_visit;
            stack.pop();
        }
    }
    Ok(intervals)
}
