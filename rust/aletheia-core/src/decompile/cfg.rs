//! Bounded control-flow analysis over dense block indices.

mod dominance;
mod scc;
#[cfg(test)]
mod tests;

use self::dominance::Dominance;
use self::scc::Components;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use std::ops::Range;

const MAX_WORK: usize = 500_000;
const MAX_BLOCKS: usize = 16_384;

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("Control-flow analysis exhausted its work budget.")]
    WorkLimit,
    #[error("Control flow exceeded the {limit}-block budget.")]
    BlockLimit { limit: usize },
    #[error("The entry does not identify a block.")]
    MissingEntry,
    #[error("The edge from block {from} to {target} has no target block.")]
    InvalidEdge { from: usize, target: usize },
}

pub(crate) struct Budget<'a> {
    pub(crate) max_blocks: usize,
    remaining: usize,
    cancel: Cancellation<'a>,
}

impl<'a> Budget<'a> {
    pub(crate) fn new(cancel: Cancellation<'a>) -> Self {
        Self::bounded(MAX_BLOCKS, MAX_WORK, cancel)
    }

    pub(crate) fn bounded(max_blocks: usize, work: usize, cancel: Cancellation<'a>) -> Self {
        Self {
            max_blocks,
            remaining: work,
            cancel,
        }
    }

    pub(super) fn take(&mut self, work: usize) -> Result<(), Error> {
        self.cancel.check()?;
        self.remaining = self.remaining.checked_sub(work).ok_or(Error::WorkLimit)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UnresolvedExit {
    UnknownEffectOrTarget,
    MissingTarget(u64),
}

#[derive(Debug, Clone)]
pub(crate) struct Block {
    pub(crate) successors: Vec<usize>,
    pub(crate) unresolved: Vec<UnresolvedExit>,
}

#[derive(Debug)]
pub(crate) struct BlockGraph {
    entry: usize,
    blocks: Vec<Block>,
    predecessors: Vec<Vec<usize>>,
}

#[derive(Debug)]
pub(crate) struct LayoutBlocks {
    pub(crate) graph: BlockGraph,
    /// For each block, the half-open span of instruction indices in the layout.
    pub(crate) instructions: Vec<Range<usize>>,
    pub(crate) overlapping: bool,
}

pub(super) fn instruction_components(
    layout: &Layout<'_>,
    budget: &mut Budget<'_>,
) -> Result<Vec<usize>, Error> {
    let count = layout.function.instructions.len();
    budget.take(count)?;
    let scope: Vec<_> = (0..count).collect();
    let mut ids = vec![0; count];
    for (id, members) in Components::new(count)
        .find(&scope, |at| layout.successors(at), budget)?
        .into_iter()
        .enumerate()
    {
        budget.take(members.len())?;
        for member in members {
            ids[member] = id;
        }
    }
    Ok(ids)
}

impl BlockGraph {
    pub(crate) fn new(
        entry: usize,
        mut blocks: Vec<Block>,
        budget: &mut Budget<'_>,
    ) -> Result<Self, Error> {
        budget.take(0)?;
        if blocks.len() > budget.max_blocks {
            return Err(Error::BlockLimit {
                limit: budget.max_blocks,
            });
        }
        if entry >= blocks.len() {
            return Err(Error::MissingEntry);
        }
        let mut predecessors = vec![Vec::new(); blocks.len()];
        for (from, block) in blocks.iter_mut().enumerate() {
            budget.take(block.successors.len().saturating_add(1))?;
            block.successors.sort_unstable();
            block.successors.dedup();
            for &target in &block.successors {
                let incoming = predecessors
                    .get_mut(target)
                    .ok_or(Error::InvalidEdge { from, target })?;
                incoming.push(from);
            }
        }
        Ok(Self {
            entry,
            blocks,
            predecessors,
        })
    }

    pub(crate) fn from_layout(
        layout: &Layout<'_>,
        budget: &mut Budget<'_>,
    ) -> Result<LayoutBlocks, Error> {
        budget.take(0)?;
        let entry = layout
            .index(layout.function.entry_va)
            .ok_or(Error::MissingEntry)?;
        let count = layout.function.instructions.len();
        budget.take(count)?;
        let mut instructions: Vec<Range<usize>> = Vec::new();
        let mut owner = Vec::with_capacity(count);
        for at in 0..count {
            budget.take(1)?;
            let leader = at == 0
                || at == entry
                || !layout.falls_through(at - 1)
                || layout.predecessors[at].as_slice() != [at - 1];
            if leader {
                if instructions.len() == budget.max_blocks {
                    return Err(Error::BlockLimit {
                        limit: budget.max_blocks,
                    });
                }
                instructions.push(at..at + 1);
            } else {
                instructions
                    .last_mut()
                    .expect("the first instruction starts a block")
                    .end = at + 1;
            }
            owner.push(instructions.len() - 1);
        }
        let mut blocks = Vec::with_capacity(instructions.len());
        for span in &instructions {
            let last = span.end - 1;
            let successors = layout.successors(last);
            budget.take(successors.len().saturating_add(1))?;
            let successors = successors.iter().map(|&at| owner[at]).collect();
            let exits = layout
                .function
                .successors(&layout.function.instructions[last]);
            let mut unresolved = Vec::new();
            if exits.unresolved {
                unresolved.push(UnresolvedExit::UnknownEffectOrTarget);
            }
            for target in exits.addresses() {
                budget.take(1)?;
                if layout.index(target).is_none() {
                    unresolved.push(UnresolvedExit::MissingTarget(target));
                }
            }
            unresolved.sort_unstable();
            unresolved.dedup();
            blocks.push(Block {
                successors,
                unresolved,
            });
        }
        Ok(LayoutBlocks {
            graph: Self::new(owner[entry], blocks, budget)?,
            instructions,
            overlapping: layout.overlapping,
        })
    }

    pub(crate) fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub(crate) fn successors(&self, at: usize) -> &[usize] {
        &self.blocks[at].successors
    }

    pub(crate) fn predecessors(&self, at: usize) -> &[usize] {
        &self.predecessors[at]
    }

    #[cfg(test)]
    pub(super) fn post_order(&self, budget: &mut Budget<'_>) -> Result<Vec<usize>, Error> {
        let mut order = dominance::reverse_postorder(
            self.blocks.len(),
            self.entry,
            |at| self.successors(at),
            budget,
        )?;
        order.reverse();
        Ok(order)
    }

    pub(crate) fn analyze(&self, budget: &mut Budget<'_>) -> Result<Analysis, Error> {
        let count = self.blocks.len();
        let dominators = Dominance::compute(
            count,
            self.entry,
            |at| self.successors(at),
            |at| &self.predecessors[at],
            budget,
        )?;
        let mut scc = Components::new(count);
        let post_dominators = self.post_dominators(&dominators, &mut scc, budget)?;
        let loops = self.loops(&dominators, &mut scc, budget)?;
        Ok(Analysis {
            dominators,
            post_dominators,
            loops,
            virtual_exit: count,
        })
    }

    fn post_dominators(
        &self,
        dominators: &Dominance,
        scc: &mut Components,
        budget: &mut Budget<'_>,
    ) -> Result<Dominance, Error> {
        let virtual_exit = self.blocks.len();
        let mut sinks = Vec::new();
        for (at, block) in self.blocks().iter().enumerate() {
            budget.take(1)?;
            if dominators.contains(at)
                && (block.successors.is_empty() || !block.unresolved.is_empty())
            {
                sinks.push(at);
            }
        }
        let mut can_exit = vec![false; virtual_exit];
        let mut pending = Vec::new();
        for &at in &sinks {
            can_exit[at] = true;
            pending.push(at);
        }
        while let Some(at) = pending.pop() {
            let incoming = &self.predecessors[at];
            budget.take(incoming.len().saturating_add(1))?;
            for &previous in incoming {
                if dominators.contains(previous) && !can_exit[previous] {
                    can_exit[previous] = true;
                    pending.push(previous);
                }
            }
        }
        let closed: Vec<_> = (0..virtual_exit)
            .filter(|&at| dominators.contains(at) && !can_exit[at])
            .collect();
        // A closed terminal SCC has no distinguished exit. Anchor all its
        // members so a post-dominator is never chosen merely by DFS order.
        let terminal = scc.find(&closed, |at| self.successors(at), budget)?;
        let mut component_at = vec![None; virtual_exit];
        for (index, members) in terminal.iter().enumerate() {
            budget.take(members.len())?;
            for &at in members {
                component_at[at] = Some(index);
            }
        }
        for (index, members) in terminal.into_iter().enumerate() {
            let mut sink = true;
            for &at in &members {
                let successors = self.successors(at);
                budget.take(successors.len().saturating_add(1))?;
                sink &= successors
                    .iter()
                    .all(|&next| component_at[next] == Some(index));
            }
            if sink {
                sinks.extend(members);
            }
        }
        let mut forward = Vec::with_capacity(virtual_exit + 1);
        let mut reverse = Vec::with_capacity(virtual_exit + 1);
        for (at, outgoing) in self
            .blocks
            .iter()
            .map(|block| &block.successors)
            .enumerate()
        {
            let incoming = &self.predecessors[at];
            budget.take(
                outgoing
                    .len()
                    .saturating_add(incoming.len())
                    .saturating_add(1),
            )?;
            forward.push(outgoing.clone());
            // Exclude predecessors outside the analyzed entry's scope.
            reverse.push(
                incoming
                    .iter()
                    .copied()
                    .filter(|&from| dominators.contains(from))
                    .collect::<Vec<_>>(),
            );
        }
        for &at in &sinks {
            budget.take(1)?;
            forward[at].push(virtual_exit);
        }
        reverse.push(sinks);
        forward.push(Vec::new());
        Dominance::compute(
            virtual_exit + 1,
            virtual_exit,
            |at| &reverse[at],
            |at| &forward[at],
            budget,
        )
    }
}

#[derive(Debug)]
pub(crate) struct Analysis {
    pub(crate) dominators: Dominance,
    pub(crate) post_dominators: Dominance,
    pub(crate) loops: LoopForest,
    pub(crate) virtual_exit: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct LoopForest {
    pub(crate) natural: Vec<NaturalLoop>,
    pub(crate) irreducible: Vec<Irreducible>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NaturalLoop {
    pub(crate) header: usize,
    pub(crate) latches: Vec<usize>,
    pub(crate) members: Vec<usize>,
    /// Index in the forest's natural loops.
    pub(crate) parent: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Irreducible {
    pub(crate) members: Vec<usize>,
    pub(crate) entries: Vec<usize>,
}

impl BlockGraph {
    fn loops(
        &self,
        dominators: &Dominance,
        scc: &mut Components,
        budget: &mut Budget<'_>,
    ) -> Result<LoopForest, Error> {
        let reachable: Vec<_> = (0..self.blocks.len())
            .filter(|&at| dominators.contains(at))
            .collect();
        let mut forest = LoopForest::default();
        let mut loop_at = vec![None; self.blocks.len()];
        let mut marks = vec![None; self.blocks.len()];
        let mut pending = Vec::new();
        for &header in &reachable {
            let incoming = &self.predecessors[header];
            budget.take(incoming.len().saturating_add(1))?;
            let latches: Vec<_> = incoming
                .iter()
                .copied()
                .filter(|&from| dominators.dominates(header, from))
                .collect();
            if latches.is_empty() {
                continue;
            }
            marks[header] = Some(header);
            let mut members = vec![header];
            for &latch in &latches {
                if marks[latch].replace(header) != Some(header) {
                    pending.push(latch);
                }
            }
            while let Some(at) = pending.pop() {
                members.push(at);
                let incoming = &self.predecessors[at];
                budget.take(incoming.len().saturating_add(1))?;
                for &previous in incoming {
                    if dominators.contains(previous)
                        && marks[previous].replace(header) != Some(header)
                    {
                        pending.push(previous);
                    }
                }
            }
            members.sort_unstable();
            loop_at[header] = Some(forest.natural.len());
            forest.natural.push(NaturalLoop {
                header,
                latches,
                members,
                parent: None,
            });
        }
        let mut parents: Vec<Option<usize>> = vec![None; forest.natural.len()];
        for (parent, outer) in forest.natural.iter().enumerate() {
            budget.take(outer.members.len())?;
            for &at in &outer.members {
                if let Some(child) = loop_at[at]
                    && child != parent
                    && parents[child]
                        .is_none_or(|old| forest.natural[old].members.len() > outer.members.len())
                {
                    parents[child] = Some(parent);
                }
            }
        }
        for (region, parent) in forest.natural.iter_mut().zip(parents) {
            region.parent = parent;
        }

        let mut scopes = vec![reachable];
        let mut in_component = vec![false; self.blocks.len()];
        while let Some(scope) = scopes.pop() {
            for mut members in scc.find(&scope, |at| self.successors(at), budget)? {
                if members.len() < 2 {
                    continue;
                }
                budget.take(members.len())?;
                for &at in &members {
                    in_component[at] = true;
                }
                let mut entries = Vec::new();
                for &at in &members {
                    let incoming = &self.predecessors[at];
                    budget.take(incoming.len().saturating_add(1))?;
                    if at == self.entry
                        || incoming
                            .iter()
                            .any(|&from| dominators.contains(from) && !in_component[from])
                    {
                        entries.push(at);
                    }
                }
                for &at in &members {
                    in_component[at] = false;
                }
                match entries.as_slice() {
                    [header] if members.len() > 2 => {
                        // Peeling a unique entry exposes nested multi-entry cycles.
                        members.retain(|at| at != header);
                        scopes.push(members);
                    }
                    [_, _, ..] => {
                        members.sort_unstable();
                        entries.sort_unstable();
                        forest.irreducible.push(Irreducible { members, entries });
                    }
                    _ => {}
                }
            }
        }
        forest
            .irreducible
            .sort_unstable_by_key(|region| region.members[0]);
        Ok(forest)
    }
}
