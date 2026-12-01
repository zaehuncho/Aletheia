//! Keep ordinary structuring within proved exception boundaries.

use std::ops::Range;

use super::{
    Cancellation, Cancelled, Exit, Layout, LayoutBlocks, MAX_REGION_DEPTH, Reducer, StmtKind,
    elide, invert, stmt,
};
use crate::ir::Function;
use crate::pe::seh::Table;

/// Prefix counts of blocks intersecting an exception range or entry.
pub(super) struct LoopFences(Vec<usize>);

impl LoopFences {
    pub(super) fn new(
        layout: &Layout<'_>,
        blocks: &LayoutBlocks,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let Some(barriers) = exception_barriers(layout.function, cancel)? else {
            return Ok(Self(Vec::new()));
        };
        let mut blocked = vec![0; blocks.instructions.len() + 1];
        let mut image_base = None;
        for (index, span) in blocks.instructions.iter().enumerate() {
            cancel.check()?;
            let instructions = &layout.function.instructions[span.clone()];
            for instruction in instructions {
                cancel.check()?;
                let source = instruction.source;
                let Some(base) = source
                    .rva
                    .and_then(|rva| source.va.checked_sub(u64::from(rva)))
                else {
                    return Ok(Self(Vec::new()));
                };
                if *image_base.get_or_insert(base) != base || source.byte_len == 0 {
                    return Ok(Self(Vec::new()));
                }
            }
            let first = instructions[0].source;
            let last = instructions[instructions.len() - 1].source;
            let start = u64::from(first.rva.expect("checked image coordinates"));
            let stop =
                u64::from(last.rva.expect("checked image coordinates")) + u64::from(last.byte_len);
            let first_possible = barriers.partition_point(|range| range.end <= start);
            let intersects = barriers
                .get(first_possible)
                .is_some_and(|range| range.start < stop);
            blocked[index + 1] = blocked[index] + usize::from(intersects);
        }
        Ok(Self(blocked))
    }

    /// The ordinary graph omits exceptional entries. Include the entire
    /// moved range and the continuation that receives structured breaks.
    pub(super) fn allows(&self, head: usize, follow: usize) -> bool {
        self.0
            .get(follow + 1)
            .is_some_and(|end| self.0.get(head) == Some(end))
    }
}

fn exception_barriers(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<Range<u64>>>, Cancelled> {
    const PAST_LAST_RVA: u64 = u32::MAX as u64 + 1;
    let mut ranges = Vec::new();
    let span = |begin: u32, end: u32| u64::from(begin)..u64::from(end);
    let point = |rva: u32| u64::from(rva)..u64::from(rva) + 1;
    if let Some(table) = &function.seh {
        for scope in &table.scopes {
            cancel.check()?;
            ranges.push(span(scope.begin_rva, scope.end_rva));
            ranges.extend(scope.edges().map(|(_, rva)| point(rva)));
        }
    }
    if let Some(table) = &function.cxx_eh {
        // The display regions can omit states with unseen endpoints or
        // without displayable edges. Fence the full active IP-state ranges.
        for (index, state) in table.ip_states.iter().enumerate() {
            cancel.check()?;
            if state.state >= 0 {
                let end = table
                    .ip_states
                    .get(index + 1)
                    .map_or(PAST_LAST_RVA, |next| u64::from(next.ip_rva));
                ranges.push(u64::from(state.ip_rva)..end);
            }
        }
        for region in &table.regions {
            cancel.check()?;
            ranges.push(span(region.begin_rva, region.end_rva));
            ranges.extend(region.edges.iter().map(|edge| point(edge.target_rva)));
        }
        for entry in &table.try_blocks {
            cancel.check()?;
            for handler in &entry.handlers {
                cancel.check()?;
                ranges.push(point(handler.target_rva));
                ranges.extend(handler.continuation_rvas.iter().copied().map(point));
            }
        }
        ranges.extend(
            table
                .unwind_map
                .iter()
                .filter_map(|step| step.action_rva)
                .map(point),
        );
    }
    ranges.sort_unstable_by_key(|range| range.start);
    let mut merged: Vec<Range<u64>> = Vec::new();
    for range in ranges {
        cancel.check()?;
        if range.is_empty() {
            return Ok(None);
        }
        if let Some(last) = merged.last_mut()
            && last.end >= range.start
        {
            last.end = last.end.max(range.end);
        } else {
            merged.push(range);
        }
    }
    Ok(Some(merged))
}

impl Reducer<'_> {
    pub(super) fn fold_seh_triangles(
        &mut self,
        layout: &Layout<'_>,
        table: &Table,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        for head in (0..self.regions.len()).rev() {
            cancel.check()?;
            let Some(region) = self.region(head) else {
                continue;
            };
            let Exit::Branch {
                statement,
                cond,
                taken,
                fallthrough,
                fallthrough_edge,
                ..
            } = region.exit
            else {
                continue;
            };
            let Some(arm) = self.region(fallthrough) else {
                continue;
            };
            let depth = region.depth.max(arm.depth + 2);
            if fallthrough != region.end
                || fallthrough >= taken
                || arm.end != taken
                || !matches!(arm.exit, Exit::Next { target, edge: None } if target == taken)
                || !self.enclosed(fallthrough, head..taken)
                || depth > MAX_REGION_DEPTH
            {
                continue;
            }

            let instructions = &layout.function.instructions;
            let from = instructions[self.blocks.instructions[head].end - 1].source;
            let to = instructions[self.blocks.instructions[taken].start].source;
            let (Some(start), Some(end)) = (from.rva, to.rva) else {
                continue;
            };
            if start >= end || to.va.checked_sub(from.va) != Some(u64::from(end - start)) {
                continue;
            }
            let mut crosses_scope = false;
            for scope in &table.scopes {
                cancel.check()?;
                if [scope.begin_rva, scope.end_rva]
                    .into_iter()
                    .any(|rva| start < rva && rva <= end)
                    || scope.edges().any(|(_, rva)| (start..=end).contains(&rva))
                {
                    crosses_scope = true;
                    break;
                }
            }
            if crosses_scope {
                continue;
            }

            let mut region = self.regions[head].take().expect("conditional head");
            let arm = self.regions[fallthrough].take().expect("conditional arm");
            if let Some(edge) = fallthrough_edge {
                elide(self.ast, edge);
            }
            let origins = self.ast.stmts[statement.0 as usize].origins.clone();
            let cond = invert(self.ast, cond, &origins);
            let then = stmt(self.ast, StmtKind::Block(arm.statements.into()), Vec::new());
            region.statements.push_back(stmt(
                self.ast,
                StmtKind::If {
                    cond,
                    then,
                    otherwise: None,
                },
                origins,
            ));
            region.depth = depth;
            region.end = taken;
            region.exit = Exit::Next {
                target: taken,
                edge: None,
            };
            self.regions[head] = Some(region);
            self.changed = true;
        }
        Ok(())
    }
}
