use super::{Emitter, MappedSource, Operation, Target, Width, line};
use crate::cancellation::{Cancellation, Cancelled};
use crate::switches::JumpTable;
use std::collections::BTreeMap;

const MAX_SWITCH_DEPTH: usize = 8;

pub(super) struct TerminalSwitch {
    guard: usize,
    invert_guard: bool,
    dispatch_start: usize,
    dispatch: usize,
    default: Arm,
    cases: Vec<(Vec<u32>, Arm)>,
    pub(super) end: usize,
}

struct Arm {
    start: usize,
    end: usize,
    nested: Option<Box<TerminalSwitch>>,
}

pub(super) struct Outline<'a> {
    pub(super) default: usize,
    pub(super) invert_guard: bool,
    pub(super) dispatch_start: usize,
    pub(super) dispatch: usize,
    table: &'a JumpTable,
}

impl Outline<'_> {
    pub(super) fn skip_dispatch(&self, next: usize) -> usize {
        if next == self.dispatch_start {
            self.dispatch + 1
        } else {
            next
        }
    }

    pub(super) fn arm_bound(&self, start: usize, next: usize) -> usize {
        if start < self.dispatch_start {
            next.min(self.dispatch_start)
        } else {
            next
        }
    }
}

impl Emitter<'_> {
    pub(super) fn terminal_switch(
        &self,
        guard: usize,
        limit: usize,
        depth: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Option<TerminalSwitch>, Cancelled> {
        if !self.switch_regions_supported() || depth >= MAX_SWITCH_DEPTH {
            return Ok(None);
        }
        let Some(outline) = self.switch_outline(guard, limit) else {
            return Ok(None);
        };
        let Some(entries) = self.switch_entries(&outline, limit, cancel)? else {
            return Ok(None);
        };

        // The dispatch prefix and arms must partition the consumed listing.
        // This also excludes independently reachable instructions between arms.
        let mut end = outline.skip_dispatch(guard + 1);
        let mut default = None;
        let mut cases = Vec::with_capacity(entries.len() - 1);
        let mut entries = entries.into_iter().peekable();
        while let Some((start, labels)) = entries.next() {
            cancel.check()?;
            let predecessor = if labels.is_empty() {
                guard
            } else {
                outline.dispatch
            };
            if start != end || !self.layout.has_incoming(start, &[predecessor]) {
                return Ok(None);
            }
            let bound = outline.arm_bound(start, entries.peek().map_or(limit, |(next, _)| *next));
            let Some(arm) = self.terminal_arm(start, bound, depth, cancel)? else {
                return Ok(None);
            };
            end = outline.skip_dispatch(arm.end);
            if labels.is_empty() {
                default = Some(arm);
            } else {
                cases.push((labels, arm));
            }
        }
        Ok(default.map(|default| TerminalSwitch {
            guard,
            invert_guard: outline.invert_guard,
            dispatch_start: outline.dispatch_start,
            dispatch: outline.dispatch,
            default,
            cases,
            end,
        }))
    }

    pub(super) fn switch_regions_supported(&self) -> bool {
        let function = self.layout.function;
        !function.jump_tables.is_empty()
            && function.seh.is_none()
            && function.cxx_eh.is_none()
            && !self.layout.overlapping
    }

    pub(super) fn switch_entries(
        &self,
        outline: &Outline<'_>,
        limit: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Option<BTreeMap<usize, Vec<u32>>>, Cancelled> {
        let mut entries = BTreeMap::<usize, Vec<u32>>::from([(outline.default, Vec::new())]);
        for (index, case) in outline.table.cases.iter().enumerate() {
            cancel.check()?;
            let Some(start) = self.layout.index(case.target_va) else {
                return Ok(None);
            };
            if start <= outline.dispatch
                || start == outline.default
                || start >= limit
                || case.index as usize != index
            {
                return Ok(None);
            }
            entries.entry(start).or_default().push(case.index);
        }
        Ok(Some(entries))
    }

    pub(super) fn switch_outline(&self, guard: usize, limit: usize) -> Option<Outline<'_>> {
        let Operation::Branch {
            target_va,
            fallthrough_va,
            ..
        } = *self.operation(guard)
        else {
            return None;
        };
        let taken = self.layout.index(target_va)?;
        let fallthrough = self.layout.index(fallthrough_va)?;
        if taken == fallthrough
            || taken <= guard
            || fallthrough <= guard
            || taken >= limit
            || fallthrough >= limit
        {
            return None;
        }
        [(taken, fallthrough, false), (fallthrough, taken, true)]
            .into_iter()
            .find_map(|(default, dispatch_start, invert_guard)| {
                let dispatch = self.linear_tail(dispatch_start, limit)?;
                let table = self.layout.function.jump_table(self.layout.va(dispatch))?;
                if !matches!(
                    self.operation(dispatch),
                    Operation::Jump {
                        target: Target::Indirect { .. }
                    }
                ) || table.guard_va != Some(self.layout.va(guard))
                    || table.default_va != Some(self.layout.va(default))
                    || table.cases.is_empty()
                    || !self.layout.has_incoming(dispatch_start, &[guard])
                {
                    return None;
                }
                let capture_va = table.selector_va()?;
                let capture = self.layout.index(capture_va)?;
                let available = (dispatch_start..dispatch).contains(&capture)
                    || (capture < guard
                        && self.layout.straight(capture, guard)
                        && self.layout.has_incoming(guard, &[guard - 1]));
                if !available
                    || self.switch_captures.get(&capture_va)?.dispatch_va != table.dispatch_va
                {
                    return None;
                }
                Some(Outline {
                    default,
                    invert_guard,
                    dispatch_start,
                    dispatch,
                    table,
                })
            })
    }

    pub(super) fn linear_tail(&self, start: usize, limit: usize) -> Option<usize> {
        let tail = self.layout.straight_end(start);
        (tail < limit
            && (tail == start
                || (self.layout.straight(start, tail)
                    && self.layout.has_incoming(tail, &[tail - 1]))))
        .then_some(tail)
    }

    fn terminal_arm(
        &self,
        start: usize,
        limit: usize,
        depth: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Arm>, Cancelled> {
        let Some(tail) = self.linear_tail(start, limit) else {
            return Ok(None);
        };
        if matches!(self.operation(tail), Operation::Return { .. }) {
            return Ok(Some(Arm {
                start,
                end: tail + 1,
                nested: None,
            }));
        }
        Ok(self
            .terminal_switch(tail, limit, depth + 1, cancel)?
            .map(|switch| Arm {
                start,
                end: switch.end,
                nested: Some(Box::new(switch)),
            }))
    }

    pub(super) fn emit_terminal_switch(
        &self,
        output: &mut MappedSource,
        switch: &TerminalSwitch,
        indent: usize,
        return_width: Option<Width>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let condition = self.branch_condition(switch.guard, switch.invert_guard);
        line(
            output,
            indent,
            &format!("if ({condition}) {{"),
            Some(self.layout.va(switch.guard)),
        );
        self.emit_terminal_arm(output, &switch.default, indent + 1, return_width, cancel)?;
        line(output, indent, "}", None);
        self.emit_range(
            output,
            switch.dispatch_start..switch.dispatch,
            indent,
            cancel,
        )?;
        self.emit_switch_header(output, indent, self.layout.va(switch.dispatch));
        for (labels, arm) in &switch.cases {
            self.emit_case_open(output, labels, indent + 1, cancel)?;
            self.emit_terminal_arm(output, arm, indent + 2, return_width, cancel)?;
            line(output, indent + 1, "}", None);
        }
        self.emit_switch_end(output, indent);
        Ok(())
    }

    pub(super) fn emit_case_open(
        &self,
        output: &mut MappedSource,
        labels: &[u32],
        indent: usize,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let (last, others) = labels.split_last().expect("switch arm has a case");
        for index in others {
            cancel.check()?;
            line(output, indent, &format!("case {index}:"), None);
        }
        line(output, indent, &format!("case {last}: {{"), None);
        Ok(())
    }

    fn emit_terminal_arm(
        &self,
        output: &mut MappedSource,
        arm: &Arm,
        indent: usize,
        return_width: Option<Width>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        if let Some(switch) = &arm.nested {
            self.emit_range(output, arm.start..switch.guard, indent, cancel)?;
            self.emit_terminal_switch(output, switch, indent, return_width, cancel)?;
        } else {
            self.emit_range(output, arm.start..arm.end - 1, indent, cancel)?;
            cancel.check()?;
            self.emit_operation(output, arm.end - 1, indent, return_width);
        }
        Ok(())
    }
}
