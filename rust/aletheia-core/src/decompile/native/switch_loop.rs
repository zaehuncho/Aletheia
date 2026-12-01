use super::{Emitter, MappedSource, Operation, Target, line};
use crate::cancellation::{Cancellation, Cancelled};
use std::ops::Range;

pub(super) struct SwitchLoop {
    branch: usize,
    latch: usize,
    switches: Vec<JoiningSwitch>,
}

impl SwitchLoop {
    pub(super) fn end(&self) -> usize {
        self.latch + 1
    }
}

struct JoiningSwitch {
    guard: usize,
    invert_guard: bool,
    dispatch_start: usize,
    dispatch: usize,
    default: Arm,
    cases: Vec<(Vec<u32>, Arm)>,
    join: usize,
}

struct Arm {
    operations: Range<usize>,
    jump: Option<usize>,
}

impl Emitter<'_> {
    pub(super) fn switch_loop(
        &self,
        head: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Option<SwitchLoop>, Cancelled> {
        if !self.switch_regions_supported() {
            return Ok(None);
        }
        let Some((branch, latch)) = self.pretest_loop_bounds(head) else {
            return Ok(None);
        };
        if self.has_annotation(branch) || self.has_annotation(latch) {
            return Ok(None);
        }
        let edges = self.loop_edges(latch, Some(head));
        let mut switches = Vec::new();
        let mut index = branch + 1;
        let mut follows_switch = false;
        while index < latch {
            cancel.check()?;
            if !follows_switch && !self.layout.has_incoming(index, &[index - 1]) {
                return Ok(None);
            }
            if let Some(switch) = self.joining_switch(index, latch, cancel)? {
                // The switch planner has already checked all incoming edges
                // to the join, which can also be the loop latch.
                index = switch.join;
                switches.push(switch);
                follows_switch = true;
            } else {
                if !self.layout.falls_through(index) && self.loop_control(index, edges).is_none() {
                    return Ok(None);
                }
                index += 1;
                follows_switch = false;
            }
        }
        Ok((!switches.is_empty()
            && (follows_switch || self.layout.has_incoming(latch, &[latch - 1])))
        .then_some(SwitchLoop {
            branch,
            latch,
            switches,
        }))
    }

    fn joining_switch(
        &self,
        guard: usize,
        limit: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Option<JoiningSwitch>, Cancelled> {
        let Some(outline) = self.switch_outline(guard, limit) else {
            return Ok(None);
        };
        if self.has_annotation(guard) || self.has_annotation(outline.dispatch) {
            return Ok(None);
        }
        let Some(entries) = self.switch_entries(&outline, limit, cancel)? else {
            return Ok(None);
        };
        let mut starts = entries.keys().copied();
        // Before the next arm there must be a direct jump to the shared
        // continuation. The final arm may instead fall through to it.
        let first = starts.next().expect("switch has a default arm");
        let second = starts.next().expect("switch has a distinct case arm");
        let Some(tail) = self.linear_tail(first, outline.arm_bound(first, second)) else {
            return Ok(None);
        };
        let Operation::Jump {
            target: Target::Direct { va },
        } = *self.operation(tail)
        else {
            return Ok(None);
        };
        let Some(join) = self.layout.index(va) else {
            return Ok(None);
        };
        if join > limit || join <= *entries.last_key_value().unwrap().0 || join <= outline.dispatch
        {
            return Ok(None);
        }

        let mut end = outline.skip_dispatch(guard + 1);
        let mut default = None;
        let mut cases = Vec::new();
        let mut predecessors = Vec::with_capacity(entries.len());
        let mut entries = entries.into_iter().peekable();
        while let Some((start, labels)) = entries.next() {
            cancel.check()?;
            let predecessor = if labels.is_empty() {
                guard
            } else {
                outline.dispatch
            };
            let bound = outline.arm_bound(start, entries.peek().map_or(join, |(next, _)| *next));
            if start != end || bound <= start || !self.layout.has_incoming(start, &[predecessor]) {
                return Ok(None);
            }
            let last = bound - 1;
            if last > start
                && (!self.layout.straight(start, last)
                    || !self.layout.has_incoming(last, &[last - 1]))
            {
                return Ok(None);
            }
            let arm = if matches!(self.operation(last), Operation::Jump { target: Target::Direct { va } } if *va == self.layout.va(join))
                && !self.has_annotation(last)
            {
                Arm {
                    operations: start..last,
                    jump: Some(last),
                }
            } else if bound == join && self.layout.falls_through(last) {
                Arm {
                    operations: start..bound,
                    jump: None,
                }
            } else {
                return Ok(None);
            };
            predecessors.push(last);
            end = outline.skip_dispatch(bound);
            if labels.is_empty() {
                default = Some(arm);
            } else {
                cases.push((labels, arm));
            }
        }
        if end != join || !self.layout.has_incoming(join, &predecessors) {
            return Ok(None);
        }
        Ok(default.map(|default| JoiningSwitch {
            guard,
            invert_guard: outline.invert_guard,
            dispatch_start: outline.dispatch_start,
            dispatch: outline.dispatch,
            default,
            cases,
            join,
        }))
    }

    pub(super) fn emit_switch_loop(
        &self,
        output: &mut MappedSource,
        head: usize,
        plan: &SwitchLoop,
        cancel: Cancellation<'_>,
    ) -> Result<usize, Cancelled> {
        self.emit_while_head(output, head, plan.branch, cancel)?;
        let edges = self.loop_edges(plan.latch, Some(head));
        let mut start = plan.branch + 1;
        for switch in &plan.switches {
            self.emit_loop_body(output, start..switch.guard, edges, 2, cancel)?;
            self.emit_joining_switch(output, switch, 2, cancel)?;
            start = switch.join;
        }
        self.emit_loop_body(output, start..plan.latch, edges, 2, cancel)?;
        self.emit_while_end(output, plan.latch);
        Ok(plan.latch + 1)
    }

    fn emit_joining_switch(
        &self,
        output: &mut MappedSource,
        switch: &JoiningSwitch,
        indent: usize,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let condition = self.branch_condition(switch.guard, switch.invert_guard);
        line(
            output,
            indent,
            &format!("if ({condition}) {{"),
            Some(self.layout.va(switch.guard)),
        );
        self.emit_range(
            output,
            switch.default.operations.clone(),
            indent + 1,
            cancel,
        )?;
        if let Some(jump) = switch.default.jump {
            line(
                output,
                indent + 1,
                "/* join after switch */",
                Some(self.layout.va(jump)),
            );
        }
        line(output, indent, "} else {", None);
        self.emit_range(
            output,
            switch.dispatch_start..switch.dispatch,
            indent + 1,
            cancel,
        )?;
        self.emit_switch_header(output, indent + 1, self.layout.va(switch.dispatch));
        for (labels, arm) in &switch.cases {
            self.emit_case_open(output, labels, indent + 2, cancel)?;
            self.emit_range(output, arm.operations.clone(), indent + 3, cancel)?;
            line(
                output,
                indent + 3,
                "break;",
                arm.jump.map(|jump| self.layout.va(jump)),
            );
            line(output, indent + 2, "}", None);
        }
        self.emit_switch_end(output, indent + 1);
        line(output, indent, "}", None);
        Ok(())
    }
}
