use super::{Alu, Emitter, MappedSource, Operation, Target, Width, line};
use crate::cancellation::{Cancellation, Cancelled};

const MAX_CLAUSES: usize = 8;

pub(super) struct ShortCircuit {
    clauses: Vec<usize>,
    disjunction: bool,
    otherwise: usize,
    arm: Arm,
}

impl ShortCircuit {
    pub(super) fn comparisons(&self) -> impl Iterator<Item = usize> + '_ {
        self.clauses.iter().skip(1).map(|branch| branch - 1)
    }

    pub(super) fn end(&self) -> usize {
        match self.arm {
            Arm::Else { join } => join,
            _ => self.otherwise,
        }
    }
}

enum Arm {
    FallThrough,
    Return,
    Else { join: usize },
}

impl Emitter<'_> {
    pub(super) fn short_circuit(&self, first: usize) -> Option<ShortCircuit> {
        if self.layout.overlapping
            || self.layout.function.seh.is_some()
            || self.layout.function.cxx_eh.is_some()
        {
            return None;
        }
        let shared = self.forward_branch_target(first)?;
        if shared <= first + 2 {
            return None;
        }
        let mut clauses = vec![first];
        let mut branch = first;
        let mut otherwise = shared;
        while clauses.len() < MAX_CLAUSES {
            let compare = branch + 1;
            let next = compare + 1;
            if next >= shared
                || !self.layout.has_incoming(compare, &[branch])
                || !self.layout.has_incoming(next, &[compare])
                || !self.layout.falls_through(compare)
                || self.has_annotation(compare)
                || !matches!(
                    self.operation(compare),
                    Operation::Compare {
                        operator: Alu::And | Alu::Subtract,
                        ..
                    }
                )
            {
                break;
            }
            let Some(target) = self.forward_branch_target(next) else {
                break;
            };
            if target != shared && next + 1 != shared {
                break;
            }
            clauses.push(next);
            branch = next;
            otherwise = target;
            if target != shared {
                break;
            }
        }
        let then = branch + 1;
        if clauses.len() < 2 || then >= otherwise {
            return None;
        }
        let disjunction = shared == then;
        let then_predecessors = if disjunction {
            clauses.as_slice()
        } else {
            &clauses[clauses.len() - 1..]
        };
        if !self.layout.has_incoming(then, then_predecessors) {
            return None;
        }
        let otherwise_predecessors = if disjunction {
            &clauses[clauses.len() - 1..]
        } else {
            clauses.as_slice()
        };
        let arm = self.short_circuit_arm(then, otherwise, otherwise_predecessors)?;
        Some(ShortCircuit {
            clauses,
            disjunction,
            otherwise,
            arm,
        })
    }

    fn forward_branch_target(&self, at: usize) -> Option<usize> {
        let Operation::Branch {
            target_va,
            fallthrough_va,
            ..
        } = *self.operation(at)
        else {
            return None;
        };
        let target = self.layout.index(target_va)?;
        (target > at + 1
            && self.layout.index(fallthrough_va) == Some(at + 1)
            && !self.has_annotation(at))
        .then_some(target)
    }

    fn short_circuit_arm(
        &self,
        then: usize,
        otherwise: usize,
        other_predecessors: &[usize],
    ) -> Option<Arm> {
        if self.layout.straight(then, otherwise) {
            return Some(Arm::FallThrough);
        }
        let last = otherwise - 1;
        if last != then
            && (!self.layout.straight(then, last) || !self.layout.has_incoming(last, &[last - 1]))
        {
            return None;
        }
        if matches!(self.operation(last), Operation::Return { .. }) {
            return Some(Arm::Return);
        }
        let Operation::Jump {
            target: Target::Direct { va },
        } = *self.operation(last)
        else {
            return None;
        };
        let join = self.layout.index(va)?;
        (join > otherwise
            && self.layout.has_incoming(otherwise, other_predecessors)
            && self.layout.straight(otherwise, join)
            && !self.has_annotation(last))
        .then_some(Arm::Else { join })
    }

    pub(super) fn emit_short_circuit(
        &self,
        output: &mut MappedSource,
        chain: &ShortCircuit,
        return_width: Option<Width>,
        cancel: Cancellation<'_>,
    ) -> Result<usize, Cancelled> {
        let operator = if chain.disjunction { "||" } else { "&&" };
        let first = chain.clauses[0];
        let predicate = self.branch_condition(first, !chain.disjunction);
        line(
            output,
            1,
            &format!("if (({predicate})"),
            Some(self.layout.va(first)),
        );
        let last = chain.clauses.len() - 1;
        for (number, &branch) in chain.clauses.iter().enumerate().skip(1) {
            cancel.check()?;
            let compare = branch - 1;
            let Operation::Compare {
                left,
                operator: alu,
                right,
                ..
            } = *self.operation(compare)
            else {
                unreachable!("short-circuit clause starts with a comparison");
            };
            let assign = self.flag_assignment(compare, alu, left, right);
            line(
                output,
                2,
                &format!("{operator} ({assign},"),
                Some(self.layout.va(compare)),
            );
            let end = if number == last { ")) {" } else { ")" };
            let predicate = self.branch_condition(branch, !chain.disjunction || number == last);
            line(
                output,
                3,
                &format!("({predicate}){end}"),
                Some(self.layout.va(branch)),
            );
        }
        let then = chain.clauses[last] + 1;
        let otherwise = chain.otherwise;
        let next = match chain.arm {
            Arm::FallThrough => {
                self.emit_range(output, then..otherwise, 2, cancel)?;
                otherwise
            }
            Arm::Return => {
                self.emit_range(output, then..otherwise - 1, 2, cancel)?;
                self.emit_operation(output, otherwise - 1, 2, return_width);
                otherwise
            }
            Arm::Else { join } => {
                self.emit_range(output, then..otherwise - 1, 2, cancel)?;
                line(
                    output,
                    2,
                    "/* join after else */",
                    Some(self.layout.va(otherwise - 1)),
                );
                line(output, 1, "} else {", None);
                self.emit_range(output, otherwise..join, 2, cancel)?;
                join
            }
        };
        line(output, 1, "}", None);
        Ok(next)
    }
}
