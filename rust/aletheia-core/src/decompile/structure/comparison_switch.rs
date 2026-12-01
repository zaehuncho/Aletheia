//! Recover switches from single-entry chains of register equality tests.

use super::super::native::register_name;
use super::{Exit, Reducer, stmt, taken_edge};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{
    Case, Elided, ElisionReason, Expr, ExprId, ExprKind, NativeIntrinsic, StmtId, StmtKind,
};
use crate::ir::liveness::Liveness;
use crate::ir::{Alu, Condition, FlagEffects, Location, Operation, Register, Value, flow::Layout};
use std::collections::BTreeMap;

const MAX_CASES: usize = 16;

struct Comparison {
    register: Register,
    value: u64,
    matched: usize,
    effect: StmtId,
    branch: StmtId,
    probes: [ExprId; 2],
}

impl Reducer<'_> {
    fn comparison(&self, at: usize, layout: &Layout<'_>) -> Option<Comparison> {
        let region = self.region(at)?;
        let Exit::Branch {
            statement,
            cond,
            taken,
            fallthrough,
            fallthrough_edge: None,
            clauses: 1,
            ..
        } = region.exit
        else {
            return None;
        };
        if fallthrough != at + 1 || region.end != fallthrough {
            return None;
        }
        let span = &self.blocks.instructions[at];
        let [.., comparison, branch] = &layout.function.instructions[span.clone()] else {
            return None;
        };
        if !matches!(
            branch.operation,
            Operation::Branch {
                condition: Condition::Equal,
                ..
            }
        ) {
            return None;
        }
        let Operation::Compare {
            left:
                Value::Read {
                    location: Location::Register { register },
                },
            operator: Alu::Subtract,
            right: Value::Immediate { width, bits },
            flags: FlagEffects::Arithmetic,
        } = comparison.operation
        else {
            return None;
        };
        if register.part.width() != width {
            return None;
        }
        let effect = *region.statements.back()?;
        let statement_effect = &self.ast.stmts[effect.0 as usize];
        let StmtKind::Eval(expression) = statement_effect.kind else {
            return None;
        };
        if !matches!(&self.ast.exprs[expression.0 as usize].kind,
            ExprKind::Intrinsic { evidence: Some(text), .. } if text.starts_with("flags = cmp"))
            || !matches!(statement_effect.origins.as_slice(), [origin] if origin.va == comparison.source.va)
            || region.statements.iter().rev().skip(1).any(|id| {
                self.ast.stmts[id.0 as usize]
                    .origins
                    .iter()
                    .any(|origin| origin.va == comparison.source.va)
            })
        {
            return None;
        }
        Some(Comparison {
            register,
            value: bits & width.mask(),
            matched: taken,
            effect,
            branch: statement,
            probes: [expression, cond],
        })
    }

    pub(super) fn recover_comparison_switches(
        &mut self,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let mut liveness = None;
        for head in 0..self.regions.len() {
            cancel.check()?;
            if self.loop_ends[head].is_some() {
                continue;
            }
            let Some(first) = self.comparison(head, layout) else {
                continue;
            };
            let register = first.register;
            let mut chain = vec![first];
            for at in head + 1..(head + MAX_CASES).min(self.regions.len()) {
                let Some(next) = self.comparison(at, layout) else {
                    break;
                };
                if next.register != register
                    || self.blocks.graph.predecessors(at) != [at - 1]
                    || at == self.entry
                    || chain.iter().any(|case| case.value == next.value)
                    || !self.regions[at]
                        .as_ref()
                        .expect("active comparison")
                        .statements
                        .iter()
                        .rev()
                        .skip(1)
                        .all(|id| matches!(self.ast.stmts[id.0 as usize].kind, StmtKind::Label(_)))
                {
                    break;
                }
                chain.push(next);
            }
            let default = head + chain.len();
            if chain.len() < 2
                || chain
                    .iter()
                    .any(|case| (head..default).contains(&case.matched))
            {
                continue;
            }
            if liveness.is_none() {
                liveness = Some(Liveness::compute(layout, cancel)?);
            }
            let live = liveness.as_ref().expect("computed for a comparison chain");
            // Matching an earlier case skips every subsequent CMP. The last
            // comparison determines the flags on the default path as well.
            if chain
                .iter()
                .map(|case| case.matched)
                .chain([default])
                .any(|target| {
                    live.live_in(self.blocks.instructions[target].start)
                        .has_flags()
                })
            {
                continue;
            }
            self.install_comparison_switch(head, default, register, chain);
        }
        Ok(())
    }

    fn install_comparison_switch(
        &mut self,
        head: usize,
        default: usize,
        register: Register,
        chain: Vec<Comparison>,
    ) {
        let selector = ExprId(self.ast.exprs.len() as u32);
        self.ast.exprs.push(Expr {
            kind: ExprKind::Intrinsic {
                name: "win64_switch_selector".into(),
                args: chain.iter().flat_map(|case| case.probes).collect(),
                native: Some(NativeIntrinsic::ComparisonSwitch { register }),
                evidence: Some(register_name(register).into()),
            },
            width: Some(register.part.width()),
            ty: None,
            origins: Vec::new(),
        });
        let mut origins = Vec::with_capacity(chain.len());
        let mut groups = BTreeMap::<usize, Vec<Case>>::new();
        for case in chain {
            let compare = &self.ast.stmts[case.effect.0 as usize];
            self.ast.elided.push(Elided {
                va: compare.origins[0].va,
                reason: ElisionReason::DeadFlags,
            });
            origins.extend_from_slice(&self.ast.stmts[case.branch.0 as usize].origins);
            groups.entry(case.matched).or_default().push(Case {
                first: case.value,
                last: None,
                body: taken_edge(self.ast, case.branch),
            });
        }
        let mut cases = Vec::new();
        for mut group in groups.into_values() {
            let last = group.len() - 1;
            for case in &mut group[..last] {
                case.body = stmt(self.ast, StmtKind::Block(Vec::new()), Vec::new());
            }
            cases.append(&mut group);
        }
        let statement = stmt(
            self.ast,
            StmtKind::Switch {
                selector,
                cases,
                default: None,
                guard: None,
            },
            origins,
        );
        let region = self.regions[head].as_mut().expect("comparison head");
        region.statements.pop_back();
        region.end = default;
        region.exit = Exit::Switch {
            statement,
            default_block: Some(default),
        };
        self.regions[head + 1..default].fill_with(|| None);
        self.changed = true;
    }
}
