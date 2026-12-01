//! Structure adjacent fixed-stack equality probes and their private arms.

use super::{Exit, MAX_REGION_DEPTH, Reducer, Region, remove_join_edge, stmt};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::Limits;
use crate::decompile::ast::{ExprKind, NativeIntrinsic, StmtKind};
use crate::ir::flow::Layout;
use crate::ir::{
    Address, AddressWidth, Alu, Condition, FlagEffects, Gpr, Location, Operation, Value, Width,
};
use std::collections::HashMap;

const MAX_PROBES: usize = 4;
const MIN_PROBES: usize = 3;

struct Probe {
    block: usize,
    arm: usize,
    displacement: u64,
    immediate: u64,
}

struct Ladder {
    cases: Vec<(usize, usize)>,
    redirect: usize,
    shared_probe: Option<usize>,
    end: usize,
    exit: Exit,
    depth: usize,
    explicit_exit: Option<ExplicitExit>,
}

/// The active region has no hidden entry and every exit still jumps to join.
/// This proof is private to the reverse-order ladder pass.
struct ExplicitExit {
    end: usize,
    join: usize,
}

impl Reducer<'_> {
    pub(super) fn reduce_stack_ladders(
        &mut self,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let mut explicit_exits = HashMap::new();
        for head in (0..self.regions.len()).rev() {
            cancel.check()?;
            let Some(mut ladder) = (MIN_PROBES..=MAX_PROBES)
                .rev()
                .find_map(|count| self.stack_ladder(head, layout, count, &explicit_exits))
            else {
                continue;
            };
            let explicit_exit = ladder.explicit_exit.take();
            if self.install_stack_ladder(head, layout, ladder) {
                self.changed = true;
                if let Some(proof) = explicit_exit {
                    explicit_exits.insert(head, proof);
                }
            }
        }
        Ok(())
    }

    fn install_stack_ladder(&mut self, head: usize, layout: &Layout<'_>, ladder: Ladder) -> bool {
        // A four-probe ladder with three distinct arms can share one
        // adjacent pair. Reuse the native short-circuit fold before
        // enclosing its cases. A refused fold leaves the raw ladder intact.
        if let Some(block) = ladder.shared_probe
            && !self.fold_short_circuit(block, layout)
        {
            return false;
        }
        let default = ladder.end - 1;
        let keep_arm_transfers = matches!(ladder.exit, Exit::Opaque);
        let mut redirect = self.regions[ladder.redirect]
            .take()
            .expect("proved default redirect");
        remove_join_edge(self.ast, &mut redirect);
        let mut default_arm = self.regions[default].take().expect("proved default arm");
        if keep_arm_transfers {
            default_arm.restore_exit();
        }
        redirect.statements.extend(default_arm.statements);
        let mut otherwise = stmt(
            self.ast,
            StmtKind::Block(redirect.statements.into()),
            Vec::new(),
        );

        for (block, target) in ladder.cases.into_iter().rev() {
            let mut arm = self.regions[target].take().expect("proved case arm");
            if keep_arm_transfers {
                arm.restore_exit();
            } else {
                remove_join_edge(self.ast, &mut arm);
            }
            let then = stmt(self.ast, StmtKind::Block(arm.statements.into()), Vec::new());
            let region = self.regions[block].as_mut().expect("proved probe");
            let Exit::Branch {
                statement, cond, ..
            } = region.exit
            else {
                unreachable!("a case owns a native or short-circuit branch");
            };
            self.ast.stmts[statement.0 as usize].kind = StmtKind::If {
                cond,
                then,
                otherwise: Some(otherwise),
            };

            region.statements.push_back(statement);
            if block == head {
                region.end = ladder.end;
                region.depth = ladder.depth;
                region.exit = ladder.exit;
            } else {
                let region = self.regions[block].take().expect("proved nested probe");
                otherwise = stmt(
                    self.ast,
                    StmtKind::Block(region.statements.into()),
                    Vec::new(),
                );
            }
        }
        true
    }

    fn stack_ladder(
        &self,
        head: usize,
        layout: &Layout<'_>,
        count: usize,
        explicit_exits: &HashMap<usize, ExplicitExit>,
    ) -> Option<Ladder> {
        let redirect = head.checked_add(count)?;
        let graph = &self.blocks.graph;
        let mut probes: Vec<Probe> = Vec::new();
        let mut depth = 0;
        for block in head..redirect {
            depth = depth.max(self.raw_ladder_region(block)?.depth);
            let selected = self.stack_ladder_probe(layout, block, block == head)?;
            if graph.predecessors(block + 1) != [block]
                || probes.iter().any(|earlier| {
                    earlier.displacement != selected.displacement
                        || earlier.immediate == selected.immediate
                })
            {
                return None;
            }
            probes.push(selected);
        }
        let arm_count = probes.windows(2).filter(|p| p[0].arm != p[1].arm).count() + 1;
        if arm_count < MIN_PROBES {
            return None;
        }
        let redirect_region = self.raw_ladder_region(redirect)?;
        let Exit::Next {
            target: default, ..
        } = redirect_region.exit
        else {
            return None;
        };
        if default.saturating_sub(redirect) <= arm_count
            || graph.predecessors(default) != [redirect]
            || self.blocks.instructions[redirect].len() != 1
            || !self.direct_join(layout, redirect, default)
        {
            return None;
        }
        let default_region = self.raw_ladder_region(default)?;
        let end = default_region.end;
        let Exit::Next { target: join, edge } = default_region.exit else {
            return None;
        };
        if join < end || (head + 1..end).contains(&self.entry) {
            return None;
        }

        depth = depth.max(redirect_region.depth).max(default_region.depth);
        let mut logical_cases = Vec::with_capacity(arm_count);
        let mut shared_probe = None;
        let mut arm = redirect + 1;
        let mut nested = false;
        for group in probes.chunk_by(|left, right| left.arm == right.arm) {
            let region = self.region(arm)?;
            if arm >= default
                || region.end > default
                || group[0].arm != arm
                || !graph
                    .predecessors(arm)
                    .iter()
                    .copied()
                    .eq(group.iter().map(|probe| probe.block))
            {
                return None;
            }
            if explicit_exits
                .get(&arm)
                .is_some_and(|proof| proof.end == region.end && proof.join == join)
            {
                nested = true;
            } else {
                self.raw_ladder_region(arm)?;
                if !self.direct_join(layout, arm, join) {
                    return None;
                }
            }
            if group.len() == 2 {
                shared_probe = Some(group[0].block);
            }
            logical_cases.push((group[0].block, arm));
            depth = depth.max(region.depth);
            arm = region.end;
        }
        if arm != default {
            return None;
        }

        let explicit_exit = if edge.is_some() {
            if !self.direct_join(layout, default, join) {
                return None;
            }
            Some(ExplicitExit { end, join })
        } else {
            let last = self.blocks.instructions[default].end - 1;
            if join != end
                || self.region(join).is_none()
                || !layout.falls_through(last)
                || layout.successors(last) != [self.blocks.instructions[join].start]
            {
                return None;
            }
            None
        };
        let exit = if nested || explicit_exit.is_some() {
            // Keep explicit transfers inside each arm. An enclosing ladder
            // must have a proof for the whole region, not just this exit.
            Exit::Opaque
        } else {
            Exit::Next {
                target: join,
                edge: None,
            }
        };
        let node_count = self.ast.stmts.len().saturating_add(self.ast.exprs.len());
        // Two blocks per logical case. The shared pair adds up to two
        // expressions and an If. Leave room for finish and the root block.
        let fold_nodes = if shared_probe.is_some() { 3 } else { 0 };
        let reserve = self.regions.len() + 2 * arm_count + fold_nodes + 1;
        if node_count.saturating_add(reserve) > Limits::default().max_nodes {
            return None;
        }
        // Allow for the if and its arm block at each level.
        let depth = depth + 2 * arm_count;
        (depth <= MAX_REGION_DEPTH).then_some(Ladder {
            cases: logical_cases,
            redirect,
            shared_probe,
            end,
            exit,
            depth,
            explicit_exit,
        })
    }

    fn raw_ladder_region(&self, block: usize) -> Option<&Region> {
        // Each certified child already checked its own raw blocks. Checking
        // here avoids scanning a candidate's as-yet unproved whole span.
        self.linear_layout_region(block)
            .filter(|_| self.loop_ends[block].is_none())
    }

    fn stack_ladder_probe(&self, layout: &Layout<'_>, at: usize, first: bool) -> Option<Probe> {
        let region = self.region(at)?;
        let Exit::Branch {
            taken,
            fallthrough,
            fallthrough_edge: None,
            clauses: 1,
            ..
        } = region.exit
        else {
            return None;
        };
        let span = &self.blocks.instructions[at];
        if fallthrough != at + 1 || (!first && span.len() != 2) {
            return None;
        }
        let [.., compare, jump] = &layout.function.instructions[span.clone()] else {
            return None;
        };
        let arm_va = layout.va(self.blocks.instructions[taken].start);
        let next_va = layout.va(self.blocks.instructions[fallthrough].start);
        if !matches!(
            jump.operation,
            Operation::Branch { condition: Condition::Equal, target_va, fallthrough_va }
                if target_va == arm_va && fallthrough_va == next_va
        ) || jump.source.next_va() != Some(next_va)
            || compare.source.next_va() != Some(jump.source.va)
        {
            return None;
        }
        let Operation::Compare {
            left: Value::Read { location },
            operator: Alu::Subtract,
            right:
                Value::Immediate {
                    width: Width::W32,
                    bits,
                },
            flags: FlagEffects::Arithmetic,
        } = compare.operation
        else {
            return None;
        };
        let Location::Memory {
            address,
            width: Width::W32,
        } = location
        else {
            return None;
        };
        let Address {
            width: AddressWidth::W64,
            base: Some(Gpr::Rsp),
            index: None,
            scale: 1,
            displacement,
        } = address
        else {
            return None;
        };

        // Keep the native compare, including its load and flag effects, at
        // the exact point it ran before the branch.
        if !region.statements.iter().any(|id| {
            let StmtKind::Eval(expr) = self.ast.stmts[id.0 as usize].kind else {
                return false;
            };
            matches!(
                &self.ast.exprs[expr.0 as usize].kind,
                ExprKind::Intrinsic {
                    native: Some(NativeIntrinsic::IntegerEffect { source, operation }),
                    ..
                } if *source == compare.source && operation.as_ref() == &compare.operation
            )
        }) {
            return None;
        }
        Some(Probe {
            block: at,
            arm: taken,
            displacement,
            immediate: bits & u64::from(u32::MAX),
        })
    }
}
