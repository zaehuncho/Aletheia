//! Verify the native dispatch domain independently of C setup elision.

use super::ast::check::{Reference, statement_refs};
use super::ast::{
    Case, ExprKind, FunctionAst, LabelId, NativeIntrinsic, Role, Stmt, StmtId, StmtKind,
    UnresolvedKind,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::proven_constant;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::liveness::RegSet;
use crate::ir::{Location, Operation, Register, RegisterPart, Target};
use crate::switches::{self, JumpTable};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Dispatch {
    pub(super) compare: usize,
    pub(super) guard: usize,
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) selector: Location,
}

pub(super) fn prove(table: &JumpTable, layout: &Layout<'_>, ssa: &Ssa) -> Option<Dispatch> {
    prove_with_calls(table, layout, ssa, &BTreeMap::new())
}

fn prove_with_calls(
    table: &JumpTable,
    layout: &Layout<'_>,
    ssa: &Ssa,
    calls: &BTreeMap<u64, RegSet>,
) -> Option<Dispatch> {
    let instructions = &layout.function.instructions;
    let (compare, guard, end) = (
        layout.index(table.compare_va?)?,
        layout.index(table.guard_va?)?,
        layout.index(table.dispatch_va)?,
    );
    if compare + 1 != guard
        || !layout.falls_through(compare)
        || !layout.has_incoming(guard, &[compare])
    {
        return None;
    }
    let range = switches::guarded_operations(
        &instructions[compare].operation,
        &instructions[guard].operation,
    )?;
    let start = layout.index(range.setup_va)?;
    let default = layout.index(range.default_va)?;
    if !range.matches_selector(table, &instructions[start])
        || table.default_va != Some(range.default_va)
        || range.count != table.cases.len()
        || start > end
        || end - start >= switches::MAX_SETUP_INSTRUCTIONS
        || (start..=end).contains(&default)
        || (start..=end).contains(&compare)
        || (start..=end).contains(&guard)
        || table.cases.iter().any(|case| {
            layout.index(case.target_va).is_none_or(|target| {
                target == compare || target == guard || (start..=end).contains(&target)
            })
        })
        || (start..end).any(|at| !layout.falls_through(at) || !layout.has_incoming(at + 1, &[at]))
    {
        return None;
    }
    let symbolic_start = start + usize::from(table.stack_state.is_some());
    if symbolic_start > end {
        return None;
    }
    let Operation::Jump {
        target: Target::Indirect { location },
    } = instructions[end].operation
    else {
        return None;
    };
    let definition = compare
        .checked_sub(1)
        .filter(|&prior| layout.falls_through(prior) && layout.has_incoming(compare, &[prior]))
        .map(|prior| &instructions[prior].operation);
    let incoming = |index| {
        (layout.va(index) != layout.function.entry_va)
            .then_some(layout.predecessors[index].as_slice())
    };
    let operation = |index: usize| Some(instructions[index].operation.clone());
    let instruction = |index: usize| {
        let instruction = &instructions[index];
        Some((
            instruction.source.va,
            instruction.source.next_va()?,
            instruction.operation.clone(),
        ))
    };
    let shared_setup = switches::guarded_setup(start, guard, &range, incoming, instruction)?;
    if table.setup_capture_va != shared_setup.then_some(range.setup_va) {
        return None;
    }
    let full_index = if shared_setup {
        table.selector.part == RegisterPart::Full64
    } else {
        table.stack_state.is_some()
            || switches::full_guarded_index(
                table.selector,
                definition,
                compare,
                incoming,
                operation,
            )?
    };
    let setup = &instructions[symbolic_start..end];
    let dispatch = &instructions[symbolic_start..=end];
    switches::projects_dispatch(table, setup, location, full_index, |parent| {
        let table_base = || {
            dispatch.iter().any(|instruction| {
                switches::table_memory_bases(&instruction.operation).contains(&Some(parent))
            })
        };
        if shared_setup {
            return table_base()
                .then(|| switches::reaching_table_base(start, parent, incoming, operation, calls))
                .flatten();
        }
        proven_constant(
            layout,
            ssa,
            compare,
            Register {
                parent,
                part: RegisterPart::Full64,
            },
        )
        .map(|(bits, _)| bits)
        .or_else(|| {
            if !table_base() {
                return None;
            }
            switches::reaching_table_base(compare, parent, incoming, operation, calls)
        })
    })
    .then_some(Dispatch {
        compare,
        guard,
        start,
        end,
        selector: range.selector,
    })
}

pub(super) fn finish_evidence_tables(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    ssa: &Ssa,
    call_image: Option<switches::CallImage<'_>>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    if layout.function.jump_tables.is_empty() || layout.overlapping {
        return Ok(false);
    }
    let mut proved = BTreeSet::new();
    let mut calls = switches::CallPreservation::new(call_image);
    let mut checked_calls = false;
    for table in &layout.function.jump_tables {
        cancel.check()?;
        let mut dispatch = prove_with_calls(table, layout, ssa, &calls.checked);
        if dispatch.is_none() && !checked_calls {
            checked_calls = true;
            calls.include(
                layout
                    .function
                    .instructions
                    .iter()
                    .filter_map(|instruction| {
                        let Operation::Call {
                            target: Target::Direct { va },
                            ..
                        } = instruction.operation
                        else {
                            return None;
                        };
                        Some(va)
                    }),
                cancel,
            )?;
            if !calls.checked.is_empty() {
                dispatch = prove_with_calls(table, layout, ssa, &calls.checked);
            }
        }
        if dispatch.is_some() {
            proved.insert(table.dispatch_va);
        }
    }
    // Only visit active nodes. The arena also contains the original
    // switches that region reduction replaced.
    let mut seen = vec![false; ast.stmts.len()];
    let mut pending = vec![ast.body];
    let mut closed = BTreeSet::new();
    let mut grouped = Vec::new();
    while let Some(id) = pending.pop() {
        cancel.check()?;
        if std::mem::replace(&mut seen[id.0 as usize], true) {
            continue;
        }
        let kind = &ast.stmts[id.0 as usize].kind;
        statement_refs(kind, |reference| {
            cancel.check()?;
            if let Reference::Statement(child) = reference {
                pending.push(child);
            }
            Ok(())
        })?;
        let StmtKind::Switch {
            selector,
            cases,
            default: Some(default),
            guard,
        } = kind
        else {
            continue;
        };
        let ExprKind::Intrinsic {
            native: Some(NativeIntrinsic::JumpTable { table, .. }),
            ..
        } = &ast.exprs[selector.0 as usize].kind
        else {
            continue;
        };
        if let Some(groups) = BranchGroups::plan(ast, table, cases, cancel)? {
            grouped.push((id, groups));
        }
        if !proved.contains(&table.dispatch_va) || cases.len() != table.cases.len() {
            continue;
        }
        // Structured bodies can order cases by target address. Require
        // every index once without reordering their fallthrough.
        let mut covered = vec![false; cases.len()];
        let mut complete = true;
        for case in cases {
            cancel.check()?;
            let index = usize::try_from(case.first).ok();
            let Some(index) = index.filter(|&index| index < covered.len()) else {
                complete = false;
                break;
            };
            if case.last.is_some() || std::mem::replace(&mut covered[index], true) {
                complete = false;
                break;
            }
        }
        let fallback = guard.as_ref().map_or(*default, |guard| guard.unresolved);
        if complete
            && matches!(
                ast.stmts[fallback.0 as usize].kind,
                StmtKind::Unresolved { kind: UnresolvedKind::IndirectTransfer, va, .. }
                    if va == table.dispatch_va
            )
        {
            closed.insert(fallback.0 as usize);
        }
    }
    let resolved_default = !closed.is_empty();
    for id in closed {
        cancel.check()?;
        ast.stmts[id].kind = StmtKind::Block(Vec::new());
        ast.metrics.unresolved_transfers = ast.metrics.unresolved_transfers.saturating_sub(1);
    }
    for (owner, groups) in grouped {
        cancel.check()?;
        let StmtKind::Switch { cases, .. } = &mut ast.stmts[owner.0 as usize].kind else {
            unreachable!("planned native switch");
        };
        *cases = groups.cases;
        ast.metrics.gotos -= groups.aliases.len() as u32;
        for id in groups.aliases {
            cancel.check()?;
            // An alias keeps its original dispatch origin even when its
            // label now shares the following case's branch.
            ast.stmts[id.0 as usize].kind = StmtKind::Block(Vec::new());
        }
    }
    if ast.metrics.gotos == 0 {
        ast.metrics.fallback_regions.clear();
    }
    Ok(resolved_default)
}

struct BranchGroups {
    cases: Vec<Case>,
    aliases: Vec<StmtId>,
}

impl BranchGroups {
    fn plan(
        ast: &FunctionAst,
        table: &JumpTable,
        cases: &[Case],
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        if cases.len() != table.cases.len() {
            return Ok(None);
        }
        let mut by_label = BTreeMap::<u32, usize>::new();
        let mut groups = Vec::<Vec<&Case>>::new();
        for (case, row) in cases.iter().zip(&table.cases) {
            cancel.check()?;
            let Some((statement, label)) = anchored_case_goto(ast, table, case) else {
                return Self::adjacent(ast, table, cases, cancel);
            };
            if case.first != u64::from(row.index) {
                return Self::adjacent(ast, table, cases, cancel);
            }
            let index = *by_label.entry(label.0).or_insert(groups.len());
            if index == groups.len() {
                groups.push(vec![case]);
            } else {
                // The surviving branch carries the same reason and origins
                // for every selector in its group.
                if *statement != ast.stmts[groups[index][0].body.0 as usize] {
                    return Self::adjacent(ast, table, cases, cancel);
                }
                groups[index].push(case);
            }
        }
        if groups.len() == cases.len() {
            return Ok(None);
        }
        let mut result = Self {
            cases: Vec::with_capacity(cases.len()),
            aliases: Vec::with_capacity(cases.len() - groups.len()),
        };
        for group in groups {
            let (transfer, aliases) = group.split_last().expect("nonempty branch group");
            for case in aliases {
                cancel.check()?;
                result.aliases.push(case.body);
                result.cases.push((*case).clone());
            }
            result.cases.push((*transfer).clone());
        }
        Ok(Some(result))
    }

    fn adjacent(
        ast: &FunctionAst,
        table: &JumpTable,
        cases: &[Case],
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        // A mixed switch can have case-body fallthrough. Keep its ordering
        // and share only adjacent terminal jumps with identical evidence.
        let mut aliases = Vec::new();
        for pair in cases.windows(2) {
            let [first, second] = pair else {
                unreachable!()
            };
            cancel.check()?;
            if first.body != second.body
                && let Some((first_branch, _)) = anchored_case_goto(ast, table, first)
                && let Some((second_branch, _)) = anchored_case_goto(ast, table, second)
                && first_branch == second_branch
            {
                aliases.push(first.body);
            }
        }
        Ok((!aliases.is_empty()).then(|| Self {
            cases: cases.to_vec(),
            aliases,
        }))
    }
}

fn anchored_case_goto<'a>(
    ast: &'a FunctionAst,
    table: &JumpTable,
    case: &Case,
) -> Option<(&'a Stmt, LabelId)> {
    let row = table.cases.get(usize::try_from(case.first).ok()?)?;
    let statement = &ast.stmts[case.body.0 as usize];
    let StmtKind::Goto { label, .. } = statement.kind else {
        return None;
    };
    (case.last.is_none()
        && case.first == u64::from(row.index)
        && ast.labels[label.0 as usize].va == Some(row.target_va)
        && matches!(statement.origins.as_slice(), [origin]
            if origin.va == table.dispatch_va && origin.role == Role::Controls)
        && statement.duplicate_of.is_none()
        && statement.native_stack_adjust.is_none())
    .then_some((statement, label))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::ast::{
        AST_SCHEMA_VERSION, FallbackReason, Label, Metrics, Origin, Signature,
    };
    use crate::ir::{Gpr, SCHEMA_VERSION};
    use crate::switches::Encoding;

    #[test]
    fn mixed_table_groups_only_adjacent_identical_jumps() {
        let goto = |label| StmtKind::Goto {
            label: LabelId(label),
            reason: FallbackReason::FlatRendering,
        };
        let kinds = [
            StmtKind::Break { label: None },
            goto(0),
            goto(0),
            StmtKind::Continue { label: None },
            goto(0),
            goto(1),
            goto(1),
            goto(0),
        ];
        let mut ast = FunctionAst {
            schema_version: AST_SCHEMA_VERSION,
            ir_schema_version: SCHEMA_VERSION,
            entry_va: 10,
            signature: Signature {
                name: "switch_fixture".into(),
                result: None,
                unresolved_result: false,
                integer_result: None,
                scalar_result: None,
                parameters: Vec::new(),
            },
            variables: Vec::new(),
            register_flow: None,
            labels: vec![
                Label {
                    name: "first".into(),
                    va: Some(40),
                },
                Label {
                    name: "second".into(),
                    va: Some(50),
                },
            ],
            stmts: kinds
                .into_iter()
                .map(|kind| Stmt {
                    kind,
                    origins: vec![Origin {
                        va: 20,
                        role: Role::Controls,
                    }],
                    duplicate_of: None,
                    native_stack_adjust: None,
                })
                .collect(),
            exprs: Vec::new(),
            body: StmtId(0),
            elided: Vec::new(),
            metrics: Metrics::default(),
            passes: Vec::new(),
            diagnostics: Vec::new(),
        };
        let cases: Vec<_> = (0..8)
            .map(|index| Case {
                first: u64::from(index),
                last: None,
                body: StmtId(index),
            })
            .collect();
        let table = JumpTable {
            dispatch_va: 20,
            compare_va: None,
            guard_va: None,
            default_va: None,
            stack_state: None,
            setup_capture_va: None,
            selector: Register {
                parent: Gpr::Rax,
                part: RegisterPart::Full64,
            },
            table_va: 100,
            encoding: Encoding::PreferredVa64,
            cases: [30_u64, 40, 40, 30, 40, 50, 50, 40]
                .into_iter()
                .enumerate()
                .map(|(index, target_va)| switches::Case {
                    index: index as u32,
                    entry_va: 100 + index as u64 * 8,
                    entry_rva: 100 + index as u32 * 8,
                    file_offset: index * 8,
                    bytes: target_va.to_le_bytes().to_vec(),
                    target_va,
                    remap: None,
                })
                .collect(),
            outside_loader_slots: true,
        };
        let plan = |ast: &FunctionAst| {
            BranchGroups::plan(ast, &table, &cases, Cancellation::NEVER)
                .unwrap()
                .unwrap()
        };
        let grouped = plan(&ast);
        assert_eq!(grouped.cases, cases);
        assert_eq!(grouped.aliases, [StmtId(1), StmtId(5)]);

        ast.stmts[5].origins[0].va = 21;
        assert_eq!(plan(&ast).aliases, [StmtId(1)]);
    }
}
