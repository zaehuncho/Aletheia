//! Lay out validated Win64 exception regions and their native handler code.

use std::ops::Range;

use super::ast::check::{Reference, expression_refs, statement_refs};
use super::ast::{
    self, ExceptionFilter, ExceptionHandler, FunctionAst, Handler, HandlerKind, StmtId, StmtKind,
};
use super::native::lift_handler;
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::{self, CodeRegion, DisassemblyLimits, Instruction};
use crate::ir::flow::Layout;
use crate::pe::{self, PeInfo, X64FunctionRange, cxx_eh, seh};

const MAX_HANDLER_BYTES: u32 = 512;
const MAX_HANDLER_INSTRUCTIONS: usize = 64;
const MAX_HANDLER_ENTRIES: usize = 32;
const MAX_SPAN_WORK: usize = 200_000;

struct Region {
    span: Range<u64>,
    handlers: Vec<HandlerPlan>,
}

struct HandlerPlan {
    kind: HandlerKind,
    record_rva: u32,
    entry_rva: u32,
    filter_rva: Option<u32>,
}

struct Item {
    id: StmtId,
    span: Option<Range<u64>>,
}

enum Fragment {
    Lifted(Box<FunctionAst>),
    Assembly(Vec<Instruction>),
}

pub(super) fn structure(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    (raw, image, ranges): (&[u8], &PeInfo, &[X64FunctionRange]),
    outline: Range<usize>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    if layout.overlapping || image.machine != 0x8664 {
        return Ok(false);
    }
    let Some(mut regions) = regions(layout, (raw, image, ranges), cancel)? else {
        return Ok(false);
    };
    let mut entries: Vec<_> = regions
        .iter()
        .flat_map(|region| &region.handlers)
        .flat_map(|handler| {
            [Some(handler.entry_rva), handler.filter_rva]
                .into_iter()
                .flatten()
        })
        .collect();
    if entries.is_empty() || entries.len() > MAX_HANDLER_ENTRIES {
        return Ok(false);
    }
    entries.sort_unstable();
    entries.dedup();
    let mut fragments = std::collections::BTreeMap::new();
    for &entry in &entries {
        let Some(code) = fragment(layout, (raw, image, ranges), &entries, entry, cancel)? else {
            return Ok(false);
        };
        let fragment = match lift_handler(image.image_base, &code, cancel)? {
            Some(ast) => Fragment::Lifted(Box::new(ast)),
            None => Fragment::Assembly(code),
        };
        fragments.insert(entry, fragment);
    }

    let StmtKind::Block(root) = &ast.stmts[ast.body.0 as usize].kind else {
        return Ok(false);
    };
    if outline.end > root.len() {
        return Ok(false);
    }
    let mut items = Vec::new();
    let mut pending: Vec<_> = root
        .iter()
        .enumerate()
        .rev()
        .filter_map(|(i, &id)| (!outline.contains(&i)).then_some(id))
        .collect();
    let mut budget = MAX_SPAN_WORK;
    while let Some(id) = pending.pop() {
        cancel.check()?;
        let statement = &ast.stmts[id.0 as usize];
        if let StmtKind::Block(children) = &statement.kind
            && statement.origins.is_empty()
            && statement.duplicate_of.is_none()
            && statement.native_stack_adjust.is_none()
        {
            pending.extend(children.iter().rev().copied());
        } else {
            let Some(span) = statement_span(ast, layout, id, &mut budget, cancel)? else {
                return Ok(false);
            };
            items.push(Item { id, span });
        }
    }

    let initial_stmts = ast.stmts.len();
    let mut bodies = Vec::new();
    // Install inner regions before their containing regions. The stable sort
    // preserves scope-table priority when the spans are identical.
    regions.sort_by_key(|region| region.span.end - region.span.start);
    for region in regions {
        cancel.check()?;
        let Some(body) = body_indices(&items, &region.span) else {
            ast.stmts.truncate(initial_stmts);
            return Ok(false);
        };
        let mut handlers = Vec::new();
        for handler in region.handlers {
            cancel.check()?;
            let body = push(ast, StmtKind::Block(Vec::new()), None);
            bodies.push((body, handler.entry_rva));
            let filter = handler.filter_rva.map(|rva| {
                let body = push(ast, StmtKind::Block(Vec::new()), None);
                bodies.push((body, rva));
                ExceptionFilter {
                    entry_va: image.image_base + u64::from(rva),
                    body,
                }
            });
            handlers.push(Handler {
                kind: handler.kind,
                filter: None,
                body,
                native: Some(ExceptionHandler {
                    record_va: image.image_base + u64::from(handler.record_rva),
                    entry_va: image.image_base + u64::from(handler.entry_rva),
                    filter,
                }),
            });
        }
        let children = items[body.clone()].iter().map(|item| item.id).collect();
        let body_id = push(ast, StmtKind::Block(children), None);
        let id = push(
            ast,
            StmtKind::Try {
                body: body_id,
                handlers,
            },
            Some(region.span.start),
        );
        items.splice(
            body,
            [Item {
                id,
                span: Some(region.span),
            }],
        );
    }
    let initial_exprs = ast.exprs.len();
    let initial_labels = ast.labels.len();
    let initial_elided = ast.elided.len();
    let initial_diagnostics = ast.diagnostics.len();
    for (placeholder, entry) in bodies {
        cancel.check()?;
        let fragment_body = match &fragments[&entry] {
            Fragment::Lifted(fragment) => ast::compact::append_fragment(ast, fragment, cancel)?,
            Fragment::Assembly(code) => assembly_fragment(ast, code),
        };
        ast.stmts[placeholder.0 as usize].kind = StmtKind::Block(vec![fragment_body]);
    }
    let replacement = StmtKind::Block(items.into_iter().map(|item| item.id).collect());
    let old = std::mem::replace(&mut ast.stmts[ast.body.0 as usize].kind, replacement);
    if !ast::check::validate_with_limits(
        ast,
        Some(layout.function),
        ast::check::Limits::default(),
        cancel,
    )?
    .is_empty()
    {
        ast.stmts[ast.body.0 as usize].kind = old;
        ast.stmts.truncate(initial_stmts);
        ast.exprs.truncate(initial_exprs);
        ast.labels.truncate(initial_labels);
        ast.elided.truncate(initial_elided);
        ast.diagnostics.truncate(initial_diagnostics);
        return Ok(false);
    }
    super::structure::clean_labels(ast, cancel)?;
    Ok(true)
}

fn regions(
    layout: &Layout<'_>,
    (raw, image, ranges): (&[u8], &PeInfo, &[X64FunctionRange]),
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<Region>>, Cancelled> {
    if image.image_base.checked_add(u64::from(u32::MAX)).is_none() {
        return Ok(None);
    }
    let va = |rva: u32| image.image_base + u64::from(rva);
    let mut plans = Vec::new();
    if let Some(table) = &layout.function.seh {
        for scope in &table.scopes {
            cancel.check()?;
            let (kind, entry_rva, filter_rva) = match scope.action {
                seh::Action::Except {
                    filter_rva,
                    landing_rva,
                } => (HandlerKind::Except, landing_rva, filter_rva),
                seh::Action::Finally { funclet_rva } => (HandlerKind::Finally, funclet_rva, None),
            };
            plans.push(Region {
                span: va(scope.begin_rva)..va(scope.end_rva),
                handlers: vec![HandlerPlan {
                    kind,
                    entry_rva,
                    filter_rva,
                    record_rva: scope.record_rva,
                }],
            });
        }
    }
    if let Some(table) = &layout.function.cxx_eh {
        for block in &table.try_blocks {
            cancel.check()?;
            let mut protected = table
                .regions
                .iter()
                .filter(|region| (block.low_state..=block.high_state).contains(&region.state));
            let Some(first) = protected.next() else {
                return Ok(None);
            };
            let mut last = first.end_rva;
            let mut unwind = std::collections::BTreeSet::new();
            let mut include_cleanup = |region: &cxx_eh::Region| {
                unwind.extend(region.edges.iter().filter_map(|edge| {
                    (edge.role == cxx_eh::EdgeKind::Cleanup)
                        .then_some((edge.target_record_rva, edge.target_rva))
                }));
            };
            include_cleanup(first);
            for region in protected {
                cancel.check()?;
                if region.begin_rva != last {
                    return Ok(None);
                }
                last = region.end_rva;
                include_cleanup(region);
            }
            let mut handlers = Vec::new();
            for catch in &block.handlers {
                cancel.check()?;
                let ty = catch
                    .type_descriptor_rva
                    .map(|rva| catch_type(raw, image, rva));
                handlers.push(HandlerPlan {
                    kind: HandlerKind::Catch { ty },
                    record_rva: block.record_rva,
                    entry_rva: catch.target_rva,
                    filter_rva: None,
                });
            }
            handlers.extend(
                unwind
                    .into_iter()
                    .map(|(record_rva, entry_rva)| HandlerPlan {
                        kind: HandlerKind::Unwind,
                        record_rva,
                        entry_rva,
                        filter_rva: None,
                    }),
            );
            if handlers.is_empty() {
                return Ok(None);
            }
            plans.push(Region {
                span: va(first.begin_rva)..va(last),
                handlers,
            });
        }
    }
    let instructions = &layout.function.instructions;
    for plan in &plans {
        cancel.check()?;
        let Some(first) = layout.index(plan.span.start) else {
            return Ok(None);
        };
        let end = instructions.partition_point(|row| row.source.va < plan.span.end);
        if end <= first {
            return Ok(None);
        }
        let last = &instructions[end - 1];
        let Some(last_end) = last.source.next_va() else {
            return Ok(None);
        };
        // Optimized C++ tables can extend a state to the runtime range's
        // end, past the ordinary return. That suffix has no ordinary body.
        let terminal_suffix = layout.function.cxx_eh.is_some()
            && end == instructions.len()
            && last_end < plan.span.end
            && matches!(last.operation, crate::ir::Operation::Return { .. })
            && ranges.iter().any(|range| {
                va(range.end_rva) == plan.span.end && va(range.start_rva) <= plan.span.start
            });
        if last_end != plan.span.end && !terminal_suffix {
            return Ok(None);
        }
        for (at, instruction) in instructions.iter().enumerate().take(end).skip(first + 1) {
            cancel.check()?;
            if instruction.source.va == layout.function.entry_va
                || layout.predecessors[at]
                    .iter()
                    .any(|pred| !(first..end).contains(pred))
            {
                return Ok(None);
            }
        }
    }
    Ok(Some(plans))
}

fn catch_type(raw: &[u8], image: &PeInfo, descriptor: u32) -> ast::TypeRef {
    // The two pointer-sized TypeDescriptor fields precede the decorated name.
    let name = descriptor
        .checked_add(16)
        .and_then(|rva| pe::rva_range(&image.sections, image.size_of_headers, rva, 3, raw.len()))
        .map(|(offset, _)| &raw[offset..offset + 3]);
    let display = if name == Some(b".H\0") {
        "int".into()
    } else {
        format!("type_at_{descriptor:x}")
    };
    super::lower::display_type(display)
}

fn statement_span(
    ast: &FunctionAst,
    layout: &Layout<'_>,
    id: StmtId,
    budget: &mut usize,
    cancel: Cancellation<'_>,
) -> Result<Option<Option<Range<u64>>>, Cancelled> {
    let mut span: Option<Range<u64>> = None;
    let mut pending = vec![Reference::Statement(id)];
    while let Some(reference) = pending.pop() {
        cancel.check()?;
        let Some(left) = budget.checked_sub(1) else {
            return Ok(None);
        };
        *budget = left;
        let mut visit = |child| {
            if matches!(child, Reference::Statement(_) | Reference::Expression(_)) {
                pending.push(child);
            }
            Ok(())
        };
        let (origins, label) = match reference {
            Reference::Statement(id) => {
                let stmt = &ast.stmts[id.0 as usize];
                statement_refs(&stmt.kind, &mut visit)?;
                let label = match stmt.kind {
                    StmtKind::Label(label) => ast.labels[label.0 as usize].va,
                    _ => None,
                };
                (&stmt.origins, label)
            }
            Reference::Expression(id) => {
                let expr = &ast.exprs[id.0 as usize];
                expression_refs(&expr.kind, &mut visit)?;
                (&expr.origins, None)
            }
            _ => unreachable!("only statements and expressions have origin spans"),
        };
        for va in origins.iter().map(|origin| origin.va).chain(label) {
            if let Some(at) = layout.index(va)
                && let Some(end) = layout.function.instructions[at].source.next_va()
            {
                let extent = span.get_or_insert(va..end);
                extent.start = extent.start.min(va);
                extent.end = extent.end.max(end);
            }
        }
    }
    Ok(Some(span))
}

fn body_indices(items: &[Item], region: &Range<u64>) -> Option<Range<usize>> {
    let mut body: Option<Range<usize>> = None;
    for (index, item) in items.iter().enumerate() {
        if let Some(span) = &item.span
            && span.start < region.end
            && region.start < span.end
        {
            if span.start < region.start || span.end > region.end {
                return None;
            }
            let indices = body.get_or_insert(index..index);
            if indices.end != index {
                return None;
            }
            indices.end += 1;
        }
    }
    let indices = body?;
    (items[indices.start].span.as_ref()?.start == region.start).then_some(indices)
}

fn fragment(
    layout: &Layout<'_>,
    (raw, image, ranges): (&[u8], &PeInfo, &[X64FunctionRange]),
    entries: &[u32],
    entry: u32,
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<Instruction>>, Cancelled> {
    let base = image.image_base + u64::from(entry);
    let ordinary = &layout.function.instructions;
    let next = ordinary.partition_point(|row| row.source.va < base);
    if next.checked_sub(1).is_some_and(|prior| {
        ordinary[prior]
            .source
            .next_va()
            .is_some_and(|end| end > base)
    }) || ordinary.get(next).is_some_and(|row| row.source.va == base)
    {
        return Ok(None);
    }
    let mut owners = ranges
        .iter()
        .filter(|range| (range.start_rva..range.end_rva).contains(&entry));
    let owner = owners.next();
    if owners.next().is_some() {
        return Ok(None);
    }
    let mut end = entry.saturating_add(MAX_HANDLER_BYTES);
    if let Some(owner) = owner {
        end = end.min(owner.end_rva);
    }
    for range in ranges {
        cancel.check()?;
        if entry < range.start_rva {
            end = end.min(range.start_rva);
        }
    }
    if let Some(&other) = entries.iter().find(|&&rva| rva > entry) {
        end = end.min(other);
    }
    if let Some(rva) = ordinary.get(next).and_then(|row| row.source.rva) {
        end = end.min(rva);
    }
    let mut sections = image
        .sections
        .iter()
        .filter(|section| section.contains_rva(entry));
    let Some(section) = sections.next() else {
        return Ok(None);
    };
    if !section.executable
        || sections.next().is_some()
        || image
            .sections
            .iter()
            .any(|other| (entry + 1..end).contains(&other.vaddr))
    {
        return Ok(None);
    }
    let Some((offset, backing_end)) =
        pe::rva_range(&image.sections, image.size_of_headers, entry, 1, raw.len())
    else {
        return Ok(None);
    };
    let Some(size) = end.checked_sub(entry).filter(|&size| size != 0) else {
        return Ok(None);
    };
    let size = (size as usize).min(backing_end - offset);
    let decoded = disasm::disassemble_regions_cancellable(
        &[CodeRegion {
            base,
            bytes: &raw[offset..offset + size],
        }],
        &[base],
        64,
        DisassemblyLimits {
            max_instructions: MAX_HANDLER_INSTRUCTIONS,
            max_decode_attempts: MAX_HANDLER_INSTRUCTIONS * 2,
            max_work_items: MAX_HANDLER_INSTRUCTIONS * 2,
            follow_calls: false,
        },
        cancel,
    )?;
    let code = decoded.instructions;
    if !decoded.diagnostics.complete
        || decoded.diagnostics.invalid_instructions != 0
        || code.is_empty()
    {
        return Ok(None);
    }
    let known = |va| {
        code.binary_search_by_key(&va, |instruction| instruction.address)
            .is_ok()
            || layout.index(va).is_some()
    };
    let outside_fragment = |va| {
        let next = ordinary.partition_point(|row| row.source.va < va);
        !(base..base + size as u64).contains(&va)
            && !next
                .checked_sub(1)
                .is_some_and(|prior| ordinary[prior].source.next_va().is_some_and(|end| end > va))
            && va
                .checked_sub(image.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
                .is_some_and(|rva| seh::decode_code(raw, image, rva).is_some())
    };
    let mut prior_end = base;
    for instruction in &code {
        cancel.check()?;
        if instruction.address < prior_end {
            return Ok(None);
        }
        prior_end = instruction.end();
        // A direct tail jump to separately mapped code is part of the
        // fragment. Its destination stays separate.
        if (instruction.is_jmp || instruction.is_cond_jmp)
            && !instruction.target.is_some_and(|va| {
                known(va) || instruction.is_direct_near_jump && outside_fragment(va)
            })
            || !instruction.is_ret && !instruction.is_jmp && !known(prior_end)
        {
            return Ok(None);
        }
    }
    Ok(Some(code))
}

fn assembly_fragment(ast: &mut FunctionAst, code: &[Instruction]) -> StmtId {
    let mut children = Vec::with_capacity(code.len());
    for line in code {
        let va = line.address;
        let evidence = format!("asm {{ {} {} }}", line.mnemonic, line.op_str);
        children.push(push(
            ast,
            StmtKind::Asm {
                va,
                evidence: Some(evidence),
            },
            Some(va),
        ));
    }
    push(ast, StmtKind::Block(children), None)
}

fn push(ast: &mut FunctionAst, kind: StmtKind, va: Option<u64>) -> StmtId {
    let id = StmtId(ast.stmts.len() as u32);
    ast.stmts.push(ast::Stmt {
        kind,
        origins: va
            .into_iter()
            .map(|va| ast::Origin {
                va,
                role: ast::Role::Evidence,
            })
            .collect(),
        duplicate_of: None,
        native_stack_adjust: None,
    });
    id
}
