//! Static MSVC runtime anchors and instruction spans in PE images.

use crate::{
    analysis::AnalysisSnapshot,
    cancellation::{Cancellation, Cancelled},
    identify::{
        catalog::SetCollection,
        matcher::{self, Budget, Match, Matcher},
    },
    pe::{
        self, PeInfo,
        metadata::{GuardPointer, Span},
    },
    triage::{ReferenceScan, evidence},
};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;

const MAX_UNWIND_RECORDS: usize = 4_096;
const MAX_EVIDENCE_PER_ANCHOR: usize = 32;
const MAX_SCAFFOLDING: usize = 8_192;
const MAX_ENTRY_CHAIN_FUNCTIONS: usize = 32;
const MAX_ENTRY_CHAIN_DEPTH: usize = 2;
const MAX_LOCAL_INSTRUCTIONS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    SecurityCookie,
    StackCookieCheck,
    StackCookieInit,
    CfgCheckSlot,
    CfgDispatchSlot,
    CfgCheckNop,
    CfgDispatchNop,
    StackProbe,
    ExceptionHandler,
    CSpecificHandler,
    GsHandlerCheck,
    GsHandlerCheckSeh,
    GsHandlerCheckEh4,
    CxxFrameHandler3,
    CxxFrameHandler4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaffoldingRole {
    CookieSetup,
    CookieCheck,
    CfgCheck,
    CfgDispatchCall,
    StackProbe,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub role: Role,
    pub rva: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
    pub evidence: Vec<Span>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scaffolding {
    pub role: ScaffoldingRole,
    pub span: Span,
    pub target_rva: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub reference_scan: ReferenceScan,
    pub checked_unwind_records: usize,
    pub rejected_unwind_records: usize,
    pub omitted_unwind_records: usize,
    pub omitted_anchor_evidence: usize,
    pub omitted_scaffolding: usize,
    pub entry_chain_budget_reached: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub anchors: Vec<Anchor>,
    pub scaffolding: Vec<Scaffolding>,
    pub coverage: Coverage,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy)]
struct Op {
    rva: u32,
    span: Span,
    insn: Instruction,
}

struct View<'a> {
    raw: &'a [u8],
    pe: &'a PeInfo,
    bits: u32,
    ops: Vec<Op>,
    entries: BTreeSet<u32>,
    branch_targets: BTreeSet<u32>,
}

type Anchors = BTreeMap<(u32, Role), Anchor>;

pub fn recognize(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    cancel: Cancellation<'_>,
) -> Result<Report, Cancelled> {
    cancel.check()?;
    let mut report = Report::default();
    let bits = match (snapshot.pe.ok, snapshot.pe.machine) {
        (true, 0x8664) => 64,
        (true, 0x14c) => 32,
        _ => {
            report
                .warnings
                .push("Boilerplate analysis requires a valid x86 or x64 PE.".into());
            return Ok(report);
        }
    };
    if !snapshot.matches_bytes(raw) {
        report
            .warnings
            .push("Boilerplate image bytes differ from the analysis snapshot.".into());
        return Ok(report);
    }
    let metadata = snapshot.pe_metadata(cancel)?;
    let config = metadata.load_config;
    report
        .warnings
        .extend(metadata.warnings.into_iter().filter(|warning| {
            warning.starts_with("Load configuration")
                || warning.starts_with("The load configuration")
        }));
    let scan = evidence::scan(snapshot, &mut report.warnings, cancel)?;
    report.coverage.reference_scan = scan.coverage;
    let view = View::new(raw, snapshot, bits, &scan.instructions, cancel)?;
    let mut anchors = Anchors::new();
    if let Some(config) = config {
        let cookie = config.security_cookie_rva;
        let guards = [
            config.guard_check_function_pointer,
            config.guard_dispatch_function_pointer,
        ];
        if let Some(cookie) = cookie {
            anchor(
                &mut anchors,
                cookie,
                Role::SecurityCookie,
                Some("__security_cookie"),
                view.data_span(cookie, view.width()),
                Some(config.source),
                &mut report.coverage,
            );
            cookie_helpers(&view, snapshot, cookie, &mut anchors, &mut report, cancel)?;
        }
        cfg_anchors(
            &view,
            guards,
            config.source,
            &mut anchors,
            &mut report,
            cancel,
        )?;
    }
    if bits == 64 {
        stack_probes(&view, &mut anchors, &mut report, cancel)?;
        unwind_handlers(&view, snapshot, &mut anchors, &mut report, cancel)?;
    }
    if report.coverage.entry_chain_budget_reached {
        report
            .warnings
            .push("Security-cookie initialization scan reached its entry-chain budget.".into());
    }
    if report.coverage.omitted_scaffolding != 0 || report.coverage.omitted_anchor_evidence != 0 {
        report
            .warnings
            .push("Boilerplate evidence reached its report budget.".into());
    }
    report.anchors = anchors.into_values().collect();
    report
        .scaffolding
        .sort_unstable_by_key(|site| (site.span.rva, site.span.size));
    Ok(report)
}

impl<'a> View<'a> {
    fn new(
        raw: &'a [u8],
        snapshot: &'a AnalysisSnapshot,
        bits: u32,
        scanned: &[crate::disasm::Instruction],
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let pe = &snapshot.pe;
        let mut view = Self {
            raw,
            pe,
            bits,
            ops: Vec::new(),
            entries: snapshot
                .function_catalog
                .candidates
                .iter()
                .map(|candidate| candidate.rva)
                .collect(),
            branch_targets: BTreeSet::new(),
        };
        let mut furthest_end = 0;
        for (index, source) in scanned.iter().enumerate() {
            cancel.check()?;
            let Some(end) = source.checked_end() else {
                continue;
            };
            let overlaps = source.address < furthest_end
                || scanned
                    .get(index + 1)
                    .is_some_and(|next| next.address < end);
            furthest_end = furthest_end.max(end);
            let Some(rva) = view.rva(source.address) else {
                continue;
            };
            if overlaps {
                continue;
            }
            let Some(span) = matcher::body_span(raw, pe, rva, source.size as usize) else {
                continue;
            };
            let contents = view.bytes(span);
            if contents != source.bytes || contents.is_empty() {
                continue;
            }
            let insn =
                Decoder::with_ip(bits, contents, source.address, DecoderOptions::NONE).decode();
            if insn.is_invalid() || insn.len() != span.size {
                continue;
            }
            if let Some(target) = source.target.and_then(|target| view.rva(target)) {
                if source.is_direct_near_call {
                    view.entries.insert(target);
                } else {
                    view.branch_targets.insert(target);
                }
            }
            view.ops.push(Op { rva, span, insn });
        }
        Ok(view)
    }

    fn width(&self) -> usize {
        (self.bits / 8) as usize
    }

    fn rva(&self, va: u64) -> Option<u32> {
        u32::try_from(va.checked_sub(self.pe.image_base)?).ok()
    }

    fn memory_rva(&self, insn: &Instruction) -> Option<u32> {
        if !matches!(insn.segment_prefix(), Register::None | Register::DS)
            || insn.memory_index() != Register::None
        {
            return None;
        }
        let va = match (self.bits, insn.memory_base()) {
            (64, Register::RIP) => insn.ip_rel_memory_address(),
            (32, Register::None) => insn.memory_displacement64(),
            _ => return None,
        };
        self.rva(va)
    }

    fn data_span(&self, rva: u32, size: usize) -> Option<Span> {
        pe::codeview::mapped_offset(self.raw, self.pe, rva, size).map(|file_offset| Span {
            rva: Some(rva),
            file_offset,
            size,
        })
    }

    fn bytes(&self, span: Span) -> &'a [u8] {
        &self.raw[span.file_offset..span.file_offset + span.size]
    }

    fn pointer_target(&self, span: Span) -> Option<u32> {
        let bytes = self
            .raw
            .get(span.file_offset..span.file_offset.checked_add(span.size)?)?;
        let va = if self.bits == 64 {
            u64::from_le_bytes(bytes.try_into().ok()?)
        } else {
            u64::from(u32::from_le_bytes(bytes.try_into().ok()?))
        };
        self.rva(va)
    }

    fn code_at(&self, rva: u32) -> Option<Op> {
        let (offset, end) = pe::rva_range(
            &self.pe.sections,
            self.pe.size_of_headers,
            rva,
            1,
            self.raw.len(),
        )?;
        let va = self.pe.image_base.checked_add(u64::from(rva))?;
        let bytes = self.raw.get(offset..end.min(offset.saturating_add(15)))?;
        let insn = Decoder::with_ip(self.bits, bytes, va, DecoderOptions::NONE).decode();
        if insn.is_invalid() {
            return None;
        }
        let span = matcher::body_span(self.raw, self.pe, rva, insn.len())?;
        Some(Op { rva, span, insn })
    }

    fn index(&self, rva: u32) -> Option<usize> {
        self.ops.binary_search_by_key(&rva, |op| op.rva).ok()
    }

    fn contiguous(&self, ops: &[Op]) -> Option<Span> {
        let (first, last) = (ops.first()?, ops.last()?);
        for pair in ops.windows(2) {
            if pair[0].insn.next_ip() != pair[1].insn.ip()
                || self.entries.contains(&pair[1].rva)
                || self.branch_targets.contains(&pair[1].rva)
            {
                return None;
            }
        }
        let size = usize::try_from(last.insn.next_ip().checked_sub(first.insn.ip())?).ok()?;
        matcher::body_span(self.raw, self.pe, first.rva, size)
    }
}

fn anchor(
    anchors: &mut Anchors,
    rva: u32,
    role: Role,
    name: Option<&str>,
    span: Option<Span>,
    evidence: Option<Span>,
    coverage: &mut Coverage,
) {
    let entry = anchors.entry((rva, role)).or_insert_with(|| Anchor {
        role,
        rva,
        name: name.map(str::to_owned),
        span,
        evidence: Vec::new(),
    });
    if let Some(span) = evidence
        && !entry.evidence.contains(&span)
    {
        if entry.evidence.len() == MAX_EVIDENCE_PER_ANCHOR {
            coverage.omitted_anchor_evidence += 1;
        } else {
            entry.evidence.push(span);
        }
    }
}

fn scaffolding(report: &mut Report, role: ScaffoldingRole, span: Span, target_rva: u32) {
    if report.scaffolding.len() == MAX_SCAFFOLDING {
        report.coverage.omitted_scaffolding += 1;
    } else {
        report.scaffolding.push(Scaffolding {
            role,
            span,
            target_rva,
        });
    }
}

fn cfg_anchors(
    view: &View<'_>,
    guards: [Option<GuardPointer>; 2],
    source: Span,
    anchors: &mut Anchors,
    report: &mut Report,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let roles = [
        (
            Role::CfgCheckSlot,
            Role::CfgCheckNop,
            "__guard_check_icall_fptr",
            "_guard_check_icall_nop",
            ScaffoldingRole::CfgCheck,
        ),
        (
            Role::CfgDispatchSlot,
            Role::CfgDispatchNop,
            "__guard_dispatch_icall_fptr",
            "_guard_dispatch_icall_nop",
            ScaffoldingRole::CfgDispatchCall,
        ),
    ];
    for (dispatch, (guard, (slot_role, nop_role, slot_name, nop_name, site_role))) in
        guards.into_iter().zip(roles).enumerate()
    {
        let Some(guard) = guard else {
            continue;
        };
        anchor(
            anchors,
            guard.slot_rva,
            slot_role,
            Some(slot_name),
            guard.span,
            Some(source),
            &mut report.coverage,
        );
        if let Some(slot) = guard.span
            && let Some(rva) = view.pointer_target(slot)
            && let Some(span) = guard_nop(view, rva, dispatch != 0)
        {
            anchor(
                anchors,
                rva,
                nop_role,
                Some(nop_name),
                Some(span),
                Some(slot),
                &mut report.coverage,
            );
        }
        for op in &view.ops {
            cancel.check()?;
            if op.insn.flow_control() == FlowControl::IndirectCall
                && op.insn.op0_kind() == OpKind::Memory
                && op.insn.memory_size().size() == view.width()
                && view.memory_rva(&op.insn) == Some(guard.slot_rva)
            {
                scaffolding(report, site_role, op.span, guard.slot_rva);
            }
        }
    }
    Ok(())
}

fn guard_nop(view: &View<'_>, rva: u32, dispatch: bool) -> Option<Span> {
    let mut op = view.code_at(rva)?;
    if matches!(op.insn.mnemonic(), Mnemonic::Endbr32 | Mnemonic::Endbr64) {
        op = view.code_at(view.rva(op.insn.next_ip())?)?;
    }
    let insn = &op.insn;
    let matches = if dispatch {
        let accumulator = if view.bits == 64 {
            Register::RAX
        } else {
            Register::EAX
        };
        insn.mnemonic() == Mnemonic::Jmp && register(insn, 0, accumulator)
    } else {
        insn.mnemonic() == Mnemonic::Ret
            && (insn.op_count() == 0
                || (insn.op0_kind() == OpKind::Immediate16 && insn.immediate16() == 0))
    };
    if !matches {
        return None;
    }
    let size = op.rva.checked_sub(rva)? as usize + op.span.size;
    matcher::body_span(view.raw, view.pe, rva, size)
}

fn register(insn: &Instruction, operand: u32, register: Register) -> bool {
    insn.op_kind(operand) == OpKind::Register && insn.op_register(operand) == register
}

fn stack_probes(
    view: &View<'_>,
    anchors: &mut Anchors,
    report: &mut Report,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut calls = BTreeMap::<u32, Vec<Span>>::new();
    for ops in view.ops.windows(3) {
        cancel.check()?;
        let (load, call, allocate) = (&ops[0].insn, &ops[1].insn, &ops[2].insn);
        if load.mnemonic() == Mnemonic::Mov
            && register(load, 0, Register::EAX)
            && load.op1_kind() == OpKind::Immediate32
            && (0x1000..=i32::MAX as u32).contains(&load.immediate32())
            && call.is_call_near()
            && allocate.mnemonic() == Mnemonic::Sub
            && register(allocate, 0, Register::RSP)
            && register(allocate, 1, Register::RAX)
            && let Some(target) = view.rva(call.near_branch_target())
            && view.code_at(target).is_some()
            && let Some(span) = view.contiguous(ops)
        {
            calls.entry(target).or_default().push(span);
        }
    }
    for (rva, sites) in calls {
        if sites.len() < 2 {
            continue;
        }
        let body = view.code_at(rva).map(|op| op.span);
        for site in sites {
            cancel.check()?;
            anchor(
                anchors,
                rva,
                Role::StackProbe,
                Some("__chkstk"),
                body,
                Some(site),
                &mut report.coverage,
            );
            scaffolding(report, ScaffoldingRole::StackProbe, site, rva);
        }
    }
    Ok(())
}

fn cookie_helpers(
    view: &View<'_>,
    snapshot: &AnalysisSnapshot,
    cookie: u32,
    anchors: &mut Anchors,
    report: &mut Report,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let (reg, argument, stack) = if view.bits == 64 {
        (Register::RAX, Register::RCX, Register::RSP)
    } else {
        (Register::EAX, Register::ECX, Register::ESP)
    };
    let mut checks = BTreeSet::new();
    for ops in view.ops.windows(2) {
        cancel.check()?;
        let (compare, branch) = (&ops[0].insn, &ops[1].insn);
        if view.entries.contains(&ops[0].rva)
            && compare.mnemonic() == Mnemonic::Cmp
            && register(compare, 0, argument)
            && compare.op1_kind() == OpKind::Memory
            && compare.memory_size().size() == view.width()
            && view.memory_rva(compare) == Some(cookie)
            && matches!(branch.mnemonic(), Mnemonic::Je | Mnemonic::Jne)
            && branch.near_branch_target() != branch.next_ip()
            && let Some(span) = view.contiguous(ops)
        {
            checks.insert(ops[0].rva);
            anchor(
                anchors,
                ops[0].rva,
                Role::StackCookieCheck,
                Some("__security_check_cookie"),
                Some(span),
                Some(ops[0].span),
                &mut report.coverage,
            );
        }
    }
    for ops in view.ops.windows(3) {
        cancel.check()?;
        let (load, mix, save) = (&ops[0].insn, &ops[1].insn, &ops[2].insn);
        if load.mnemonic() == Mnemonic::Mov
            && register(load, 0, reg)
            && load.op1_kind() == OpKind::Memory
            && view.memory_rva(load) == Some(cookie)
            && xor_registers(mix, reg, stack)
            && save.mnemonic() == Mnemonic::Mov
            && save.op0_kind() == OpKind::Memory
            && save.memory_base() == stack
            && save.memory_index() == Register::None
            && matches!(save.segment_prefix(), Register::None | Register::SS)
            && register(save, 1, reg)
            && let Some(span) = view.contiguous(ops)
        {
            scaffolding(report, ScaffoldingRole::CookieSetup, span, cookie);
        }
    }
    for ops in view.ops.windows(2) {
        cancel.check()?;
        let (mix, call) = (&ops[0].insn, &ops[1].insn);
        if xor_registers(mix, argument, stack)
            && call.is_call_near()
            && let Some(target) = view.rva(call.near_branch_target())
            && checks.contains(&target)
            && let Some(span) = view.contiguous(ops)
        {
            scaffolding(report, ScaffoldingRole::CookieCheck, span, target);
        }
    }
    cookie_init(view, snapshot, cookie, anchors, report, cancel)
}

fn xor_registers(insn: &Instruction, destination: Register, source: Register) -> bool {
    insn.mnemonic() == Mnemonic::Xor && register(insn, 0, destination) && register(insn, 1, source)
}

fn cookie_init(
    view: &View<'_>,
    snapshot: &AnalysisSnapshot,
    cookie: u32,
    anchors: &mut Anchors,
    report: &mut Report,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut queue = VecDeque::from([(view.pe.entry_rva, None, 0)]);
    let mut seen = BTreeSet::new();
    while let Some((entry, via, depth)) = queue.pop_front() {
        cancel.check()?;
        if !seen.insert(entry) {
            continue;
        }
        if seen.len() > MAX_ENTRY_CHAIN_FUNCTIONS {
            report.coverage.entry_chain_budget_reached = true;
            break;
        }
        let range = snapshot
            .x64_function_table
            .ranges
            .binary_search_by_key(&entry, |range| range.start_rva)
            .ok()
            .map(|index| snapshot.x64_function_table.ranges[index]);
        let (local, capped) = reachable_function(view, entry, range, cancel)?;
        report.coverage.entry_chain_budget_reached |= capped;
        let mut stores = local.iter().filter(|op| {
            op.insn.mnemonic() == Mnemonic::Mov
                && op.insn.op0_kind() == OpKind::Memory
                && op.insn.memory_size().size() == view.width()
                && view.memory_rva(&op.insn) == Some(cookie)
        });
        if let Some(via) = via
            && let Some(store) = stores.next()
        {
            let body = view.index(entry).map(|index| view.ops[index].span);
            anchor(
                anchors,
                entry,
                Role::StackCookieInit,
                Some("__security_init_cookie"),
                body,
                Some(via),
                &mut report.coverage,
            );
            for store in std::iter::once(store).chain(stores) {
                anchor(
                    anchors,
                    entry,
                    Role::StackCookieInit,
                    Some("__security_init_cookie"),
                    body,
                    Some(store.span),
                    &mut report.coverage,
                );
            }
            continue;
        }
        if depth == MAX_ENTRY_CHAIN_DEPTH {
            continue;
        }
        for op in local {
            let direct = op.insn.is_call_near()
                || (op.insn.is_jmp_short_or_near()
                    && view
                        .rva(op.insn.near_branch_target())
                        .is_some_and(|target| {
                            range.is_some_and(|range| {
                                target < range.start_rva || target >= range.end_rva
                            }) || view.entries.contains(&target)
                        }));
            if direct && let Some(target) = view.rva(op.insn.near_branch_target()) {
                queue.push_back((target, Some(op.span), depth + 1));
            }
        }
    }
    Ok(())
}

fn reachable_function<'a>(
    view: &'a View<'_>,
    entry: u32,
    range: Option<pe::X64FunctionRange>,
    cancel: Cancellation<'_>,
) -> Result<(Vec<&'a Op>, bool), Cancelled> {
    let mut queue = VecDeque::from([entry]);
    let mut visited = BTreeSet::new();
    let mut ops = Vec::new();
    while let Some(rva) = queue.pop_front() {
        cancel.check()?;
        if range.is_some_and(|range| rva < range.start_rva || rva >= range.end_rva)
            || (rva != entry && view.entries.contains(&rva))
            || !visited.insert(rva)
        {
            continue;
        }
        let Some(op) = view.index(rva).map(|index| &view.ops[index]) else {
            continue;
        };
        if ops.len() == MAX_LOCAL_INSTRUCTIONS {
            return Ok((ops, true));
        }
        if range
            .is_some_and(|range| u64::from(rva) + op.span.size as u64 > u64::from(range.end_rva))
        {
            continue;
        }
        ops.push(op);
        let insn = &op.insn;
        if matches!(
            insn.flow_control(),
            FlowControl::Next
                | FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::ConditionalBranch
        ) && let Some(fallthrough) = view.rva(insn.next_ip())
        {
            queue.push_back(fallthrough);
        }
        if (insn.is_jcc_short_or_near() || insn.is_jmp_short_or_near())
            && let Some(target) = view.rva(insn.near_branch_target())
        {
            queue.push_back(target);
        }
    }
    Ok((ops, false))
}

fn unwind_handlers(
    view: &View<'_>,
    snapshot: &AnalysisSnapshot,
    anchors: &mut Anchors,
    report: &mut Report,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let table = &snapshot.x64_function_table;
    report.warnings.extend(table.warnings.iter().cloned());
    report.coverage.omitted_unwind_records = table.records.len().saturating_sub(MAX_UNWIND_RECORDS);
    if report.coverage.omitted_unwind_records != 0 {
        report.warnings.push(format!(
            "Boilerplate handler scan reached its {MAX_UNWIND_RECORDS}-record budget."
        ));
    }
    let mut roles = BTreeMap::new();
    let mut budget = Budget::new(16 * 1024 * 1024, 64);
    for record in table.records.iter().take(MAX_UNWIND_RECORDS) {
        cancel.check()?;
        report.coverage.checked_unwind_records += 1;
        let chain = pe::unwind::for_entry_chained(view.raw, view.pe, table, record.range.start_rva);
        let Ok(Some(chain)) = chain else {
            report.coverage.rejected_unwind_records += 1;
            continue;
        };
        let info = chain.primary;
        let Some(rva) = info.handler_rva else {
            continue;
        };
        let evidence = info
            .handler_data_rva
            .and_then(|rva| rva.checked_sub(4))
            .and_then(|rva| view.data_span(rva, 4));
        let Some((op, evidence)) = view.code_at(rva).zip(evidence) else {
            report.coverage.rejected_unwind_records += 1;
            continue;
        };
        let (role, name) = if let Some(&cached) = roles.get(&rva) {
            cached
        } else {
            let role = resolved_handler(view, snapshot, rva, &mut budget, cancel)?
                .unwrap_or((Role::ExceptionHandler, None));
            roles.insert(rva, role);
            role
        };
        anchor(
            anchors,
            rva,
            role,
            name,
            Some(op.span),
            Some(evidence),
            &mut report.coverage,
        );
    }
    if report.coverage.rejected_unwind_records != 0 {
        report.warnings.push(format!(
            "{} unwind records could not supply validated boilerplate evidence.",
            report.coverage.rejected_unwind_records,
        ));
    }
    if budget.coverage().hash_budget_hits != 0 || budget.coverage().verify_budget_hits != 0 {
        report
            .warnings
            .push("Boilerplate handler signature verification reached its budget.".into());
    }
    Ok(())
}

fn resolved_handler(
    view: &View<'_>,
    snapshot: &AnalysisSnapshot,
    rva: u32,
    budget: &mut Budget,
    cancel: Cancellation<'_>,
) -> Result<Option<(Role, Option<&'static str>)>, Cancelled> {
    if let Some(import) = pe::seh::handler_import(view.raw, view.pe, rva)
        && pe::seh::c_runtime(&import.library)
        && let Some(role) = handler_role(&import.symbol)
    {
        return Ok(Some(role));
    }
    static SETS: OnceLock<Option<SetCollection>> = OnceLock::new();
    static MATCHER: OnceLock<Matcher<'static>> = OnceLock::new();
    let Some(sets) = SETS.get_or_init(|| SetCollection::bundled().ok()).as_ref() else {
        return Ok(None);
    };
    let matcher = MATCHER.get_or_init(|| {
        Matcher::new(sets, 0x8664, Cancellation::NEVER).expect("non-cancellable bundled index")
    });
    let ranges = &snapshot.x64_function_table.ranges;
    let next = ranges.partition_point(|range| range.start_rva <= rva);
    let prior = ranges.get(next.wrapping_sub(1));
    if prior.is_some_and(|range| range.start_rva < rva && rva < range.end_rva) {
        return Ok(None);
    }
    let candidate = matcher::Candidate {
        rva,
        recorded_end: prior
            .filter(|range| range.start_rva == rva)
            .map(|range| range.end_rva),
        next_range: ranges.get(next).map_or(u32::MAX, |range| range.start_rva),
        reference_confirmed: true,
    };
    let hit = matcher.check(view.raw, view.pe, candidate, budget, cancel)?;
    Ok(match hit {
        Match::Unique { hit, .. } => hit.names().next().and_then(handler_role),
        _ => None,
    })
}

fn handler_role(name: &str) -> Option<(Role, Option<&'static str>)> {
    let (role, name) = match name {
        "__C_specific_handler" => (Role::CSpecificHandler, "__C_specific_handler"),
        "__GSHandlerCheck" => (Role::GsHandlerCheck, "__GSHandlerCheck"),
        "__GSHandlerCheck_SEH" => (Role::GsHandlerCheckSeh, "__GSHandlerCheck_SEH"),
        "__GSHandlerCheck_EH4" => (Role::GsHandlerCheckEh4, "__GSHandlerCheck_EH4"),
        "__CxxFrameHandler3" => (Role::CxxFrameHandler3, "__CxxFrameHandler3"),
        "__CxxFrameHandler4" => (Role::CxxFrameHandler4, "__CxxFrameHandler4"),
        _ => return None,
    };
    Some((role, Some(name)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pe_builder::{
        BuiltPe, CODE, DIR_EXCEPTION, DIR_LOAD_CONFIG, Import, PeBuilder, RDATA,
    };

    fn relative(pe: &mut BuiltPe, rva: u32, prefix: &[u8], target: u32) -> u32 {
        let next = rva + prefix.len() as u32 + 4;
        let displacement = i32::try_from(i64::from(target) - i64::from(next)).unwrap();
        pe.patch(rva, prefix);
        pe.patch(rva + prefix.len() as u32, &displacement.to_le_bytes());
        next
    }

    fn x64_fixture(runtime: &str) -> (BuiltPe, u32, u32) {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xcc; 0x200], CODE);
        let t = builder.section_rva(text);
        let data = builder.section(".rdata", &[0; 0x200], RDATA);
        let d = builder.section_rva(data);
        let mut exception = Vec::new();
        for word in [t, t + 0x40, d + 0x140] {
            exception.extend_from_slice(&word.to_le_bytes());
        }
        let unwind = builder.section(".pdata", &exception, RDATA);
        builder
            .entry(text, 0)
            .directory(DIR_LOAD_CONFIG, data, 0, 0x94)
            .directory(DIR_EXCEPTION, unwind, 0, 12)
            .import(runtime, &[Import::named("__C_specific_handler")]);
        let mut pe = builder.build();
        let base = pe.layout.image_base;
        for (at, target) in [
            (0x58, d + 0x100),
            (0x70, d + 0x108),
            (0x78, d + 0x110),
            (0x108, t + 0xf8),
            (0x110, t + 0x100),
        ] {
            pe.patch(d + at, &(base + u64::from(target)).to_le_bytes());
        }
        pe.patch(d, &0x94u32.to_le_bytes());
        pe.patch(d + 0x140, &[9, 0, 0, 0]);
        pe.patch(d + 0x144, &(t + 0x120).to_le_bytes());
        let mut next = relative(&mut pe, t, &[0x48, 0x8b, 0x05], d + 0x100);
        let mix_and_save = [0x48, 0x33, 0xc4, 0x48, 0x89, 0x44, 0x24, 0x08];
        pe.patch(next, &mix_and_save);
        next += mix_and_save.len() as u32;
        next = relative(&mut pe, next, &[0xe8], t + 0xd0);
        next = relative(&mut pe, next, &[0xe8], t + 0x40);
        next = relative(&mut pe, next, &[0xe8], t + 0x80);
        next = relative(&mut pe, next, &[0xff, 0x15], d + 0x108);
        next = relative(&mut pe, next, &[0xff, 0x15], d + 0x110);
        pe.patch(next, &[0x48, 0x33, 0xcc]);
        next = relative(&mut pe, next + 3, &[0xe8], t + 0xc0);
        pe.patch(next, &[0xc3]);
        for rva in [t + 0x40, t + 0x80] {
            pe.patch(rva, &[0xb8, 0x00, 0x20, 0x00, 0x00]);
            let next = relative(&mut pe, rva + 5, &[0xe8], t + 0xf0);
            pe.patch(next, &[0x48, 0x29, 0xc4, 0xc3]);
        }
        next = relative(&mut pe, t + 0xc0, &[0x48, 0x3b, 0x0d], d + 0x100);
        pe.patch(next, &[0x75, 0x01, 0xc3, 0xcc]);
        next = relative(&mut pe, t + 0xd0, &[0x48, 0x89, 0x05], d + 0x100);
        pe.patch(next, &[0xc3]);
        pe.patch(t + 0xf0, &[0xc3]);
        pe.patch(t + 0xf8, &[0xc2, 0x00, 0x00]);
        pe.patch(t + 0x100, &[0xff, 0xe0]);
        let iat = pe.layout.imports[0].slots[0].slot_rva;
        relative(&mut pe, t + 0x120, &[0xff, 0x25], iat);
        (pe, t, d)
    }

    fn analyze(pe: &BuiltPe) -> Report {
        recognize(
            &AnalysisSnapshot::from_bytes(pe.bytes.clone()),
            &pe.bytes,
            Cancellation::NEVER,
        )
        .unwrap()
    }

    #[test]
    fn anchors_and_scaffolding_require_their_file_backed_patterns() {
        let (pe, t, d) = x64_fixture("vcruntime140.dll");
        let report = analyze(&pe);
        for (role, rva) in [
            (Role::SecurityCookie, d + 0x100),
            (Role::StackCookieCheck, t + 0xc0),
            (Role::StackCookieInit, t + 0xd0),
            (Role::CfgCheckSlot, d + 0x108),
            (Role::CfgDispatchSlot, d + 0x110),
            (Role::CfgCheckNop, t + 0xf8),
            (Role::CfgDispatchNop, t + 0x100),
            (Role::StackProbe, t + 0xf0),
            (Role::CSpecificHandler, t + 0x120),
        ] {
            assert!(
                report.anchors.iter().any(|anchor| {
                    anchor.role == role
                        && anchor.rva == rva
                        && anchor.span.is_some()
                        && !anchor.evidence.is_empty()
                }),
                "{role:?} missing from {report:#?}"
            );
        }
        let handler = report
            .anchors
            .iter()
            .find(|a| a.role == Role::CSpecificHandler)
            .unwrap();
        assert_eq!(handler.evidence[0].rva, Some(d + 0x144));
        assert_eq!(handler.evidence[0].size, 4);
        assert_eq!(report.coverage.checked_unwind_records, 1);
        let sites: Vec<_> = report.scaffolding.iter().map(|site| site.role).collect();
        assert_eq!(
            sites,
            [
                ScaffoldingRole::CookieSetup,
                ScaffoldingRole::CfgCheck,
                ScaffoldingRole::CfgDispatchCall,
                ScaffoldingRole::CookieCheck,
                ScaffoldingRole::StackProbe,
                ScaffoldingRole::StackProbe,
            ]
        );
    }

    #[test]
    fn one_probe_site_and_an_untrusted_named_import_do_not_supply_named_anchors() {
        let (mut pe, t, _) = x64_fixture("unrelated.dll");
        pe.patch(t + 0x81, &[1, 0, 0, 0]);
        pe.patch(t + 0x100, &[0xc3]);
        let report = analyze(&pe);
        assert!(
            report
                .anchors
                .iter()
                .any(|anchor| anchor.role == Role::ExceptionHandler && anchor.name.is_none())
        );
        assert!(!report.anchors.iter().any(|anchor| matches!(
            anchor.role,
            Role::StackProbe | Role::CSpecificHandler | Role::CfgDispatchNop
        )));
    }

    #[test]
    fn only_snapshot_bytes_supply_evidence() {
        let (mut pe, t, _) = x64_fixture("vcruntime140.dll");
        let snapshot = AnalysisSnapshot::from_bytes(pe.bytes.clone());
        pe.patch(t, &[0xc3]);
        let report = recognize(&snapshot, &pe.bytes, Cancellation::NEVER).unwrap();
        assert!(report.anchors.is_empty() && report.scaffolding.is_empty());
        assert!(report.warnings[0].contains("differ"));
    }

    #[test]
    fn reads_x86_absolute_guard_call_slots() {
        let mut builder = PeBuilder::pe32();
        let text = builder.section(".text", &[0xcc; 64], CODE);
        let t = builder.section_rva(text);
        let data = builder.section(".rdata", &[0; 0xa0], RDATA);
        let d = builder.section_rva(data);
        builder
            .entry(text, 0)
            .directory(DIR_LOAD_CONFIG, data, 0, 0x5c);
        let mut pe = builder.build();
        let base = pe.layout.image_base as u32;
        pe.patch(d, &0x5cu32.to_le_bytes());
        pe.patch(d + 0x48, &(base + d + 0x80).to_le_bytes());
        pe.patch(d + 0x80, &(base + t + 0x20).to_le_bytes());
        pe.patch(t, &[0xff, 0x15]);
        pe.patch(t + 2, &(base + d + 0x80).to_le_bytes());
        pe.patch(t + 6, &[0xc3]);
        pe.patch(t + 0x20, &[0xc3]);
        let report = analyze(&pe);
        assert!(
            report
                .anchors
                .iter()
                .any(|anchor| anchor.role == Role::CfgCheckNop && anchor.rva == t + 0x20)
        );
        assert_eq!(report.scaffolding.len(), 1);
        assert_eq!(report.scaffolding[0].role, ScaffoldingRole::CfgCheck);
        assert_eq!(report.scaffolding[0].target_rva, d + 0x80);
    }
}
