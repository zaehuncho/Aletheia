use super::{MAX_PROOF_DEPTH, MAX_PROOF_VISITS, Proof, closed_graph, prune};
use crate::cancellation::{Cancellation, Cancelled};
use crate::indirect::{IndirectTarget, Kind};
use crate::ir::flow::Layout;
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, FlagEffects, Function, Gpr, Location, Operation,
    Register, RegisterPart, ShortcutReads, SnapshotRead, Source, Target, Value, Width,
};
use crate::switches;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod table;

use table::GuardedTable;

const MAX_CASES: usize = 32;
const MAX_FLAG_SCAN: usize = 16;
const REGISTERS: [Gpr; 16] = [
    Gpr::Rax,
    Gpr::Rcx,
    Gpr::Rdx,
    Gpr::Rbx,
    Gpr::Rsp,
    Gpr::Rbp,
    Gpr::Rsi,
    Gpr::Rdi,
    Gpr::R8,
    Gpr::R9,
    Gpr::R10,
    Gpr::R11,
    Gpr::R12,
    Gpr::R13,
    Gpr::R14,
    Gpr::R15,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatcherReport {
    pub changes: Vec<DispatcherChange>,
    pub pruned: Vec<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatcherChange {
    pub jump: Source,
    pub dispatcher: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<Register>,
    pub state: String,
    pub definitions: Vec<Source>,
    pub matched_case: bool,
    pub target: Source,
    pub bypassed: Vec<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags_overwritten_at: Option<Source>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_overwrites: Vec<RegisterOverwrite>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<TableEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indirect: Option<IndirectTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterOverwrite {
    pub register: Gpr,
    pub at: Source,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableEvidence {
    pub dispatch: Source,
    pub case: Option<switches::Case>,
}

pub struct DispatcherReduction {
    pub simplified: Option<Function>,
    pub report: DispatcherReport,
}

/// Specialize direct jumps into chains of equality comparisons or verified
/// guarded jump tables. Unknown states keep the original dispatcher path.
pub fn dispatchers(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<DispatcherReduction, Cancelled> {
    let mut report = DispatcherReport {
        changes: Vec::new(),
        pruned: Vec::new(),
        skipped: None,
    };
    let (layout, ssa) = match closed_graph(function, cancel)? {
        Ok(graph) => graph,
        Err(reason) => {
            report.skipped = Some(reason.into());
            return Ok(DispatcherReduction {
                simplified: None,
                report,
            });
        }
    };
    let tables: BTreeMap<_, _> = function
        .jump_tables
        .iter()
        .filter_map(|table| Some((table.compare_va?, table)))
        .collect();
    let mut simplified = None;
    for (index, jump) in function.instructions.iter().enumerate() {
        cancel.check()?;
        let Operation::Jump {
            target: Target::Direct { va },
        } = jump.operation
        else {
            continue;
        };
        let Some(start) = layout.index(va) else {
            continue;
        };
        if function
            .shortcut_reads
            .binary_search_by_key(&jump.source.va, |item| item.jump_va)
            .is_ok()
        {
            continue;
        }
        let candidate = match tables.get(&va) {
            Some(table) => GuardedTable::read(&layout, start, table).map(Dispatcher::Table),
            None => match function.indirect_target(va) {
                Some(evidence) => {
                    FixedIndirect::read(&layout, start, evidence).map(Dispatcher::Indirect)
                }
                None => Chain::read(&layout, start).map(Dispatcher::Chain),
            },
        };
        let Some(candidate) = candidate else {
            continue;
        };
        let mut proof = Proof {
            function,
            ssa: &ssa,
            budget: MAX_PROOF_VISITS,
        };
        let selector = candidate.selector();
        let (state_bits, state_definitions) = match selector {
            Some(selector) => {
                let Some(state) = proof.register(index, selector, MAX_PROOF_DEPTH) else {
                    continue;
                };
                (state.bits, state.definitions)
            }
            None => (0, BTreeSet::new()),
        };
        let Some(route) = candidate.route(&layout, start, index, state_bits, &mut proof) else {
            continue;
        };
        if route.target == start {
            continue;
        }
        let (flags_overwritten_at, register_overwrites) = if route.indirect.is_some() {
            (None, Vec::new())
        } else {
            let Some(overwrites) = overwritten(&layout, route.target, route.writes) else {
                continue;
            };
            (Some(overwrites.flags_at), overwrites.registers)
        };
        let source = |i: usize| function.instructions[i].source;
        let target = source(route.target);
        let reduced = simplified.get_or_insert_with(|| function.clone());
        reduced.instructions[index].operation = Operation::Jump {
            target: Target::Direct { va: target.va },
        };
        if !route.reads.is_empty() {
            reduced.shortcut_reads.push(ShortcutReads {
                jump_va: jump.source.va,
                reads: route.reads,
            });
        }
        let shown_state = if route.indirect.is_some() {
            target.va
        } else {
            state_bits
        };
        report.changes.push(DispatcherChange {
            jump: jump.source,
            dispatcher: source(start),
            selector,
            state: format!("0x{shown_state:x}"),
            definitions: state_definitions
                .union(&route.definitions)
                .copied()
                .map(source)
                .collect(),
            matched_case: route.matched_case,
            target,
            bypassed: route.bypassed.into_iter().map(source).collect(),
            flags_overwritten_at,
            register_overwrites,
            table: route.table,
            indirect: route.indirect,
        });
    }
    if let Some(reduced) = &mut simplified {
        reduced
            .shortcut_reads
            .sort_unstable_by_key(|item| item.jump_va);
    }
    report.pruned = prune(&mut simplified, cancel)?;
    Ok(DispatcherReduction { simplified, report })
}

enum Dispatcher<'a> {
    Chain(Chain),
    Table(GuardedTable<'a>),
    Indirect(FixedIndirect<'a>),
}

struct Route {
    target: usize,
    matched_case: bool,
    bypassed: Vec<usize>,
    reads: Vec<SnapshotRead>,
    writes: u16,
    definitions: BTreeSet<usize>,
    table: Option<TableEvidence>,
    indirect: Option<IndirectTarget>,
}

impl Dispatcher<'_> {
    fn selector(&self) -> Option<Register> {
        match self {
            Self::Chain(chain) => Some(chain.selector),
            Self::Table(table) => Some(table.selector()),
            Self::Indirect(jump) => jump.selector,
        }
    }

    fn route(
        &self,
        layout: &Layout<'_>,
        start: usize,
        incoming: usize,
        bits: u64,
        proof: &mut Proof<'_>,
    ) -> Option<Route> {
        match self {
            Self::Chain(chain) => Some(chain.route(bits)),
            Self::Table(table) => table.route(layout, start, incoming, bits, proof),
            Self::Indirect(jump) => jump.route(layout, start, bits),
        }
    }
}

struct FixedIndirect<'a> {
    evidence: &'a IndirectTarget,
    selector: Option<Register>,
    read: Option<SnapshotRead>,
}

impl<'a> FixedIndirect<'a> {
    fn read(layout: &Layout<'_>, start: usize, evidence: &'a IndirectTarget) -> Option<Self> {
        let instruction = &layout.function.instructions[start];
        if evidence.kind != Kind::Jump || instruction.source.va != evidence.source_va {
            return None;
        }
        let Operation::Jump {
            target: Target::Indirect { location },
        } = instruction.operation
        else {
            return None;
        };
        let (selector, read) = match location {
            Location::Register { register } if register.part == RegisterPart::Full64 => {
                (Some(register), None)
            }
            Location::Memory {
                address,
                width: Width::W64,
            } if address.width == AddressWidth::W64 && address_inputs(address) == Some(0) => {
                let [slot] = evidence.pointer_slots.as_slice() else {
                    return None;
                };
                let read = SnapshotRead::from_bytes(slot.va, &slot.bytes)?;
                if slot.va != address.displacement || read.bits != evidence.target_va {
                    return None;
                }
                (None, Some(read))
            }
            _ => return None,
        };
        Some(Self {
            evidence,
            selector,
            read,
        })
    }

    fn route(&self, layout: &Layout<'_>, start: usize, state: u64) -> Option<Route> {
        if self.selector.is_some() && state != self.evidence.target_va {
            return None;
        }
        Some(Route {
            target: layout.index(self.evidence.target_va)?,
            matched_case: true,
            bypassed: vec![start],
            reads: self.read.into_iter().collect(),
            writes: 0,
            definitions: BTreeSet::new(),
            table: None,
            indirect: Some(self.evidence.clone()),
        })
    }
}

struct Case {
    value: u64,
    compare: usize,
    branch: usize,
    target: usize,
}

struct Chain {
    selector: Register,
    cases: Vec<Case>,
    default: usize,
}

impl Chain {
    fn route(&self, state: u64) -> Route {
        let matching = self.cases.iter().position(|case| case.value == state);
        let (target, visited) = matching.map_or((self.default, self.cases.len()), |i| {
            (self.cases[i].target, i + 1)
        });
        Route {
            target,
            matched_case: matching.is_some(),
            bypassed: self.cases[..visited]
                .iter()
                .flat_map(|case| [case.compare, case.branch])
                .collect(),
            reads: Vec::new(),
            writes: 0,
            definitions: BTreeSet::new(),
            table: None,
            indirect: None,
        }
    }
    fn read(layout: &Layout<'_>, start: usize) -> Option<Self> {
        let (selector, _, _) = Self::case(layout, start)?;
        let mut compare = start;
        let mut values = BTreeSet::new();
        let mut cases = Vec::new();
        while let Some((register, case, otherwise)) = Self::case(layout, compare) {
            if register != selector {
                break;
            }
            if !values.insert(case.value) || cases.len() == MAX_CASES {
                return None;
            }
            cases.push(case);
            compare = otherwise;
        }
        (cases.len() >= 2).then_some(Self {
            selector,
            cases,
            default: compare,
        })
    }

    fn case(layout: &Layout<'_>, compare: usize) -> Option<(Register, Case, usize)> {
        let instruction = &layout.function.instructions[compare];
        let Operation::Compare {
            left:
                Value::Read {
                    location: Location::Register { register },
                },
            right: Value::Immediate { width, bits },
            operator: Alu::Subtract,
            flags: FlagEffects::Arithmetic,
        } = instruction.operation
        else {
            return None;
        };
        let branch = layout.index(instruction.source.next_va()?)?;
        if width != register.part.width() || !layout.has_incoming(branch, &[compare]) {
            return None;
        }
        let Operation::Branch {
            condition,
            target_va,
            fallthrough_va,
        } = layout.function.instructions[branch].operation
        else {
            return None;
        };
        if target_va == fallthrough_va {
            return None;
        }
        let (matched, otherwise) = match condition {
            Condition::Equal => (target_va, fallthrough_va),
            Condition::NotEqual => (fallthrough_va, target_va),
            _ => return None,
        };
        let case = Case {
            compare,
            branch,
            value: bits & width.mask(),
            target: layout.index(matched)?,
        };
        Some((register, case, layout.index(otherwise)?))
    }
}

struct Overwrites {
    flags_at: Source,
    registers: Vec<RegisterOverwrite>,
}

/// A straight-line proof cannot be invalidated by another rewritten jump.
fn overwritten(layout: &Layout<'_>, mut index: usize, mut pending: u16) -> Option<Overwrites> {
    let mut flags_at = None;
    let mut registers = Vec::new();
    for _ in 0..MAX_FLAG_SCAN {
        let instruction = &layout.function.instructions[index];
        let step = Step::read(&instruction.operation, false)?;
        if step.inputs & pending != 0 {
            return None;
        }
        if let Some(register) = step.written.filter(|register| whole_register(*register)) {
            let mask = bit(register.parent);
            if pending & mask != 0 {
                registers.push(RegisterOverwrite {
                    register: register.parent,
                    at: instruction.source,
                });
                pending &= !mask;
            }
        }
        if step.flags {
            flags_at.get_or_insert(instruction.source);
        }
        if pending == 0
            && let Some(flags_at) = flags_at
        {
            return Some(Overwrites {
                flags_at,
                registers,
            });
        }
        index = layout.index(instruction.source.next_va()?)?;
    }
    None
}

fn bit(gpr: Gpr) -> u16 {
    1 << gpr as u8
}

fn whole_register(register: Register) -> bool {
    matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64)
}

fn address_inputs(address: Address) -> Option<u16> {
    matches!(address.scale, 1 | 2 | 4 | 8)
        .then(|| address.base.map_or(0, bit) | address.index.map_or(0, bit))
}

fn value_inputs(value: Value, allow_reads: bool) -> Option<u16> {
    match value {
        Value::Immediate { .. } => Some(0),
        Value::Read { location } => location_inputs(location, allow_reads),
    }
}

fn location_inputs(location: Location, allow_reads: bool) -> Option<u16> {
    match location {
        Location::Register { register } if valid_register(register) => Some(bit(register.parent)),
        Location::Memory { address, .. } if allow_reads => address_inputs(address),
        _ => None,
    }
}

fn valid_register(register: Register) -> bool {
    register.part != RegisterPart::High8
        || matches!(register.parent, Gpr::Rax | Gpr::Rbx | Gpr::Rcx | Gpr::Rdx)
}

struct Step {
    inputs: u16,
    written: Option<Register>,
    flags: bool,
}

impl Step {
    fn read(operation: &Operation, allow_reads: bool) -> Option<Self> {
        let (inputs, written, flags) = match *operation {
            Operation::Nop => (0, None, false),
            Operation::Address {
                destination,
                address,
            } if whole_register(destination) => {
                (address_inputs(address)?, Some(destination), false)
            }
            Operation::Move {
                destination: Location::Register { register },
                source,
                extend,
            } if valid_register(register)
                && match extend {
                    Extend::None => source.width() == register.part.width(),
                    Extend::Zero | Extend::Sign => {
                        source.width().bits() < register.part.width().bits()
                    }
                } =>
            {
                (value_inputs(source, allow_reads)?, Some(register), false)
            }
            Operation::Compare {
                left,
                operator,
                right,
                flags,
            } if full_alu(left, operator, right, flags) => (
                value_inputs(left, allow_reads)? | value_inputs(right, allow_reads)?,
                None,
                true,
            ),
            Operation::Update {
                destination: Location::Register { register },
                operator,
                source,
                flags,
            } => {
                let left = Value::Read {
                    location: Location::Register { register },
                };
                if !valid_register(register) || !full_alu(left, operator, source, flags) {
                    return None;
                }
                let inputs = if left == source && matches!(operator, Alu::Xor | Alu::Subtract) {
                    0
                } else {
                    bit(register.parent) | value_inputs(source, allow_reads)?
                };
                (inputs, Some(register), true)
            }
            _ => return None,
        };
        Some(Self {
            inputs,
            written,
            flags,
        })
    }
}

fn full_alu(left: Value, operator: Alu, right: Value, flags: FlagEffects) -> bool {
    let complete = match operator {
        Alu::Add | Alu::Subtract => FlagEffects::Arithmetic,
        Alu::And | Alu::Or | Alu::Xor => FlagEffects::Logical,
    };
    flags == complete && left.width() == right.width()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_case_that_returns_to_the_dispatcher_does_not_report_a_shortcut() {
        let bytes = [
            0xb8, 1, 0, 0, 0, // mov eax, 1
            0xeb, 0, // jmp dispatcher
            0x83, 0xf8, 1, 0x74, 0xfb, // cmp eax, 1; je dispatcher
            0x83, 0xf8, 2, 0x74, 1,    // cmp eax, 2; je other
            0xc3, // default: ret
            0x31, 0xc0, 0xc3, // other: xor eax, eax; ret
        ];
        let entry = 0x1000;
        let decoded = crate::disasm::disassemble_linear(&bytes, entry, 64);
        let function = crate::ir::lift_function(
            Some(entry),
            entry,
            &decoded,
            Vec::new(),
            Cancellation::NEVER,
        )
        .unwrap();
        let reduction = dispatchers(&function, Cancellation::NEVER).unwrap();
        assert!(reduction.simplified.is_none());
        assert!(reduction.report.changes.is_empty());
        assert!(reduction.report.skipped.is_none());
    }
}
