//! Single-target Win64 branch evidence derived from the file snapshot.

use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm::DisassemblyResult;
use crate::ir::{
    self, Address, AddressWidth, Extend, Gpr, Location, Operation, Register, RegisterPart, Source,
    Target, Value, Width,
    flow::{Layout, constant_written, covers_register, register_projection, written_register},
};
use crate::switches::{ProofInput, begins_inside, executable_entry, independent_entry, read_table};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MAX_TARGETS: usize = 128;
const MAX_STEPS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndirectTarget {
    pub source_va: u64,
    pub target_va: u64,
    pub kind: Kind,
    pub definitions: Vec<Source>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointer_slots: Vec<PointerSlot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Jump,
    Call,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerSlot {
    pub va: u64,
    pub rva: u32,
    pub file_offset: usize,
    pub bytes: [u8; 8],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<Source>,
}

impl IndirectTarget {
    /// Record the value of each proved full-width register load from a slot.
    /// A load that contributes to multiple transfers needs one consistent value.
    pub(crate) fn record_pointer_loads(
        &self,
        layout: &Layout<'_>,
        loads: &mut BTreeMap<u64, u64>,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        for slot in &self.pointer_slots {
            let bits = u64::from_le_bytes(slot.bytes);
            for &source in &slot.reads {
                cancel.check()?;
                let Some(at) = layout.index(source.va) else {
                    continue;
                };
                let instruction = &layout.function.instructions[at];
                if instruction.source == source
                    && matches!(
                        instruction.operation,
                        Operation::Move {
                            destination: Location::Register {
                                register: Register {
                                    part: RegisterPart::Full64,
                                    ..
                                }
                            },
                            source: Value::Read {
                                location: Location::Memory {
                                    width: Width::W64,
                                    ..
                                }
                            },
                            extend: Extend::None,
                        }
                    )
                    && loads
                        .insert(source.va, bits)
                        .is_some_and(|before| before != bits)
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

pub(crate) fn target_at(targets: &[IndirectTarget], address: u64) -> Option<&IndirectTarget> {
    let index = targets
        .binary_search_by_key(&address, |target| target.source_va)
        .ok()?;
    targets.get(index)
}

pub(crate) fn discover(
    result: &DisassemblyResult,
    input: &ProofInput<'_>,
    incoming: &BTreeMap<u64, Vec<u64>>,
    known: &[IndirectTarget],
    recheck: bool,
    cancel: Cancellation<'_>,
) -> Result<Vec<IndirectTarget>, Cancelled> {
    let mut found = Vec::new();
    let capacity = if recheck {
        known.len()
    } else {
        MAX_TARGETS - known.len()
    };
    if capacity == 0 {
        return Ok(found);
    }
    let context = Context {
        result,
        input,
        incoming,
    };
    for instruction in &result.instructions {
        cancel.check()?;
        if !((instruction.is_jmp || instruction.is_call) && instruction.target.is_none())
            || target_at(known, instruction.address).is_some() != recheck
            || context.instruction(instruction.address).is_none()
        {
            continue;
        }
        let (kind, location) = match ir::lift_decoded(instruction) {
            Some(Operation::Jump {
                target: Target::Indirect { location },
            }) => (Kind::Jump, location),
            Some(Operation::Call {
                target: Target::Indirect { location },
                ..
            }) => (Kind::Call, location),
            _ => continue,
        };
        let mut proof = Proof {
            context: &context,
            remaining: MAX_STEPS,
            definitions: BTreeSet::new(),
            slots: BTreeMap::new(),
        };
        let Some(va) = proof.location(instruction.address, location) else {
            continue;
        };
        let regions = match kind {
            Kind::Call => input.call_regions,
            Kind::Jump => input.regions,
        };
        if begins_inside(&result.instructions, va) || !executable_entry(regions, va) {
            continue;
        }
        found.push(IndirectTarget {
            source_va: instruction.address,
            target_va: va,
            kind,
            definitions: proof
                .definitions
                .into_iter()
                .filter_map(|va| context.source(va))
                .collect(),
            pointer_slots: proof.slots.into_values().collect(),
        });
        if found.len() == capacity {
            break;
        }
    }
    Ok(found)
}

struct Context<'a, 'data> {
    result: &'a DisassemblyResult,
    input: &'a ProofInput<'data>,
    incoming: &'a BTreeMap<u64, Vec<u64>>,
}

impl Context<'_, '_> {
    fn instruction(&self, va: u64) -> Option<&crate::disasm::Instruction> {
        let index = self
            .result
            .instructions
            .binary_search_by_key(&va, |i| i.address)
            .ok()?;
        let instruction = &self.result.instructions[index];
        if begins_inside(&self.result.instructions, va)
            || self
                .result
                .instructions
                .get(index + 1)
                .is_some_and(|next| next.address < instruction.end())
        {
            return None;
        }
        Some(instruction)
    }

    fn source(&self, va: u64) -> Option<Source> {
        let instruction = self.instruction(va)?;
        Some(Source {
            va,
            rva: u32::try_from(va.checked_sub(self.input.pe.image_base)?).ok(),
            byte_len: instruction.size,
        })
    }
}

struct Proof<'a, 'data> {
    context: &'a Context<'a, 'data>,
    remaining: usize,
    definitions: BTreeSet<u64>,
    slots: BTreeMap<u64, PointerSlot>,
}

impl Proof<'_, '_> {
    fn location(&mut self, at: u64, location: Location) -> Option<u64> {
        match location {
            Location::Register { register }
                if matches!(register.part, RegisterPart::Full64 | RegisterPart::Low32) =>
            {
                Some(self.register(at, register.parent)? & register.part.width().mask())
            }
            Location::Memory {
                address,
                width: Width::W64,
            } => {
                let va = self.address(at, address)?;
                self.pointer(at, va)
            }
            _ => None,
        }
    }

    fn address(&mut self, at: u64, address: Address) -> Option<u64> {
        if address.width != AddressWidth::W64 {
            return None;
        }
        let mut va = address.displacement;
        if let Some(base) = address.base {
            va = va.wrapping_add(self.register(at, base)?);
        }
        if let Some(index) = address.index {
            va = va.wrapping_add(
                self.register(at, index)?
                    .wrapping_mul(u64::from(address.scale)),
            );
        }
        Some(va)
    }

    fn pointer(&mut self, at: u64, va: u64) -> Option<u64> {
        let slot = read_table(self.context.input, &self.context.result.instructions, va, 8)?;
        let start = u64::from(slot.rva);
        let loader = self.context.input.loader_slots.as_ref()?;
        if loader.start < start + 8 && start < loader.end {
            return None;
        }
        let bytes: [u8; 8] = slot.bytes.try_into().ok()?;
        let read = self.context.source(at)?;
        let slot = self.slots.entry(va).or_insert_with(|| PointerSlot {
            va,
            rva: slot.rva,
            file_offset: slot.file_offset,
            bytes,
            reads: Vec::new(),
        });
        if let Err(index) = slot
            .reads
            .binary_search_by_key(&read.va, |source| source.va)
        {
            slot.reads.insert(index, read);
        }
        Some(u64::from_le_bytes(bytes))
    }

    fn register(&mut self, at: u64, register: Gpr) -> Option<u64> {
        if independent_entry(self.context.result, self.context.input, at) {
            return None;
        }
        let read = Register {
            parent: register,
            part: RegisterPart::Full64,
        };
        let mut consensus = None;
        for &previous in self.context.incoming.get(&at)? {
            self.remaining = self.remaining.checked_sub(1)?;
            let operation = ir::lift_decoded(self.context.instruction(previous)?)?;
            if matches!(operation, Operation::Call { .. })
                || register == Gpr::Rsp
                    && matches!(operation, Operation::Push { .. } | Operation::Pop { .. })
            {
                return None;
            }
            let value = if let Some(written) = written_register(&operation, register) {
                if !covers_register(written, read) {
                    return None;
                }
                let value = if let Some(value) = constant_written(&operation, read) {
                    value
                } else {
                    let bits = match operation {
                        Operation::Address { address, .. } => self.address(previous, address),
                        Operation::Move {
                            source: Value::Read { location },
                            extend: Extend::None,
                            ..
                        } if location.width() == written.part.width() => {
                            self.location(previous, location)
                        }
                        _ => None,
                    }?;
                    register_projection(bits, written, read)?
                };
                self.definitions.insert(previous);
                value
            } else {
                self.register(previous, register)?
            };
            if consensus.is_some_and(|known| known != value) {
                return None;
            }
            consensus = Some(value);
        }
        consensus
    }
}
