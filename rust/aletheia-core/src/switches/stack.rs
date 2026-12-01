//! Reachable selector proof for one stack-backed Win64 dispatcher.

use super::*;
use crate::ir::{
    FlagEffects, Gpr,
    evaluate::{Flags, constant_alu},
};
use std::collections::HashSet;
use std::ops::Range;

pub(crate) mod tail;

const MAX_FUNCTION_BYTES: usize = 4096;
const MAX_INSTRUCTIONS: usize = 256;
const MAX_STATES: usize = 4096;
const MAX_FRAME: i64 = 256;

#[derive(Clone, Copy)]
struct Dispatch {
    state: StackSelector,
    selector: Register,
    base: Register,
    table_va: u64,
    add_va: u64,
    jump_va: u64,
}

pub(crate) fn recover(
    result: &mut DisassemblyResult,
    input: &ProofInput<'_>,
    unwind: &pe::unwind::Info,
    limits: DisassemblyLimits,
    cancel: Cancellation<'_>,
) -> Result<Option<JumpTable>, Cancelled> {
    cancel.check()?;
    let Some((code, entry)) = function_bytes(input, unwind) else {
        return Ok(None);
    };
    let linear = disasm::disassemble_linear_bounded(
        code,
        entry,
        64,
        DisassemblyLimits {
            max_instructions: MAX_INSTRUCTIONS,
            max_decode_attempts: MAX_INSTRUCTIONS,
            ..limits
        },
    );
    if !linear.diagnostics.complete || linear.diagnostics.invalid_instructions != 0 {
        return Ok(None);
    }
    let decoded = &linear.instructions;
    let next_candidate = input
        .catalog
        .candidates
        .partition_point(|candidate| candidate.rva <= unwind.range.start_rva);
    if input
        .catalog
        .candidates
        .get(next_candidate)
        .is_some_and(|candidate| candidate.rva < unwind.range.end_rva)
    {
        return Ok(None);
    }
    let mut candidates = decoded.windows(7).filter_map(dispatch);
    let Some(shape) = candidates.next() else {
        return Ok(None);
    };
    if candidates.next().is_some()
        || result
            .instructions
            .binary_search_by_key(&shape.jump_va, |i| i.address)
            .is_err()
    {
        return Ok(None);
    }
    let encoding = Encoding::RelativeI32 {
        base_va: shape.table_va,
    };
    let trace = Trace {
        decoded,
        input,
        shape,
        encoding,
    };
    let Some(Proof { cases, visited }) = trace.follow(entry, cancel)? else {
        return Ok(None);
    };
    if cases.len() < 2 {
        return Ok(None);
    }
    let mut seeds = cases.iter().map(|case| case.target_va).collect::<Vec<_>>();
    seeds.sort_unstable();
    seeds.dedup();
    let expanded = disasm::extend_regions_cancellable(
        input.regions,
        &seeds,
        64,
        limits,
        cancel,
        result.clone(),
    )?;
    if !expanded.diagnostics.complete
        || expanded.diagnostics.invalid_instructions != 0
        || expanded.diagnostics.out_of_range_targets != 0
        || expanded.function_entries.as_slice() != [entry]
        || expanded.instructions.len() != visited.len()
        || !expanded
            .instructions
            .iter()
            .all(|i| visited.contains(&i.address))
    {
        return Ok(None);
    }
    *result = expanded;
    Ok(Some(JumpTable {
        dispatch_va: shape.jump_va,
        compare_va: None,
        guard_va: None,
        default_va: None,
        stack_state: Some(shape.state),
        setup_capture_va: None,
        selector: shape.selector,
        table_va: shape.table_va,
        encoding,
        cases,
        outside_loader_slots: true,
    }))
}

fn function_bytes<'a>(
    input: &ProofInput<'a>,
    unwind: &pe::unwind::Info,
) -> Option<(&'a [u8], u64)> {
    if unwind.handler_flags != 0 || input.loader_slots.is_none() {
        return None;
    }
    let range = unwind.range;
    let length = usize::try_from(range.end_rva.checked_sub(range.start_rva)?).ok()?;
    if !(1..=MAX_FUNCTION_BYTES).contains(&length) {
        return None;
    }
    let entry = input
        .pe
        .image_base
        .checked_add(u64::from(range.start_rva))?;
    input.regions.iter().find_map(|region| {
        let start = usize::try_from(entry.checked_sub(region.base)?).ok()?;
        Some((region.bytes.get(start..start.checked_add(length)?)?, entry))
    })
}

fn stack_displacement(address: Address) -> Option<i64> {
    (address.width == AddressWidth::W64
        && address.base == Some(Gpr::Rsp)
        && address.index.is_none())
    .then_some(address.displacement as i64)
}

fn dispatch(window: &[Instruction]) -> Option<Dispatch> {
    let [load, spill, reload, base, capture, add, jump] = window else {
        return None;
    };
    let Operation::Move {
        destination: Location::Register { register: low },
        source:
            Value::Read {
                location:
                    Location::Memory {
                        address: slot,
                        width: Width::W32,
                    },
            },
        extend: Extend::None,
    } = ir::lift_decoded(load)?
    else {
        return None;
    };
    let displacement = stack_displacement(slot)?;
    let Operation::Jump {
        target:
            Target::Indirect {
                location: Location::Register { register: selector },
            },
    } = ir::lift_decoded(jump)?
    else {
        return None;
    };
    if low.part != RegisterPart::Low32
        || selector.part != RegisterPart::Full64
        || selector.parent != low.parent
        || selector.parent == Gpr::Rsp
    {
        return None;
    }
    let register = Location::Register { register: selector };
    let Operation::Move {
        destination: spill_slot,
        source,
        extend: Extend::None,
    } = ir::lift_decoded(spill)?
    else {
        return None;
    };
    let Location::Memory {
        address,
        width: Width::W64,
    } = spill_slot
    else {
        return None;
    };
    stack_displacement(address)?;
    if source != (Value::Read { location: register })
        || ir::lift_decoded(reload)?
            != (Operation::Move {
                destination: register,
                source: Value::Read {
                    location: spill_slot,
                },
                extend: Extend::None,
            })
    {
        return None;
    }
    let Operation::Address {
        destination: base_register,
        address:
            Address {
                width: AddressWidth::W64,
                base: None,
                index: None,
                displacement: table_va,
                ..
            },
    } = ir::lift_decoded(base)?
    else {
        return None;
    };
    if base_register.part != RegisterPart::Full64
        || base_register == selector
        || base_register.parent == Gpr::Rsp
    {
        return None;
    }
    let table_slot = Location::Memory {
        address: Address {
            width: AddressWidth::W64,
            base: Some(base_register.parent),
            index: Some(selector.parent),
            scale: 4,
            displacement: 0,
        },
        width: Width::W32,
    };
    if ir::lift_decoded(capture)?
        != (Operation::Move {
            destination: register,
            source: Value::Read {
                location: table_slot,
            },
            extend: Extend::Sign,
        })
        || ir::lift_decoded(add)?
            != (Operation::Update {
                destination: register,
                operator: Alu::Add,
                source: Value::Read {
                    location: Location::Register {
                        register: base_register,
                    },
                },
                flags: FlagEffects::Arithmetic,
            })
    {
        return None;
    }
    Some(Dispatch {
        state: StackSelector {
            load_va: load.address,
            rsp_displacement: displacement,
            capture_va: capture.address,
        },
        selector,
        base: base_register,
        table_va,
        add_va: add.address,
        jump_va: jump.address,
    })
}

struct Trace<'a, 'p> {
    decoded: &'a [Instruction],
    input: &'a ProofInput<'p>,
    shape: Dispatch,
    encoding: Encoding,
}

struct Proof {
    cases: Vec<Case>,
    visited: BTreeSet<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct State {
    registers: [Option<u64>; 16],
    rsp: i64,
    bytes: BTreeMap<i64, u8>,
    flags: Flags,
}

impl State {
    fn stack_range(&self, address: Address, width: Width) -> Option<Range<i64>> {
        let start = self.rsp.checked_add(stack_displacement(address)?)?;
        let end = start.checked_add(i64::from(width.bits() / 8))?;
        (start >= self.rsp && end <= 0).then_some(start..end)
    }

    fn read(&self, location: Location) -> Option<Option<u64>> {
        match location {
            Location::Register { register } => {
                if register.parent == Gpr::Rsp {
                    return None;
                }
                let shift = if register.part == RegisterPart::High8 {
                    8
                } else {
                    0
                };
                Some(
                    self.registers[register.parent as usize]
                        .map(|bits| (bits >> shift) & register.part.width().mask()),
                )
            }
            Location::Memory { address, width } => {
                let mut bits = 0;
                for (i, offset) in self.stack_range(address, width)?.enumerate() {
                    let Some(byte) = self.bytes.get(&offset) else {
                        return Some(None);
                    };
                    bits |= u64::from(*byte) << (8 * i);
                }
                Some(Some(bits))
            }
        }
    }

    fn value(&self, value: Value) -> Option<Option<u64>> {
        match value {
            Value::Read { location } => self.read(location),
            Value::Immediate { width, bits } => Some(Some(bits & width.mask())),
        }
    }

    fn write(&mut self, location: Location, value: Option<u64>) -> Option<()> {
        match location {
            Location::Register { register } => {
                if register.parent == Gpr::Rsp {
                    return None;
                }
                let width = register.part.width();
                let old = &mut self.registers[register.parent as usize];
                *old = match register.part {
                    RegisterPart::Low32 | RegisterPart::Full64 => {
                        value.map(|bits| bits & width.mask())
                    }
                    part => {
                        let shift = if part == RegisterPart::High8 { 8 } else { 0 };
                        old.zip(value).map(|(prior, bits)| {
                            (prior & !(width.mask() << shift)) | ((bits & width.mask()) << shift)
                        })
                    }
                };
            }
            Location::Memory { address, width } => {
                for (i, offset) in self.stack_range(address, width)?.enumerate() {
                    if let Some(bits) = value {
                        self.bytes.insert(offset, (bits >> (8 * i)) as u8);
                    } else {
                        self.bytes.remove(&offset);
                    }
                }
            }
        }
        Some(())
    }

    fn alu(
        &mut self,
        operator: Alu,
        flags: FlagEffects,
        width: Width,
        left: Option<u64>,
        right: Option<u64>,
    ) -> Option<u64> {
        let known = left
            .zip(right)
            .and_then(|(l, r)| constant_alu(operator, flags, width, l, r).ok());
        let previous_carry = self.flags.carry;
        self.flags = known.map(|(_, flags)| flags).unwrap_or_default();
        if flags == FlagEffects::PreserveCarry {
            self.flags.carry = previous_carry;
        }
        known.map(|(value, _)| value)
    }

    fn step(&mut self, operation: &Operation) -> Option<()> {
        match *operation {
            Operation::Nop => {}
            Operation::Move {
                destination,
                source,
                extend,
            } => {
                let value = self.value(source)?.map(|bits| {
                    if extend == Extend::Sign {
                        let shift = 64 - source.width().bits();
                        (((bits << shift) as i64) >> shift) as u64
                    } else {
                        bits
                    }
                });
                self.write(destination, value)?;
            }
            Operation::Address {
                destination,
                address:
                    Address {
                        width: AddressWidth::W64,
                        base: None,
                        index: None,
                        displacement,
                        ..
                    },
            } => self.write(
                Location::Register {
                    register: destination,
                },
                Some(displacement),
            )?,
            Operation::Update {
                destination:
                    Location::Register {
                        register:
                            Register {
                                parent: Gpr::Rsp,
                                part: RegisterPart::Full64,
                            },
                    },
                operator,
                source: Value::Immediate { bits, .. },
                flags: FlagEffects::Arithmetic,
            } => {
                let amount = i64::try_from(bits).ok()?;
                self.rsp = match operator {
                    Alu::Add => self.rsp.checked_add(amount)?,
                    Alu::Subtract => self.rsp.checked_sub(amount)?,
                    _ => return None,
                };
                if !(-MAX_FRAME..=0).contains(&self.rsp) {
                    return None;
                }
                self.bytes.retain(|&offset, _| offset >= self.rsp);
                self.flags = Flags::default();
            }
            Operation::Update {
                destination,
                operator,
                source,
                flags,
            } => {
                let (left, right) = (self.read(destination)?, self.value(source)?);
                let value = self.alu(operator, flags, destination.width(), left, right);
                self.write(destination, value)?;
            }
            Operation::Compare {
                left,
                operator,
                right,
                flags,
            } => {
                self.alu(
                    operator,
                    flags,
                    left.width(),
                    self.value(left)?,
                    self.value(right)?,
                );
            }
            _ => return None,
        }
        Some(())
    }
}

impl Trace<'_, '_> {
    fn follow(&self, entry: u64, cancel: Cancellation<'_>) -> Result<Option<Proof>, Cancelled> {
        let mut queue = vec![(entry, State::default())];
        let mut seen = HashSet::new();
        let mut visited = BTreeSet::new();
        let mut cases = BTreeMap::new();
        while let Some((va, state)) = queue.pop() {
            cancel.check()?;
            if seen.len() >= MAX_STATES {
                return Ok(None);
            }
            if seen.insert((va, state.clone())) {
                visited.insert(va);
                if self.advance(va, state, &mut queue, &mut cases).is_none() {
                    return Ok(None);
                }
            }
        }
        if !cases.is_empty() {
            // The table load, ADD and JMP have one combined transfer.
            visited.extend([self.shape.add_va, self.shape.jump_va]);
        }
        Ok(Some(Proof {
            cases: cases.into_values().collect(),
            visited,
        }))
    }

    fn edge(&self, target: u64) -> Option<u64> {
        let setup = self.shape.state.load_va;
        (!(setup < target && target <= self.shape.jump_va)).then_some(target)
    }

    fn advance(
        &self,
        va: u64,
        mut state: State,
        queue: &mut Vec<(u64, State)>,
        cases: &mut BTreeMap<u32, Case>,
    ) -> Option<()> {
        let instruction =
            &self.decoded[self.decoded.binary_search_by_key(&va, |i| i.address).ok()?];
        let next = instruction.checked_end()?;
        if va == self.shape.state.capture_va {
            let (target, displacement) = self.case(&state, cases)?;
            let selector = Location::Register {
                register: self.shape.selector,
            };
            let actual = state.alu(
                Alu::Add,
                FlagEffects::Arithmetic,
                Width::W64,
                Some(displacement),
                Some(self.shape.table_va),
            )?;
            if actual != target {
                return None;
            }
            state.write(selector, Some(target))?;
            queue.push((self.edge(target)?, state));
            return Some(());
        }
        match ir::lift_decoded(instruction)? {
            Operation::Return { stack_adjust: 0 } if state.rsp == 0 => {}
            Operation::Jump {
                target: Target::Direct { va },
            } => {
                queue.push((self.edge(va)?, state));
            }
            Operation::Branch {
                condition,
                target_va,
                fallthrough_va,
            } => {
                let test = state.flags.test(condition).ok();
                if test != Some(true) {
                    queue.push((self.edge(fallthrough_va)?, state.clone()));
                }
                if test != Some(false) {
                    queue.push((self.edge(target_va)?, state));
                }
            }
            Operation::ConditionalMove {
                destination,
                source,
                condition,
            } => {
                let new = state.read(source)?;
                let to = Location::Register {
                    register: destination,
                };
                let test = state.flags.test(condition).ok();
                if test != Some(true) {
                    let mut unchanged = state.clone();
                    if destination.part == RegisterPart::Low32 {
                        unchanged.write(to, unchanged.read(to)?)?;
                    }
                    queue.push((next, unchanged));
                }
                if test != Some(false) {
                    state.write(to, new)?;
                    queue.push((next, state));
                }
            }
            operation => {
                state.step(&operation)?;
                queue.push((next, state));
            }
        }
        Some(())
    }

    fn case(&self, state: &State, cases: &mut BTreeMap<u32, Case>) -> Option<(u64, u64)> {
        if state.registers[self.shape.base.parent as usize] != Some(self.shape.table_va) {
            return None;
        }
        let index = u32::try_from(state.registers[self.shape.selector.parent as usize]?).ok()?;
        if index as usize >= MAX_CASES {
            return None;
        }
        if let std::collections::btree_map::Entry::Vacant(entry) = cases.entry(index) {
            let slot_va = self.shape.table_va.checked_add(u64::from(index) * 4)?;
            let slot = read_table(self.input, self.decoded, slot_va, 4)?;
            if self
                .input
                .pe
                .sections
                .iter()
                .any(|section| section.executable && section.contains_rva(slot.rva))
            {
                return None;
            }
            let target = self.encoding.target(slot.bytes)?;
            let case = Case {
                index,
                entry_va: slot_va,
                entry_rva: slot.rva,
                file_offset: slot.file_offset,
                bytes: slot.bytes.to_vec(),
                target_va: target,
                remap: None,
            };
            if !outside_loader_slots(
                std::slice::from_ref(&case),
                self.input.loader_slots.as_ref(),
            ) {
                return None;
            }
            entry.insert(case);
        }
        let case = cases.get(&index)?;
        let displacement = i64::from(i32::from_le_bytes(case.bytes.as_slice().try_into().ok()?));
        Some((case.target_va, displacement as u64))
    }
}
