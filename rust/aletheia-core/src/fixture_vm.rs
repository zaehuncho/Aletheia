//! A purpose-built test VM and a bounded lift into Aletheia's integer IR.

use crate::analysis::DisasmView;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::{self, DecompiledFunction};
use crate::disasm;
use crate::ir::{self, *};
use crate::references::{CrossReference, ReferenceKind};
use serde::{Deserialize, Serialize};

const HEADER: &[u8; 8] = b"ALVM\x01\r\n\0";
const INSTRUCTION_BYTES: usize = 4;
const MAX_INSTRUCTIONS: usize = 1024;
const MAX_STEPS: u32 = 10_000;
const SLOT_BASE: u64 = 0x10000;
const RETURN_SLOT: u64 = 0x20000;
const REGISTERS: [Gpr; 4] = [Gpr::Rax, Gpr::Rcx, Gpr::Rdx, Gpr::R8];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unrecognized fixture VM header or version")]
    Header,
    #[error("fixture VM requires 1 to {MAX_INSTRUCTIONS} complete four-byte instructions")]
    Size,
    #[error("unresolved bytecode offset {0:#x}")]
    Offset(u32),
    #[error("unsupported bytecode at offset {0:#x}")]
    Unsupported(u32),
    #[error("conditional branch at offset {0:#x} reads an undefined zero flag")]
    UndefinedCondition(u32),
    #[error("fixture VM exhausted its step budget at offset {0:#x}")]
    StepBudget(u32),
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error(transparent)]
    Ir(#[from] ir::evaluate::EvalError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Diagnostic {
    UnsupportedOpcode { offset: u32, opcode: u8 },
    InvalidOperands { offset: u32, opcode: u8 },
    UnresolvedEdge { offset: u32, target: u32 },
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::UnsupportedOpcode { offset, opcode } => write!(
                f,
                "Unsupported bytecode opcode {opcode:#04x} at offset {offset:#x}."
            ),
            Self::InvalidOperands { offset, opcode } => write!(
                f,
                "Invalid operands for bytecode opcode {opcode:#04x} at offset {offset:#x}."
            ),
            Self::UnresolvedEdge { offset, target } => write!(
                f,
                "Unresolved bytecode edge from offset {offset:#x} to {target:#x}."
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listing {
    pub offset: u32,
    pub bytes: [u8; INSTRUCTION_BYTES],
    pub mnemonic: &'static str,
    pub operands: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    pub format_version: u32,
    pub instruction_count: usize,
    pub code_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub format_version: u32,
    pub instructions: Vec<Listing>,
    pub diagnostics: Vec<Diagnostic>,
}

pub struct Analysis {
    pub evidence: Evidence,
    pub ir: ir::Function,
    pub decompiled: DecompiledFunction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    pub addend: u32,
    pub count: u32,
    pub slots: [u32; 4],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Output {
    pub value: u32,
    pub slots: [u32; 4],
    pub steps: u32,
}

pub struct Program<'a> {
    words: &'a [[u8; INSTRUCTION_BYTES]],
}

pub fn is_artifact(bytes: &[u8]) -> bool {
    bytes.starts_with(&HEADER[..4])
}

impl<'a> Program<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let code = bytes.strip_prefix(HEADER).ok_or(Error::Header)?;
        let (words, trailing) = code.as_chunks::<INSTRUCTION_BYTES>();
        if words.is_empty() || words.len() > MAX_INSTRUCTIONS || !trailing.is_empty() {
            return Err(Error::Size);
        }
        Ok(Self { words })
    }

    fn contains(&self, offset: u32) -> bool {
        let offset = offset as usize;
        offset.is_multiple_of(INSTRUCTION_BYTES) && offset / INSTRUCTION_BYTES < self.words.len()
    }

    pub fn analyze(&self, cancel: Cancellation<'_>) -> Result<Analysis, Error> {
        let (evidence, ir) = self.lift(cancel)?;
        let decompiled = decompile::native::render_fixture_vm(&ir, cancel)?;
        Ok(Analysis {
            evidence,
            ir,
            decompiled,
        })
    }

    pub fn metadata(&self) -> Metadata {
        Metadata {
            format_version: 1,
            instruction_count: self.words.len(),
            code_bytes: self.words.len() * INSTRUCTION_BYTES,
        }
    }

    fn lift(&self, cancel: Cancellation<'_>) -> Result<(Evidence, ir::Function), Error> {
        cancel.check()?;
        let mut listing = Vec::with_capacity(self.words.len());
        let mut diagnostics = Vec::new();
        let mut instructions = Vec::with_capacity(self.words.len());
        for (index, &word) in self.words.iter().enumerate() {
            cancel.check()?;
            let offset = (index * INSTRUCTION_BYTES) as u32;
            let next = offset + INSTRUCTION_BYTES as u32;
            let (mnemonic, operands, operation) = match decode(word, offset) {
                Ok(decoded) => {
                    for target in decoded.successors(next).into_iter().flatten() {
                        if !self.contains(target) {
                            diagnostics.push(Diagnostic::UnresolvedEdge { offset, target });
                        }
                    }
                    (decoded.mnemonic(), decoded.operands(), decoded.lift(next))
                }
                Err(issue) => {
                    diagnostics.push(issue);
                    (
                        "unknown",
                        format!("{:#04x}", word[0]),
                        Operation::Unknown {
                            mnemonic: format!(
                                "bytecode {:02x} {:02x} {:02x} {:02x}",
                                word[0], word[1], word[2], word[3]
                            ),
                            direct_target: None,
                        },
                    )
                }
            };
            listing.push(Listing {
                offset,
                bytes: word,
                mnemonic,
                operands,
            });
            instructions.push(Instruction {
                source: Source {
                    va: u64::from(offset),
                    rva: None,
                    byte_len: INSTRUCTION_BYTES as u32,
                },
                operation,
            });
        }
        let ir = ir::Function {
            schema_version: ir::SCHEMA_VERSION,
            entry_va: 0,
            instructions,
            warnings: diagnostics.iter().map(ToString::to_string).collect(),
            jump_tables: Vec::new(),
            indirect_targets: Vec::new(),
            shortcut_reads: Vec::new(),
            seh: None,
            cxx_eh: None,
            call_effects: Vec::new(),
        };
        Ok((
            Evidence {
                format_version: 1,
                instructions: listing,
                diagnostics,
            },
            ir,
        ))
    }

    pub fn disassemble(&self, cancel: Cancellation<'_>) -> Result<DisasmView, Error> {
        let (evidence, ir) = self.lift(cancel)?;
        let mut instructions = Vec::with_capacity(evidence.instructions.len());
        let mut references = Vec::new();
        for (listing, instruction) in evidence.instructions.iter().zip(&ir.instructions) {
            cancel.check()?;
            let operation = &instruction.operation;
            let target = match *operation {
                Operation::Jump {
                    target: Target::Direct { va },
                } => Some(va),
                Operation::Branch { target_va, .. } => Some(target_va),
                _ => None,
            };
            if let Some(target) = target {
                references.push(CrossReference {
                    source: instruction.source.va,
                    target,
                    kind: ReferenceKind::Jump,
                    code_target: self.contains(target as u32),
                    detail: None,
                });
            }
            instructions.push(disasm::Instruction {
                address: instruction.source.va,
                size: instruction.source.byte_len,
                mnemonic: listing.mnemonic.into(),
                op_str: listing.operands.clone(),
                bytes: listing.bytes.to_vec(),
                target,
                is_call: false,
                is_direct_near_call: false,
                is_direct_near_jump: target.is_some(),
                data_target: None,
                is_ret: matches!(operation, Operation::Return { .. }),
                // The listing keeps the record visible, while the CFG stops at its unknown effects.
                is_jmp: matches!(
                    operation,
                    Operation::Jump { .. } | Operation::Unknown { .. }
                ),
                is_cond_jmp: matches!(operation, Operation::Branch { .. }),
            });
        }
        let out_of_range_targets = evidence
            .diagnostics
            .iter()
            .filter(|diagnostic| matches!(diagnostic, Diagnostic::UnresolvedEdge { .. }))
            .count();
        Ok(DisasmView {
            base_rva: 0,
            entry_va: Some(0),
            blocks: disasm::build_cfg(&instructions),
            instructions,
            function_entries: vec![0],
            references,
            jump_tables: Vec::new(),
            indirect_targets: Vec::new(),
            seh: None,
            cxx_eh: None,
            warnings: ir.warnings,
            diagnostics: disasm::DisassemblyDiagnostics {
                invalid_instructions: evidence.diagnostics.len() - out_of_range_targets,
                out_of_range_targets,
                decode_attempts: evidence.instructions.len(),
                ..Default::default()
            },
        })
    }

    /// Interpret bytecode using only four registers, four memory slots, and a step budget.
    pub fn run(&self, input: Input, max_steps: u32) -> Result<Output, Error> {
        let mut registers = [0, input.addend, input.count, 0];
        let mut slots = input.slots;
        let mut zero = None;
        let mut offset = 0;
        for steps in 1..=max_steps.min(MAX_STEPS) {
            if !self.contains(offset) {
                return Err(Error::Offset(offset));
            }
            let word = self.words[offset as usize / INSTRUCTION_BYTES];
            let instruction = decode(word, offset).map_err(|_| Error::Unsupported(offset))?;
            let mut next = offset + INSTRUCTION_BYTES as u32;
            match instruction {
                Decoded::Immediate { dst, value } => registers[dst] = value,
                Decoded::Copy { dst, src } => registers[dst] = registers[src],
                Decoded::Add { dst, src } => {
                    registers[dst] = registers[dst].wrapping_add(registers[src]);
                    zero = Some(registers[dst] == 0);
                }
                Decoded::Xor { dst, src } => {
                    registers[dst] ^= registers[src];
                    zero = Some(registers[dst] == 0);
                }
                Decoded::Subtract { dst, value } => {
                    registers[dst] = registers[dst].wrapping_sub(value);
                    zero = Some(registers[dst] == 0);
                }
                Decoded::Compare { reg, value } => zero = Some(registers[reg] == value),
                Decoded::Load { reg, slot } => registers[reg] = slots[slot],
                Decoded::Store { reg, slot } => slots[slot] = registers[reg],
                Decoded::Branch { equal, target } => {
                    if zero.ok_or(Error::UndefinedCondition(offset))? == equal {
                        next = target;
                    }
                }
                Decoded::Jump { target } => next = target,
                Decoded::Return => {
                    return Ok(Output {
                        value: registers[0],
                        slots,
                        steps,
                    });
                }
            }
            offset = next;
        }
        Err(Error::StepBudget(offset))
    }
}

/// Evaluate the lifted program in the common model. Its synthetic return slot
/// represents the caller boundary and is outside the VM's visible memory.
pub fn run_lifted(function: &ir::Function, input: Input, max_steps: u32) -> Result<Output, Error> {
    let mut model = ir::evaluate::Machine::default();
    model.set_register(Gpr::Rcx, u64::from(input.addend));
    model.set_register(Gpr::Rdx, u64::from(input.count));
    model.set_register(Gpr::Rsp, RETURN_SLOT);
    model.map_memory(
        SLOT_BASE,
        input.slots.into_iter().flat_map(u32::to_le_bytes).collect(),
        true,
    )?;
    model.map_memory(RETURN_SLOT, u64::MAX.to_le_bytes().to_vec(), false)?;
    let result = model.run(function, max_steps.min(MAX_STEPS))?;
    let mut slots = [0; 4];
    for (index, value) in slots.iter_mut().enumerate() {
        *value = result
            .machine
            .read_memory(slot_address(index), Width::W32)? as u32;
    }
    Ok(Output {
        value: result.machine.register(Gpr::Rax) as u32,
        slots,
        steps: result.steps,
    })
}

fn slot_address(slot: usize) -> u64 {
    SLOT_BASE + slot as u64 * 4
}

#[derive(Clone, Copy)]
enum Decoded {
    Immediate { dst: usize, value: u32 },
    Copy { dst: usize, src: usize },
    Add { dst: usize, src: usize },
    Xor { dst: usize, src: usize },
    Subtract { dst: usize, value: u32 },
    Compare { reg: usize, value: u32 },
    Load { reg: usize, slot: usize },
    Store { reg: usize, slot: usize },
    Branch { equal: bool, target: u32 },
    Jump { target: u32 },
    Return,
}

fn decode([opcode, a, b, c]: [u8; INSTRUCTION_BYTES], offset: u32) -> Result<Decoded, Diagnostic> {
    let a = usize::from(a);
    let immediate = u32::from(u16::from_le_bytes([b, c]));
    let b = usize::from(b);
    let register = || a < REGISTERS.len();
    let pair = || register() && b < REGISTERS.len() && c == 0;
    let instruction = match opcode {
        0x10 if register() => Decoded::Immediate {
            dst: a,
            value: immediate,
        },
        0x11 if pair() => Decoded::Copy { dst: a, src: b },
        0x12 if pair() => Decoded::Add { dst: a, src: b },
        0x13 if pair() => Decoded::Xor { dst: a, src: b },
        0x14 if register() => Decoded::Subtract {
            dst: a,
            value: immediate,
        },
        0x15 if register() => Decoded::Compare {
            reg: a,
            value: immediate,
        },
        0x16 if pair() => Decoded::Load { reg: a, slot: b },
        0x17 if pair() => Decoded::Store { reg: a, slot: b },
        0x20 | 0x23 if a == 0 => Decoded::Branch {
            equal: opcode == 0x20,
            target: immediate,
        },
        0x21 if a == 0 => Decoded::Jump { target: immediate },
        0x22 if a == 0 && immediate == 0 => Decoded::Return,
        0x10..=0x17 | 0x20..=0x23 => return Err(Diagnostic::InvalidOperands { offset, opcode }),
        _ => return Err(Diagnostic::UnsupportedOpcode { offset, opcode }),
    };
    Ok(instruction)
}

impl Decoded {
    fn mnemonic(self) -> &'static str {
        match self {
            Self::Immediate { .. } => "movi",
            Self::Copy { .. } => "mov",
            Self::Add { .. } => "add",
            Self::Xor { .. } => "xor",
            Self::Subtract { .. } => "subi",
            Self::Compare { .. } => "cmpi",
            Self::Load { .. } => "load",
            Self::Store { .. } => "store",
            Self::Branch { equal: true, .. } => "jz",
            Self::Branch { equal: false, .. } => "jnz",
            Self::Jump { .. } => "jmp",
            Self::Return => "ret",
        }
    }

    fn successors(self, next: u32) -> [Option<u32>; 2] {
        match self {
            Self::Return => [None, None],
            Self::Jump { target } => [Some(target), None],
            Self::Branch { target, .. } => [Some(target), Some(next)],
            _ => [Some(next), None],
        }
    }

    fn operands(self) -> String {
        match self {
            Self::Immediate { dst, value }
            | Self::Subtract { dst, value }
            | Self::Compare { reg: dst, value } => format!("r{dst}, {value:#x}"),
            Self::Copy { dst, src } | Self::Add { dst, src } | Self::Xor { dst, src } => {
                format!("r{dst}, r{src}")
            }
            Self::Load { reg, slot } => format!("r{reg}, slot[{slot}]"),
            Self::Store { reg, slot } => format!("slot[{slot}], r{reg}"),
            Self::Branch { target, .. } | Self::Jump { target } => format!("{target:#x}"),
            Self::Return => String::new(),
        }
    }

    fn lift(self, next: u32) -> Operation {
        let reg = |index: usize| Location::Register {
            register: Register {
                parent: REGISTERS[index],
                part: RegisterPart::Low32,
            },
        };
        let read = |index| Value::Read {
            location: reg(index),
        };
        let immediate = |value| Value::Immediate {
            width: Width::W32,
            bits: u64::from(value),
        };
        let slot = |index| Location::Memory {
            width: Width::W32,
            address: Address {
                width: AddressWidth::W64,
                base: None,
                index: None,
                scale: 1,
                displacement: slot_address(index),
            },
        };
        let mov = |destination, source| Operation::Move {
            destination,
            source,
            extend: Extend::None,
        };
        let update = |dst, operator, source, flags| Operation::Update {
            destination: reg(dst),
            operator,
            source,
            flags,
        };
        match self {
            Self::Immediate { dst, value } => mov(reg(dst), immediate(value)),
            Self::Copy { dst, src } => mov(reg(dst), read(src)),
            Self::Add { dst, src } => update(dst, Alu::Add, read(src), FlagEffects::Arithmetic),
            Self::Xor { dst, src } => update(dst, Alu::Xor, read(src), FlagEffects::Logical),
            Self::Subtract { dst, value } => update(
                dst,
                Alu::Subtract,
                immediate(value),
                FlagEffects::Arithmetic,
            ),
            Self::Compare { reg, value } => Operation::Compare {
                left: read(reg),
                operator: Alu::Subtract,
                right: immediate(value),
                flags: FlagEffects::Arithmetic,
            },
            Self::Load {
                reg: dst,
                slot: source,
            } => mov(
                reg(dst),
                Value::Read {
                    location: slot(source),
                },
            ),
            Self::Store {
                reg: src,
                slot: destination,
            } => mov(slot(destination), read(src)),
            Self::Branch { equal, target } => Operation::Branch {
                condition: if equal {
                    Condition::Equal
                } else {
                    Condition::NotEqual
                },
                target_va: u64::from(target),
                fallthrough_va: u64::from(next),
            },
            Self::Jump { target } => Operation::Jump {
                target: Target::Direct {
                    va: u64::from(target),
                },
            },
            Self::Return => Operation::Return { stack_adjust: 0 },
        }
    }
}

/// A benign function with a zero-iteration path, a back edge, and observable memory.
pub fn reference_fixture() -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    for word in [
        [0x10, 0, 0, 0],  // 0x00    result = 0
        [0x16, 3, 0, 0],  // 0x04    seed = slot[0]
        [0x15, 2, 0, 0],  // 0x08    compare count with zero
        [0x23, 0, 20, 0], // 0x0c    enter the loop if count is nonzero
        [0x21, 0, 40, 0], // 0x10    skip to the store
        [0x12, 0, 1, 0],  // 0x14    result += addend
        [0x13, 0, 3, 0],  // 0x18    result ^= seed
        [0x14, 2, 1, 0],  // 0x1c    count -= 1
        [0x15, 2, 0, 0],  // 0x20    compare count with zero
        [0x23, 0, 20, 0], // 0x24    repeat if count is nonzero
        [0x17, 0, 1, 0],  // 0x28    slot[1] = result
        [0x22, 0, 0, 0],  // 0x2c    return result
    ] {
        bytes.extend_from_slice(&word);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mutations as mutations;

    fn expected(input: Input) -> Output {
        let mut value = 0u32;
        for _ in 0..input.count {
            value = value.wrapping_add(input.addend) ^ input.slots[0];
        }
        let mut slots = input.slots;
        slots[1] = value;
        Output {
            value,
            slots,
            steps: if input.count == 0 {
                7
            } else {
                6 + 5 * input.count
            },
        }
    }

    #[test]
    fn shared_ir_matches_fixture_returns_memory_and_steps() {
        let bytes = reference_fixture();
        let program = Program::parse(&bytes).unwrap();
        let analysis = program.analyze(Cancellation::NEVER).unwrap();
        assert!(analysis.evidence.diagnostics.is_empty());
        let mut state = 0x6e4c_016du32;
        for index in 0..512 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let input = Input {
                addend: match index {
                    0 => 0,
                    1 | 2 => u32::MAX,
                    _ => state.rotate_left(7),
                },
                count: match index {
                    0 => 0,
                    1 => 1,
                    2 => 2,
                    3 => 1000,
                    _ => index % 64,
                },
                slots: [state ^ 0x51, 0xffff_ffff, state.rotate_right(11), index],
            };
            let reference = expected(input);
            assert_eq!(
                program.run(input, MAX_STEPS).unwrap(),
                reference,
                "interpreter input {input:?}"
            );
            assert_eq!(
                run_lifted(&analysis.ir, input, MAX_STEPS).unwrap(),
                reference,
                "IR input {input:?}"
            );
        }
        assert_eq!(analysis.ir.instructions.len(), 12);
        assert!(
            analysis
                .ir
                .instructions
                .iter()
                .zip(&analysis.evidence.instructions)
                .all(|(ir, source)| {
                    ir.source.va == u64::from(source.offset)
                        && ir.source.rva.is_none()
                        && ir.source.byte_len == 4
                })
        );
        let mapped = &analysis.decompiled.source_locations;
        assert!(mapped.iter().any(|line| line.address == 0x14));
        assert!(mapped.iter().any(|line| line.address == 0x24));
        let returned = mapped.iter().find(|line| line.address == 0x2c).unwrap();
        assert!(
            analysis
                .decompiled
                .source
                .lines()
                .nth(returned.line - 1)
                .unwrap()
                .contains("return eax;")
        );
        assert!(
            analysis
                .decompiled
                .source
                .contains("Fixture input registers")
        );
    }

    fn bytes(words: &[[u8; 4]]) -> Vec<u8> {
        HEADER
            .iter()
            .copied()
            .chain(words.iter().flatten().copied())
            .collect()
    }

    #[test]
    fn copy_and_taken_or_untaken_zero_branch_use_the_same_registers() {
        let code = bytes(&[
            [0x11, 0, 1, 0],
            [0x15, 2, 0, 0],
            [0x20, 0, 16, 0],
            [0x12, 0, 2, 0],
            [0x22, 0, 0, 0],
        ]);
        let program = Program::parse(&code).unwrap();
        let analysis = program.analyze(Cancellation::NEVER).unwrap();
        for (count, value) in [(0, u32::MAX), (2, 1)] {
            let input = Input {
                addend: u32::MAX,
                count,
                slots: [0; 4],
            };
            let result = program.run(input, 10).unwrap();
            assert_eq!(result.value, value);
            assert_eq!(run_lifted(&analysis.ir, input, 10).unwrap(), result);
        }
    }

    #[test]
    fn malformed_instructions_and_edges_keep_offsets_and_stop_evaluation() {
        let code = bytes(&[
            [0x21, 0, 2, 0],
            [0xff, 2, 3, 9],
            [0x17, 4, 0, 0],
            [0x10, 0, 1, 0],
        ]);
        let program = Program::parse(&code).unwrap();
        let input = Input {
            addend: 0,
            count: 0,
            slots: [0; 4],
        };
        let analysis = program.analyze(Cancellation::NEVER).unwrap();
        let listing = program.disassemble(Cancellation::NEVER).unwrap();
        assert!(listing.diagnostics.complete);
        assert_eq!(listing.diagnostics.stop_reason, None);
        assert_eq!(listing.diagnostics.invalid_instructions, 2);
        assert_eq!(listing.diagnostics.out_of_range_targets, 2);
        assert_eq!(
            analysis.evidence.diagnostics,
            [
                Diagnostic::UnresolvedEdge {
                    offset: 0,
                    target: 2
                },
                Diagnostic::UnsupportedOpcode {
                    offset: 4,
                    opcode: 0xff
                },
                Diagnostic::InvalidOperands {
                    offset: 8,
                    opcode: 0x17
                },
                Diagnostic::UnresolvedEdge {
                    offset: 12,
                    target: 16
                },
            ]
        );
        assert!(matches!(
            analysis.ir.instructions[1].operation,
            Operation::Unknown { .. }
        ));
        assert!(matches!(program.run(input, 10), Err(Error::Offset(2))));
        assert!(matches!(
            run_lifted(&analysis.ir, input, 10),
            Err(Error::Ir(ir::evaluate::EvalError::MissingInstruction(2)))
        ));

        let loop_code = bytes(&[[0x21, 0, 0, 0]]);
        let loop_program = Program::parse(&loop_code).unwrap();
        let lifted = loop_program.analyze(Cancellation::NEVER).unwrap();
        assert!(matches!(
            loop_program.run(input, 5),
            Err(Error::StepBudget(0))
        ));
        assert!(matches!(
            run_lifted(&lifted.ir, input, 5),
            Err(Error::Ir(ir::evaluate::EvalError::StepBudget(0)))
        ));
        assert!(matches!(
            program.analyze(Cancellation::new(&|| true)),
            Err(Error::Cancelled(_))
        ));
        assert!(matches!(
            Program::parse(&code[..code.len() - 1]),
            Err(Error::Size)
        ));

        let branch_code = bytes(&[[0x20, 0, 4, 0], [0x22, 0, 0, 0]]);
        let branch = Program::parse(&branch_code).unwrap();
        let lifted = branch.analyze(Cancellation::NEVER).unwrap();
        assert!(matches!(
            branch.run(input, 5),
            Err(Error::UndefinedCondition(0))
        ));
        assert!(matches!(
            run_lifted(&lifted.ir, input, 5),
            Err(Error::Ir(ir::evaluate::EvalError::UndefinedFlag(_)))
        ));
    }

    #[test]
    fn bounded_fixture_vm_mutations_match_the_lifted_model() {
        use ir::evaluate::EvalError;

        const CASES: usize = 256;
        const STEPS: u32 = 64;
        let seeds = [
            reference_fixture(),
            bytes(&[[0x20, 0, 8, 0], [0x21, 0, 4, 0], [0x22, 0, 0, 0]]),
            bytes(&[[0x21, 0, 0, 0], [0x17, 3, 2, 0], [0x22, 0, 0, 0]]),
        ];
        let inputs = [
            Input {
                addend: 0,
                count: 0,
                slots: [0; 4],
            },
            Input {
                addend: u32::MAX,
                count: 8,
                slots: [0x8000_0000, 1, 2, 3],
            },
            Input {
                addend: 42,
                count: 20,
                slots: [0xaf, 0x200, 3, 0x11],
            },
        ];
        let start = std::time::Instant::now();
        let mut accepted = 0;
        let mut returns = 0;
        let mut traps = 0;
        for (index, seed) in seeds.iter().enumerate() {
            for (pass, prefix) in [0, HEADER.len()].into_iter().enumerate() {
                let state = 0x70bc + (2 * index + pass) as u64;
                for (case, body) in
                    mutations::byte_mutations(&seed[prefix..], CASES, state).enumerate()
                {
                    let label = format!("fixture {index}, pass {pass}, case {case}");
                    let mutated = [&seed[..prefix], &body].concat();
                    let Ok(program) = Program::parse(&mutated) else {
                        continue;
                    };
                    accepted += 1;
                    let analysis = program.analyze(Cancellation::NEVER).expect(&label);
                    assert_eq!(
                        analysis.evidence.instructions.len(),
                        program.metadata().instruction_count,
                        "{label}"
                    );
                    for (index, record) in analysis.evidence.instructions.iter().enumerate() {
                        let offset = index * INSTRUCTION_BYTES;
                        let file_offset = HEADER.len() + offset;
                        assert_eq!(record.offset as usize, offset, "{label}");
                        assert_eq!(
                            record.bytes,
                            mutated[file_offset..file_offset + INSTRUCTION_BYTES],
                            "{label}"
                        );
                    }
                    assert!(
                        analysis.decompiled.source_locations.iter().all(|location| {
                            u32::try_from(location.address)
                                .is_ok_and(|offset| program.contains(offset))
                        }),
                        "{label}: pseudocode link outside bytecode"
                    );
                    for input in inputs {
                        match (
                            program.run(input, STEPS),
                            run_lifted(&analysis.ir, input, STEPS),
                        ) {
                            (Ok(direct), Ok(lifted)) => {
                                assert_eq!(direct, lifted, "{label}: {input:?}");
                                assert!(direct.steps <= STEPS, "{label}");
                                returns += 1;
                            }
                            (
                                Err(Error::Offset(a)),
                                Err(Error::Ir(EvalError::MissingInstruction(b))),
                            )
                            | (
                                Err(Error::Unsupported(a)),
                                Err(Error::Ir(EvalError::Unsupported(b))),
                            )
                            | (
                                Err(Error::StepBudget(a)),
                                Err(Error::Ir(EvalError::StepBudget(b))),
                            ) => {
                                assert_eq!(u64::from(a), b, "{label}: {input:?}");
                                traps += 1;
                            }
                            (
                                Err(Error::UndefinedCondition(_)),
                                Err(Error::Ir(EvalError::UndefinedFlag(_))),
                            ) => {
                                traps += 1;
                            }
                            (direct, lifted) => {
                                panic!("{label}: {input:?}, direct {direct:?}, lifted {lifted:?}")
                            }
                        }
                    }
                }
            }
        }
        assert!((1..1536).contains(&accepted) && returns > 0 && traps > 0);
        println!(
            "1536 fixture VM mutations, {accepted} accepted containers, {returns} matching returns and {traps} matching traps in {:?}",
            start.elapsed()
        );
    }
}
