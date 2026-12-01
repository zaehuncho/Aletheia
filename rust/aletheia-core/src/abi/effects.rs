//! ABI-relevant effects of exactly one decoded x86 instruction.

pub use super::regs::RegSet;
use super::regs::X86;
use crate::{arch::ArchId, disasm};
use iced_x86::{
    Code, CodeSize, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register,
};

#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("ABI decoding is unavailable for {0:?}.")]
    Architecture(ArchId),
    #[error("Bytes at {0:#x} do not encode exactly one instruction of the reported size.")]
    Instruction(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpEffect {
    Preserve,
    Delta(i64),
    FromRegister { base: Register, displacement: i64 },
    Align(u32),
    Return { delta: i64, purge: u16 },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Next,
    Call {
        target: Option<u64>,
    },
    Branch {
        target: Option<u64>,
        conditional: bool,
    },
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackRef {
    /// Full-width address base. The solver resolves it against the incoming SP
    /// and frame aliases. An ordinary GPR base need not point into the stack.
    pub base: Register,
    pub displacement: i64,
    /// Zero when iced cannot specify a fixed width, including address-only LEA.
    pub bytes: u16,
    pub access: OpAccess,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbiEffect {
    pub reads: RegSet,
    pub writes: RegSet,
    pub may_writes: RegSet,
    pub flags_read: u32,
    pub flags_modified: u32,
    pub sp: SpEffect,
    pub stack: Vec<StackRef>,
    /// A memory write outside SP-relative addressing, or beyond the four
    /// recorded references. A frame alias may later identify its location.
    pub mem_write_unknown: bool,
    pub flow: Flow,
    pub(super) frame_base: Option<(Register, Register, i64)>,
}

pub struct EffectDecoder {
    pub(super) mode: X86,
    factory: InstructionInfoFactory,
}

impl EffectDecoder {
    pub fn new(arch: ArchId) -> Result<Self, DecodeError> {
        Ok(Self {
            mode: X86::from_arch(arch).ok_or(DecodeError::Architecture(arch))?,
            factory: InstructionInfoFactory::new(),
        })
    }

    pub fn effect(&mut self, instruction: &disasm::Instruction) -> Result<AbiEffect, DecodeError> {
        self.decode(instruction).map(|(_, effect)| effect)
    }

    pub(super) fn decode(
        &mut self,
        view: &disasm::Instruction,
    ) -> Result<(Instruction, AbiEffect), DecodeError> {
        let mut decoder = Decoder::with_ip(
            self.mode.bits(),
            &view.bytes,
            view.address,
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        if instruction.is_invalid()
            || instruction.len() != view.bytes.len()
            || instruction.len() != view.size as usize
            || view.checked_end().is_none()
            || self.mode == X86::X32 && view.address > u64::from(u32::MAX)
        {
            return Err(DecodeError::Instruction(view.address));
        }

        let target = match instruction.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Some(instruction.near_branch_target())
            }
            _ => None,
        };
        let flow = match instruction.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => Flow::Call { target },
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Flow::Branch {
                target,
                conditional: false,
            },
            FlowControl::ConditionalBranch | FlowControl::XbeginXabortXend if target.is_some() => {
                Flow::Branch {
                    target,
                    conditional: true,
                }
            }
            FlowControl::Next | FlowControl::Interrupt => Flow::Next,
            _ => Flow::Stop,
        };

        let mut effect = AbiEffect {
            reads: RegSet::default(),
            writes: RegSet::default(),
            may_writes: RegSet::default(),
            flags_read: instruction.rflags_read(),
            flags_modified: instruction.rflags_modified(),
            sp: SpEffect::Preserve,
            stack: Vec::new(),
            mem_write_unknown: false,
            flow,
            frame_base: self.frame_base(&instruction),
        };
        let info = self.factory.info(&instruction);
        for used in info.used_registers() {
            if matches!(
                used.access(),
                OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            ) {
                effect.reads.insert(used.register());
            }
            match used.access() {
                OpAccess::Write | OpAccess::ReadWrite => effect.writes.insert(used.register()),
                OpAccess::CondWrite | OpAccess::ReadCondWrite => {
                    effect.may_writes.insert(used.register())
                }
                _ => {}
            }
        }
        for memory in info.used_memory() {
            let base = memory.base();
            let simple = self.mode.pointer_register(base)
                && memory.index() == Register::None
                && matches!(
                    memory.segment(),
                    Register::None | Register::SS | Register::DS
                )
                && effect.stack.len() < 4;
            if simple {
                let displacement = match memory.address_size() {
                    CodeSize::Code32 => i64::from(memory.displacement() as i32),
                    _ => memory.displacement() as i64,
                };
                effect.stack.push(StackRef {
                    base,
                    displacement,
                    bytes: memory.memory_size().size() as u16,
                    access: memory.access(),
                });
            }
            effect.mem_write_unknown |= (!simple || base != self.mode.sp())
                && matches!(
                    memory.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                );
        }
        if instruction.mnemonic() == Mnemonic::Lea
            && let Some((_, base, displacement)) = effect.frame_base
        {
            effect.stack.push(StackRef {
                base,
                displacement,
                bytes: 0,
                access: OpAccess::NoMemAccess,
            });
        }
        effect.sp = self.sp_effect(&instruction, &effect);
        Ok((instruction, effect))
    }

    fn frame_base(&self, instruction: &Instruction) -> Option<(Register, Register, i64)> {
        let destination = instruction.op0_register();
        if instruction.op0_kind() != OpKind::Register || !self.mode.pointer_register(destination) {
            return None;
        }
        let (base, displacement) = match (instruction.mnemonic(), instruction.op1_kind()) {
            (Mnemonic::Mov, OpKind::Register) => (instruction.op1_register(), 0),
            (Mnemonic::Lea, OpKind::Memory) if instruction.memory_index() == Register::None => {
                let raw = instruction.memory_displacement64();
                let displacement = if self.mode == X86::X32 {
                    i64::from(raw as i32)
                } else {
                    raw as i64
                };
                (instruction.memory_base(), displacement)
            }
            _ => return None,
        };
        self.mode
            .pointer_register(base)
            .then_some((destination, base, displacement))
    }

    fn sp_effect(&self, instruction: &Instruction, effect: &AbiEffect) -> SpEffect {
        use Mnemonic::*;
        let sp = self.mode.sp();
        let mnemonic = instruction.mnemonic();
        let delta = i64::from(instruction.stack_pointer_increment());
        if matches!(effect.flow, Flow::Call { .. }) {
            return SpEffect::Preserve;
        }
        if mnemonic == Ret {
            let purge = if instruction.op_count() == 1 {
                instruction.immediate16()
            } else {
                0
            };
            return SpEffect::Return { delta, purge };
        }
        if mnemonic == Leave {
            return match instruction.code() {
                Code::Leaveq => SpEffect::FromRegister {
                    base: Register::RBP,
                    displacement: 8,
                },
                Code::Leaved => SpEffect::FromRegister {
                    base: Register::EBP,
                    displacement: 4,
                },
                _ => SpEffect::Unknown,
            };
        }
        if let Some((destination, base, displacement)) = effect.frame_base
            && destination == sp
        {
            return SpEffect::FromRegister { base, displacement };
        }
        if instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == sp.full_register()
            && (effect.writes.contains(sp) || effect.may_writes.contains(sp))
        {
            return if instruction.op0_register() == sp
                && let Some(value) = sp_immediate(instruction)
            {
                match mnemonic {
                    Add => SpEffect::Delta(value),
                    Sub => SpEffect::Delta(-value),
                    And => value
                        .checked_neg()
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|align| align.is_power_of_two())
                        .map_or(SpEffect::Unknown, SpEffect::Align),
                    _ => SpEffect::Unknown,
                }
            } else {
                SpEffect::Unknown
            };
        }
        if delta != 0
            && matches!(
                mnemonic,
                Push | Pop
                    | Pushf
                    | Pushfd
                    | Pushfq
                    | Popf
                    | Popfd
                    | Popfq
                    | Pusha
                    | Pushad
                    | Popa
                    | Popad
                    | Enter
            )
        {
            return SpEffect::Delta(delta);
        }
        if effect.writes.contains(sp) || effect.may_writes.contains(sp) {
            SpEffect::Unknown
        } else {
            SpEffect::Preserve
        }
    }
}

fn sp_immediate(instruction: &Instruction) -> Option<i64> {
    match instruction.op1_kind() {
        OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
            Some(instruction.immediate(1) as i64)
        }
        OpKind::Immediate32 => Some(i64::from(instruction.immediate32() as i32)),
        _ => None,
    }
}
