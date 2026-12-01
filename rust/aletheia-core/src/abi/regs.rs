use crate::arch::ArchId;
use iced_x86::Register;

/// Storage registers touched by an instruction. A partial write is a write
/// to the enclosing register for purposes of invalidating a frame alias.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegSet([u64; 4]);

impl RegSet {
    pub fn contains(self, register: Register) -> bool {
        let id = register.full_register() as usize;
        self.0[id / 64] & (1 << (id % 64)) != 0
    }

    pub fn iter(self) -> impl Iterator<Item = Register> {
        Register::values().filter(move |reg| {
            *reg != Register::None && reg.full_register() == *reg && self.contains(*reg)
        })
    }

    pub(super) fn insert(&mut self, register: Register) {
        let id = register.full_register() as usize;
        self.0[id / 64] |= 1 << (id % 64);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum X86 {
    X32,
    X64,
}

impl X86 {
    pub(super) fn from_arch(arch: ArchId) -> Option<Self> {
        match arch {
            ArchId::X86_32 => Some(Self::X32),
            ArchId::X86_64 => Some(Self::X64),
            ArchId::Aarch64 => None,
        }
    }

    pub(super) fn bits(self) -> u32 {
        match self {
            Self::X32 => 32,
            Self::X64 => 64,
        }
    }

    pub(super) fn sp(self) -> Register {
        match self {
            Self::X32 => Register::ESP,
            Self::X64 => Register::RSP,
        }
    }

    pub(super) fn pointer_register(self, register: Register) -> bool {
        register.is_gpr() && register.size() * 8 == self.bits() as usize
    }

    /// Retain only aliases in registers preserved by the supported Windows
    /// conventions. x86 call purges are outside the instruction trace.
    pub(super) fn preserves_frame_base(self, register: Register) -> bool {
        use Register::*;
        matches!(register, RBX | RBP | RSI | RDI)
            || self == Self::X64 && matches!(register, R12 | R13 | R14 | R15)
    }
}
