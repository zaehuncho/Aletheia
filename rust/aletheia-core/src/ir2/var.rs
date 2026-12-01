use crate::arch::{Register, SpaceId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Space {
    Register,
    Ram(SpaceId),
    Temp,
    Const,
}

/// An architectural byte span, instruction-local temporary, or immediate.
/// Immediate bits are stored in the offset and zero-extended for wider uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Var {
    pub offset: u64,
    pub space: Space,
    pub size: u16,
}

impl Var {
    pub const fn new(space: Space, offset: u64, size: u16) -> Self {
        Self {
            offset,
            space,
            size,
        }
    }

    pub const fn from_register(register: &Register) -> Self {
        Self::new(Space::Register, register.offset, register.size)
    }

    pub const fn constant(bits: u64, size: u16) -> Self {
        Self::new(Space::Const, bits, size)
    }

    pub const fn temp(offset: u64, size: u16) -> Self {
        Self::new(Space::Temp, offset, size)
    }

    pub(super) fn last_byte(self) -> Option<u64> {
        self.offset
            .checked_add(u64::from(self.size.checked_sub(1)?))
    }
}
