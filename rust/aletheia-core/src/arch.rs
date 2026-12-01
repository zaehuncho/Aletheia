//! Architecture metadata shared by lifting and binary analysis.

mod registers;

use crate::image::ByteOrder;
pub use registers::{AliasWrite, Register, RegisterFile, RegisterId, RegisterRole};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchId {
    X86_64,
    X86_32,
    Aarch64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SpaceId(pub u16);

pub const RAM: SpaceId = SpaceId(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamSpace {
    pub id: SpaceId,
    pub address_bytes: u16,
    pub byte_order: ByteOrder,
}

impl ArchId {
    pub const fn address_bytes(self) -> u16 {
        match self {
            Self::X86_32 => 4,
            Self::X86_64 | Self::Aarch64 => 8,
        }
    }

    pub fn registers(self) -> &'static RegisterFile {
        registers::file(self)
    }

    pub fn ram(self, id: SpaceId) -> Option<RamSpace> {
        (id == RAM).then_some(RamSpace {
            id,
            address_bytes: self.address_bytes(),
            byte_order: ByteOrder::Little,
        })
    }
}
