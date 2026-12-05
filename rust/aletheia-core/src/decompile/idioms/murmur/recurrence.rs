//! Prove the packed input word, block update, and variable-length tail mix.

use super::control::Live;
use super::{Evidence, FIRST_KEY_FACTOR, SECOND_KEY_FACTOR, bits, full, reg};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, Gpr, Instruction, Location, Operation, Register,
    RegisterPart, Shift, ShiftCount, Value, Width,
};

// MSVC adds this before LEA; multiplying it by five modulo 2^32 gives BLOCK_ADDEND.
const PRE_LEA_BIAS: u64 = 0xfaddaf14;
const BLOCK_ADDEND: u64 = 0xe6546b64;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Word {
    #[default]
    Unknown,
    Zero,
    Bytes([Option<u8>; 4]),
    KeyProduct,
    KeyRotated,
    Key,
    Hash,
    Mixed,
    HashRotated,
    Biased,
    Scaled,
    NextHash,
}

#[derive(Clone, Copy)]
enum Region {
    Block { cursor_offset: i64 },
    Tail { bytes: u8 },
}

impl Region {
    fn bytes(self) -> u8 {
        match self {
            Self::Block { .. } => 4,
            Self::Tail { bytes } => bytes,
        }
    }

    fn tail(self) -> bool {
        matches!(self, Self::Tail { .. })
    }
}

struct Machine<'a> {
    live: &'a Live,
    region: Region,
    words: [Word; 16],
    loaded: u8,
}

pub(super) fn block(code: &[Instruction], live: &Live, evidence: &mut Evidence) -> Option<()> {
    let mut machine = Machine::new(live, Region::Block { cursor_offset: 2 });
    machine.run(code, evidence)?;
    (machine.words[Gpr::Rbx as usize] == Word::NextHash
        && machine.loaded == 0b1111
        && matches!(machine.region, Region::Block { cursor_offset: 6 }))
    .then_some(())
}

pub(super) fn tail(
    code: &[Instruction],
    live: &Live,
    bytes: u8,
    evidence: &mut Evidence,
) -> Option<()> {
    let mut machine = Machine::new(live, Region::Tail { bytes });
    machine.words[live.zero as usize] = Word::Zero;
    machine.run(code, evidence)?;
    (machine.words[Gpr::Rbx as usize] == Word::Mixed && machine.loaded == (1 << bytes) - 1)
        .then_some(())
}

impl<'a> Machine<'a> {
    fn new(live: &'a Live, region: Region) -> Self {
        let mut words = [Word::Unknown; 16];
        words[Gpr::Rbx as usize] = Word::Hash;
        Self {
            live,
            region,
            words,
            loaded: 0,
        }
    }

    fn run(&mut self, code: &[Instruction], evidence: &mut Evidence) -> Option<()> {
        for row in code {
            let va = row.source.va;
            match row.operation {
                Operation::Nop => {}
                Operation::Move {
                    destination: Location::Register { register },
                    source,
                    extend,
                } => {
                    let word = match source {
                        Value::Read {
                            location: Location::Memory { address, width },
                        } => self.load(address, width, extend, va, evidence)?,
                        _ if extend == Extend::None => self.read(reg(source)?)?,
                        _ => return None,
                    };
                    self.write(register, word)?;
                }
                Operation::Address {
                    destination,
                    address,
                } => self.address(destination, address, va, evidence)?,
                Operation::Update {
                    destination: Location::Register { register },
                    operator,
                    source,
                    ..
                } => self.update(register, operator, source, va, evidence)?,
                Operation::Shift {
                    destination: Location::Register { register },
                    operator,
                    count: ShiftCount::Immediate(amount),
                } => self.shift(register, operator, amount, va, evidence)?,
                Operation::Multiply {
                    destination,
                    left,
                    right,
                } => {
                    let factor = bits(right, Width::W32)?;
                    let word = match (self.read(reg(left)?)?, factor) {
                        (Word::Bytes(lanes), FIRST_KEY_FACTOR)
                            if complete(lanes, self.region.bytes()) =>
                        {
                            Word::KeyProduct
                        }
                        (Word::KeyRotated, SECOND_KEY_FACTOR) => Word::Key,
                        (Word::HashRotated, 5) if !self.region.tail() => Word::Scaled,
                        _ => return None,
                    };
                    self.write(destination, word)?;
                    evidence.constant(factor, va);
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn read(&self, register: Register) -> Option<Word> {
        let word = self.words[register.parent as usize];
        (register.part == RegisterPart::Low32 && word != Word::Unknown).then_some(word)
    }

    fn write(&mut self, register: Register, word: Word) -> Option<()> {
        let permitted = match self.region {
            Region::Block { .. } => self.live.scratch(register.parent),
            Region::Tail { .. } => self.live.tail_scratch(register.parent),
        };
        if register.part != RegisterPart::Low32 || !(permitted || register.parent == Gpr::Rbx) {
            return None;
        }
        self.words[register.parent as usize] = word;
        Some(())
    }

    fn load(
        &mut self,
        address: Address,
        width: Width,
        extend: Extend,
        va: u64,
        evidence: &mut Evidence,
    ) -> Option<Word> {
        if address.width != AddressWidth::W64 || address.scale != 1 {
            return None;
        }
        let (base, index) = (address.base?, address.index);
        let relative = address.displacement as i64;
        let offset = match self.region {
            Region::Block { cursor_offset } if base == self.live.pointer && index.is_none() => {
                cursor_offset.checked_add(relative)?
            }
            Region::Tail { .. }
                if [base, index?] == [self.live.rounded, self.live.data]
                    || [base, index?] == [self.live.data, self.live.rounded] =>
            {
                relative
            }
            _ => return None,
        };
        let start = u8::try_from(offset).ok()?;
        let bytes = match (width, extend) {
            (Width::W8, Extend::Zero) => 1,
            (Width::W32, Extend::None) if !self.region.tail() => 4,
            _ => return None,
        };
        let end = start.checked_add(bytes)?;
        if end > self.region.bytes() {
            return None;
        }
        let mut lanes = [None; 4];
        for (lane, byte) in (start..end).enumerate() {
            let mask = 1 << byte;
            if self.loaded & mask != 0 {
                return None;
            }
            self.loaded |= mask;
            lanes[lane] = Some(byte);
        }
        evidence.load(va, self.region.tail());
        Some(Word::Bytes(lanes))
    }

    fn address(
        &mut self,
        dest: Register,
        address: Address,
        va: u64,
        evidence: &mut Evidence,
    ) -> Option<()> {
        if self.region.tail() {
            return None;
        }
        let base = address.base?;
        if dest == full(self.live.pointer) {
            if !matches!(self.region, Region::Block { cursor_offset: 2 })
                || address.width != AddressWidth::W64
                || base != self.live.pointer
                || address.index.is_some()
                || address.scale != 1
                || address.displacement != 4
            {
                return None;
            }
            self.region = Region::Block { cursor_offset: 6 };
            return Some(());
        }
        if address.index != Some(base) || address.scale != 4 {
            return None;
        }
        let displacement = address.displacement & Width::W32.mask();
        let word = match (self.read(super::low(base))?, displacement) {
            (Word::Biased, 0) | (Word::HashRotated, BLOCK_ADDEND) => Word::NextHash,
            (Word::HashRotated, 0) => Word::Scaled,
            _ => return None,
        };
        self.write(dest, word)?;
        evidence.constant(5, va);
        if displacement != 0 {
            evidence.constant(displacement, va);
        }
        Some(())
    }

    fn update(
        &mut self,
        dest: Register,
        alu: Alu,
        source: Value,
        va: u64,
        evidence: &mut Evidence,
    ) -> Option<()> {
        let left = self.read(dest)?;
        let word = match alu {
            Alu::Or => merge_bytes(left, self.read(reg(source)?)?)?,
            Alu::Xor => match (left, self.read(reg(source)?)?) {
                (Word::Hash, Word::Key) | (Word::Key, Word::Hash) => Word::Mixed,
                _ => return None,
            },
            Alu::Add if !self.region.tail() => {
                let addend = bits(source, Width::W32)?;
                let word = match (left, addend) {
                    (Word::HashRotated, PRE_LEA_BIAS) => Word::Biased,
                    (Word::Scaled, BLOCK_ADDEND) => Word::NextHash,
                    _ => return None,
                };
                evidence.constant(addend, va);
                word
            }
            _ => return None,
        };
        self.write(dest, word)
    }

    fn shift(
        &mut self,
        dest: Register,
        op: Shift,
        amount: u8,
        va: u64,
        evidence: &mut Evidence,
    ) -> Option<()> {
        let word = self.read(dest)?;
        if op == Shift::Left && matches!(amount, 8 | 16 | 24) {
            let Word::Bytes(lanes) = word else {
                return None;
            };
            let mut output = [None; 4];
            for (lane, byte) in lanes.into_iter().enumerate() {
                if byte.is_some() {
                    *output.get_mut(lane + usize::from(amount / 8))? = byte;
                }
            }
            return self.write(dest, Word::Bytes(output));
        }
        let rotation = match op {
            Shift::RotateLeft => amount,
            Shift::RotateRight => 32_u8.checked_sub(amount)?,
            _ => return None,
        };
        let rotated = match (word, rotation) {
            (Word::KeyProduct, 15) => Word::KeyRotated,
            (Word::Mixed, 13) if !self.region.tail() => Word::HashRotated,
            _ => return None,
        };
        evidence.constant(u64::from(rotation), va);
        self.write(dest, rotated)
    }
}

fn merge_bytes(left: Word, right: Word) -> Option<Word> {
    match (left, right) {
        (Word::Zero, Word::Bytes(lanes)) | (Word::Bytes(lanes), Word::Zero) => {
            Some(Word::Bytes(lanes))
        }
        (Word::Bytes(mut left), Word::Bytes(right)) => {
            for (selected, incoming) in left.iter_mut().zip(right) {
                if let Some(byte) = incoming
                    && selected.replace(byte).is_some()
                {
                    return None;
                }
            }
            Some(Word::Bytes(left))
        }
        _ => None,
    }
}

fn complete(lanes: [Option<u8>; 4], bytes: u8) -> bool {
    lanes.into_iter().enumerate().all(|(lane, byte)| {
        let index = lane as u8;
        byte == (index < bytes).then_some(index)
    })
}
