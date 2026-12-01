use super::ArchId;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RegisterId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisterRole {
    General,
    StackPointer,
    ProgramCounter,
    Flags,
    Zero,
    Segment,
    SegmentBase,
    Vector,
    Mask,
    FloatStack,
    FloatControl,
}

/// Architectural write behavior associated with the register view. A lifter
/// supplies any additional effects that depend on the instruction encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasWrite {
    PreserveOtherBytes,
    ZeroAbove,
    Ignore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Register {
    pub id: RegisterId,
    pub name: String,
    pub offset: u64,
    pub size: u16,
    /// The full storage register, including for a canonical register itself.
    pub storage: RegisterId,
    pub role: RegisterRole,
    pub write: AliasWrite,
}

/// Register offsets refer to bytes in this architecture's register space.
/// An alias occupies the same bytes as its enclosing storage register.
#[derive(Debug)]
pub struct RegisterFile {
    registers: Vec<Register>,
    names: Vec<RegisterId>,
    storage: Vec<RegisterId>,
}

impl RegisterFile {
    pub fn all(&self) -> &[Register] {
        &self.registers
    }

    pub fn get(&self, id: RegisterId) -> Option<&Register> {
        self.registers.get(usize::from(id.0))
    }

    pub fn by_name(&self, name: &str) -> Option<&Register> {
        let at = self
            .names
            .binary_search_by(|id| self.registers[usize::from(id.0)].name.as_str().cmp(name))
            .ok()?;
        self.get(self.names[at])
    }

    /// Find the storage register containing the complete byte span.
    pub fn containing(&self, offset: u64, size: u16) -> Option<&Register> {
        let end = offset.checked_add(u64::from(size.checked_sub(1)?))?;
        let at = self
            .storage
            .partition_point(|id| self.registers[usize::from(id.0)].offset <= offset);
        let register = self.get(self.storage[at.checked_sub(1)?])?;
        (end - register.offset < u64::from(register.size)).then_some(register)
    }

    pub fn overlaps(&self, first: RegisterId, second: RegisterId) -> bool {
        let (Some(a), Some(b)) = (self.get(first), self.get(second)) else {
            return false;
        };
        a.offset < b.offset + u64::from(b.size) && b.offset < a.offset + u64::from(a.size)
    }
}

pub(super) fn file(arch: ArchId) -> &'static RegisterFile {
    static X64: OnceLock<RegisterFile> = OnceLock::new();
    static X86: OnceLock<RegisterFile> = OnceLock::new();
    static AARCH64: OnceLock<RegisterFile> = OnceLock::new();
    match arch {
        ArchId::X86_64 => X64.get_or_init(|| x86(true)),
        ArchId::X86_32 => X86.get_or_init(|| x86(false)),
        ArchId::Aarch64 => AARCH64.get_or_init(arm64),
    }
}

struct Builder {
    registers: Vec<Register>,
    storage: Vec<RegisterId>,
    next_offset: u64,
}

impl Builder {
    fn new() -> Self {
        Self {
            registers: Vec::new(),
            storage: Vec::new(),
            next_offset: 0,
        }
    }

    fn next_id(&self) -> RegisterId {
        RegisterId(
            self.registers
                .len()
                .try_into()
                .expect("bounded built-in register tables"),
        )
    }

    fn add(&mut self, name: impl Into<String>, size: u16, role: RegisterRole) -> RegisterId {
        let id = self.next_id();
        self.registers.push(Register {
            id,
            name: name.into(),
            offset: self.next_offset,
            size,
            storage: id,
            role,
            write: if role == RegisterRole::Zero {
                AliasWrite::Ignore
            } else {
                AliasWrite::PreserveOtherBytes
            },
        });
        self.next_offset += u64::from(size);
        self.storage.push(id);
        id
    }

    fn alias(
        &mut self,
        base: RegisterId,
        name: impl Into<String>,
        relative: u16,
        size: u16,
        write: AliasWrite,
    ) {
        let id = self.next_id();
        let base = &self.registers[usize::from(base.0)];
        assert!(relative + size <= base.size);
        self.registers.push(Register {
            id,
            name: name.into(),
            offset: base.offset + u64::from(relative),
            size,
            storage: base.storage,
            role: base.role,
            write,
        });
    }

    fn finish(self) -> RegisterFile {
        let mut names: Vec<_> = self.registers.iter().map(|register| register.id).collect();
        names.sort_unstable_by(|&a, &b| {
            self.registers[usize::from(a.0)]
                .name
                .cmp(&self.registers[usize::from(b.0)].name)
        });
        RegisterFile {
            registers: self.registers,
            names,
            storage: self.storage,
        }
    }
}

fn x86(wide: bool) -> RegisterFile {
    use AliasWrite::{PreserveOtherBytes as Preserve, ZeroAbove};
    use RegisterRole::*;
    let mut file = Builder::new();
    for (index, (full, dword, word, low, high)) in [
        ("rax", "eax", "ax", "al", "ah"),
        ("rcx", "ecx", "cx", "cl", "ch"),
        ("rdx", "edx", "dx", "dl", "dh"),
        ("rbx", "ebx", "bx", "bl", "bh"),
        ("rsp", "esp", "sp", "spl", ""),
        ("rbp", "ebp", "bp", "bpl", ""),
        ("rsi", "esi", "si", "sil", ""),
        ("rdi", "edi", "di", "dil", ""),
    ]
    .into_iter()
    .enumerate()
    {
        let role = if full == "rsp" { StackPointer } else { General };
        let base = if wide {
            let base = file.add(full, 8, role);
            file.alias(base, dword, 0, 4, ZeroAbove);
            base
        } else {
            file.add(dword, 4, role)
        };
        file.alias(base, word, 0, 2, Preserve);
        if wide || index < 4 {
            file.alias(base, low, 0, 1, Preserve);
        }
        if !high.is_empty() {
            file.alias(base, high, 1, 1, Preserve);
        }
    }
    if wide {
        for index in 8..16 {
            let base = file.add(format!("r{index}"), 8, General);
            file.alias(base, format!("r{index}d"), 0, 4, ZeroAbove);
            file.alias(base, format!("r{index}w"), 0, 2, Preserve);
            file.alias(base, format!("r{index}b"), 0, 1, Preserve);
        }
    }
    let native_bytes = if wide { 8 } else { 4 };
    let pc = file.add(
        if wide { "rip" } else { "eip" },
        native_bytes,
        ProgramCounter,
    );
    let flags = file.add(if wide { "rflags" } else { "eflags" }, native_bytes, Flags);
    if wide {
        file.alias(pc, "eip", 0, 4, Preserve);
        file.alias(flags, "eflags", 0, 4, Preserve);
    }
    file.alias(flags, "flags", 0, 2, Preserve);
    for name in ["cs", "ds", "es", "ss", "fs", "gs"] {
        file.add(name, 2, Segment);
    }
    for name in ["fs_base", "gs_base"] {
        file.add(name, native_bytes, SegmentBase);
    }
    for index in 0..if wide { 32 } else { 8 } {
        let base = file.add(format!("zmm{index}"), 64, Vector);
        file.alias(base, format!("ymm{index}"), 0, 32, Preserve);
        file.alias(base, format!("xmm{index}"), 0, 16, Preserve);
    }
    for index in 0..8 {
        file.add(format!("k{index}"), 8, Mask);
        let base = file.add(format!("st{index}"), 10, FloatStack);
        file.alias(base, format!("mm{index}"), 0, 8, Preserve);
    }
    for (name, size) in [
        ("mxcsr", 4),
        ("fpu_top", 1),
        ("fpu_control", 2),
        ("fpu_status", 2),
        ("fpu_tags", 2),
    ] {
        file.add(name, size, FloatControl);
    }
    file.finish()
}

fn arm64() -> RegisterFile {
    use AliasWrite::{Ignore, PreserveOtherBytes as Preserve, ZeroAbove};
    use RegisterRole::*;
    let mut file = Builder::new();
    for index in 0..31 {
        let base = file.add(format!("x{index}"), 8, General);
        file.alias(base, format!("w{index}"), 0, 4, ZeroAbove);
        if let Some(name) = match index {
            29 => Some("fp"),
            30 => Some("lr"),
            _ => None,
        } {
            file.alias(base, name, 0, 8, Preserve);
        }
    }
    let sp = file.add("sp", 8, StackPointer);
    file.alias(sp, "wsp", 0, 4, ZeroAbove);
    let zero = file.add("xzr", 8, Zero);
    file.alias(zero, "wzr", 0, 4, Ignore);
    file.add("pc", 8, ProgramCounter);
    file.add("nzcv", 4, Flags);
    file.add("fpcr", 4, FloatControl);
    file.add("fpsr", 4, FloatControl);
    for index in 0..32 {
        let base = file.add(format!("v{index}"), 16, Vector);
        for (prefix, size) in [("q", 16), ("d", 8), ("s", 4), ("h", 2), ("b", 1)] {
            file.alias(base, format!("{prefix}{index}"), 0, size, Preserve);
        }
    }
    file.finish()
}
