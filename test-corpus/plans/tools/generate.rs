//! Input-plan generator for the ordinary-code corpus (corpus WP7; design
//! section 4.1 of the ordinary-code corpus design).
//!
//! Writes `test-corpus/plans/<program id>/inputs.json` (format
//! `aletheia.inputs` v1) for the 19 ordinary-code programs. Boundary cases
//! are written by hand in the program modules; deterministic cases are
//! expanded here, once, from a splitmix64 generator seeded with the first
//! eight bytes (big-endian) of SHA-256 over `program/export`, and stored.
//! Nothing is generated when a plan is read or scored.
//!
//! The generator is plain `std` Rust so it can be run without the crate:
//!
//! ```text
//! rustc --edition 2024 -O test-corpus/plans/tools/generate.rs -o <scratch>/generate.exe
//! <scratch>/generate.exe <repository root> --check   # compare with the files
//! <scratch>/generate.exe <repository root> --write   # rewrite the files
//! ```
//!
//! The crate test `rust/aletheia-corpus/tests/ordinary_plans.rs` includes
//! this file as a module, expands every plan twice, and requires both
//! expansions and the files on disk to be byte-for-byte identical.
//!
//! The plans are written from the corpus sources, the upstream contracts,
//! and each gap routine's "Input domain" comment only. No Aletheia output and
//! no native execution was used; `test-corpus/plans/README.md` justifies
//! why every case is defined behaviour in C.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::path::Path;

#[path = "gap.rs"]
pub mod gap;
#[path = "musl.rs"]
pub mod musl;
#[path = "others.rs"]
pub mod others;
#[path = "zlib.rs"]
pub mod zlib;

/// The programs that get a plan, in the order they are generated.
pub const PROGRAMS: [&str; 19] = [
    "ord_musl_string",
    "ord_musl_ctype",
    "ord_musl_stdlib",
    "ord_musl_search",
    "ord_musl_prng",
    "ord_zlib_inflate",
    "ord_xxhash",
    "ord_siphash",
    "ord_jsmn",
    "ord_inih",
    "ord_rxi_map",
    "ord_rxi_vec",
    "ord_gap_switch",
    "ord_gap_loops",
    "ord_gap_recursion",
    "ord_gap_records",
    "ord_gap_calls",
    "ord_gap_crt",
    "ord_gap_integer",
];

/// Exports deliberately left without a plan, with the reason. Every other
/// export a program marks for the oracle has one.
pub const UNPLANNED: [(&str, &str, &str); 2] = [
    (
        "ord_musl_search",
        "musl___tsearch_balance",
        "program.json marks it oracle false (design section 4.5: its contract on hand-made AVL nodes is internal and undocumented)",
    ),
    (
        "ord_gap_calls",
        "fold_i32",
        "program.json marks it oracle false (its step argument is declared as an integer, not a callback)",
    ),
];

/// Most cases per export (`aletheia.inputs` v1).
pub const MAX_CASES: usize = 256;
/// Deterministic cases expanded per export with a non-trivial input space.
pub const DETERMINISTIC: usize = 32;
/// Arena size, block alignment, and guard gap (`aletheia.inputs` v1).
pub const ARENA_BYTES: u64 = 1024 * 1024;
pub const BLOCK_ALIGN: u64 = 64;
pub const GUARD_BYTES: u64 = 64;
/// Largest block the format allows.
pub const MAX_BLOCK_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4) and the derived seed
// ---------------------------------------------------------------------------

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for (state, value) in h.iter_mut().zip(v) {
            *state = state.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// First eight bytes, big-endian, of SHA-256 over `program/export`.
pub fn derived_seed(program: &str, export: &str) -> u64 {
    let digest = sha256(format!("{program}/{export}").as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first)
}

// ---------------------------------------------------------------------------
// splitmix64
// ---------------------------------------------------------------------------

/// splitmix64 (Steele, Lea, Flood 2014), the generator the design names.
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Uniform in `0..n` by the multiply-high method; `n` must be non-zero.
    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n != 0, "below(0)");
        ((u128::from(self.next_u64()) * u128::from(n)) >> 64) as u64
    }

    /// Uniform in `lo..=hi`.
    pub fn range(&mut self, lo: i64, hi: i64) -> i64 {
        assert!(lo <= hi, "empty range");
        let span = (hi as i128 - lo as i128 + 1) as u128;
        if span > u128::from(u64::MAX) {
            return self.next_u64() as i64;
        }
        (lo as i128 + i128::from(self.below(span as u64))) as i64
    }

    pub fn usize_range(&mut self, lo: usize, hi: usize) -> usize {
        self.range(lo as i64, hi as i64) as usize
    }

    /// True with probability `num/den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    /// Random bytes, with a length drawn from `lo..=hi` first.
    pub fn bytes_in(&mut self, lo: usize, hi: usize) -> Vec<u8> {
        let len = self.usize_range(lo, hi);
        self.bytes(len)
    }

    /// Bytes of `alphabet`, with a length drawn from `lo..=hi` first.
    pub fn text_in(&mut self, alphabet: &[u8], lo: usize, hi: usize) -> Vec<u8> {
        let len = self.usize_range(lo, hi);
        self.text(alphabet, len)
    }

    /// `len` bytes drawn from `alphabet`.
    pub fn text(&mut self, alphabet: &[u8], len: usize) -> Vec<u8> {
        (0..len).map(|_| self.pick(alphabet)).collect()
    }

    /// A 32-bit value, often an edge value.
    pub fn u32_mixed(&mut self) -> u32 {
        match self.below(4) {
            0 => self.pick(&I32_EDGES),
            1 => self.below(256) as u32,
            _ => self.next_u32(),
        }
    }

    pub fn i32_mixed(&mut self) -> i32 {
        self.u32_mixed() as i32
    }

    /// A 64-bit value, often an edge value.
    pub fn u64_mixed(&mut self) -> u64 {
        match self.below(4) {
            0 => self.pick(&WIDE_EDGES),
            1 => self.below(1 << 20),
            _ => self.next_u64(),
        }
    }
}

// ---------------------------------------------------------------------------
// Edge values (the setcc pilot's sets, rust/aletheia-core/tests/ast_setcc)
// ---------------------------------------------------------------------------

/// 32-bit edge values.
pub const I32_EDGES: [u32; 16] = [
    0,
    1,
    7,
    8,
    9,
    10,
    0xffff,
    0x10000,
    0x7fff_fffe,
    0x7fff_ffff,
    0x8000_0000,
    0x8000_0001,
    0x9876_5432,
    0xffff_fff7,
    0xffff_fffe,
    u32::MAX,
];

/// 8- and 16-bit edge values.
pub const NARROW_EDGES: [u32; 16] = [
    0,
    1,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x17f,
    0x1ff,
    0x7fff,
    0x8000,
    0xffff,
    0x1_0000,
    0x1_7fff,
    0x1_8000,
    0x8000_0080,
    u32::MAX,
];

/// 64-bit edge values.
pub const WIDE_EDGES: [u64; 14] = [
    0,
    1,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0x1_0000_0000,
    0x1_0000_0001,
    0x1234_5678_0000_0002,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    0x8000_0000_0000_0001,
    0xffff_ffff_0000_0000,
    0xffff_ffff_8000_0000,
    u64::MAX,
];

/// Buffer lengths of the design's boundary set (section 4.1).
pub const LENGTHS: [usize; 15] = [0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 4095];

/// The signed view of the 32-bit edge values.
pub fn i32_edges() -> Vec<i32> {
    I32_EDGES.iter().map(|&v| v as i32).collect()
}

// ---------------------------------------------------------------------------
// The plan model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    Boundary,
    Deterministic,
}

#[derive(Clone, Debug)]
pub enum Arg {
    Int(i128),
    Ptr(String, u32),
    Null,
    Cb(String),
    /// A by-value record: its bytes and the relocations written into them.
    Rec(Vec<u8>, Vec<RecReloc>),
}

/// Writes the address of `target + offset` into a record argument's bytes
/// at `at` (8 bytes, `at` a multiple of 8).
#[derive(Clone, Debug)]
pub struct RecReloc {
    pub at: u32,
    pub target: String,
    pub offset: u32,
}

#[derive(Clone, Debug)]
pub enum Block {
    Hex(Vec<u8>),
    Fill(Vec<u8>, u32),
}

impl Block {
    pub fn len(&self) -> usize {
        match self {
            Self::Hex(bytes) => bytes.len(),
            Self::Fill(_, len) => *len as usize,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Clone, Debug)]
pub struct Reloc {
    pub block: String,
    pub at: u32,
    pub target: String,
    pub offset: u32,
}

#[derive(Clone, Debug)]
pub enum Callback {
    CompareU32,
    CompareBytes(u32),
    Record(Option<i64>),
    ArenaAlloc,
    ArenaFree,
    Reader(String),
}

/// One call. Built with the chaining methods below; the class is set by
/// [`export`].
#[derive(Clone, Debug)]
pub struct Case {
    pub class: Class,
    pub args: Vec<Arg>,
    pub blocks: Vec<(String, Block)>,
    pub relocs: Vec<Reloc>,
    pub callbacks: Vec<(String, Callback)>,
}

impl Default for Case {
    fn default() -> Self {
        Self::new()
    }
}

impl Case {
    pub fn new() -> Self {
        Self {
            class: Class::Boundary,
            args: Vec::new(),
            blocks: Vec::new(),
            relocs: Vec::new(),
            callbacks: Vec::new(),
        }
    }

    pub fn int(mut self, value: impl Into<i128>) -> Self {
        self.args.push(Arg::Int(value.into()));
        self
    }

    pub fn ptr(mut self, block: &str, offset: usize) -> Self {
        self.args.push(Arg::Ptr(block.to_owned(), offset as u32));
        self
    }

    pub fn null(mut self) -> Self {
        self.args.push(Arg::Null);
        self
    }

    pub fn cb(mut self, id: &str) -> Self {
        self.args.push(Arg::Cb(id.to_owned()));
        self
    }

    pub fn rec(mut self, bytes: &[u8]) -> Self {
        self.args.push(Arg::Rec(bytes.to_vec(), Vec::new()));
        self
    }

    /// A record of `bytes` whose relocations write the address of each
    /// `(target, offset)` at its `at`.
    pub fn rec_relocs(mut self, bytes: &[u8], relocs: &[(usize, &str, usize)]) -> Self {
        let relocs = relocs
            .iter()
            .map(|&(at, target, offset)| RecReloc {
                at: at as u32,
                target: target.to_owned(),
                offset: offset as u32,
            })
            .collect();
        self.args.push(Arg::Rec(bytes.to_vec(), relocs));
        self
    }

    /// Adds a block of the given bytes (laid out in insertion order).
    pub fn hex(mut self, name: &str, bytes: impl Into<Vec<u8>>) -> Self {
        self.blocks
            .push((name.to_owned(), Block::Hex(bytes.into())));
        self
    }

    /// Adds a block of `len` bytes of `pattern` repeated.
    pub fn fill(mut self, name: &str, pattern: &[u8], len: usize) -> Self {
        self.blocks
            .push((name.to_owned(), Block::Fill(pattern.to_vec(), len as u32)));
        self
    }

    /// Writes the address of `target + offset` into `block` at `at`.
    pub fn reloc(mut self, block: &str, at: usize, target: &str, offset: usize) -> Self {
        self.relocs.push(Reloc {
            block: block.to_owned(),
            at: at as u32,
            target: target.to_owned(),
            offset: offset as u32,
        });
        self
    }

    pub fn callback(mut self, name: &str, callback: Callback) -> Self {
        self.callbacks.push((name.to_owned(), callback));
        self
    }

    fn block_len(&self, name: &str) -> Option<usize> {
        self.blocks
            .iter()
            .find(|(block, _)| block == name)
            .map(|(_, block)| block.len())
    }

    /// Arena bytes the layout uses (`aletheia.inputs` v1 `Case::layout`).
    pub fn arena_bytes(&self) -> u64 {
        let mut cursor = GUARD_BYTES;
        for (_, block) in &self.blocks {
            let start = cursor.div_ceil(BLOCK_ALIGN) * BLOCK_ALIGN;
            cursor = start + block.len() as u64 + GUARD_BYTES;
        }
        cursor
    }

    /// Arena offset of each block, as the format lays them out.
    pub fn offsets(&self) -> Vec<u64> {
        let mut cursor = GUARD_BYTES;
        let mut out = Vec::new();
        for (_, block) in &self.blocks {
            let start = cursor.div_ceil(BLOCK_ALIGN) * BLOCK_ALIGN;
            out.push(start);
            cursor = start + block.len() as u64 + GUARD_BYTES;
        }
        out
    }

    /// Panics on anything the reader would refuse, so a plan bug stops
    /// generation with a message naming the case.
    fn check(&self, at: &str) {
        let mut names: Vec<&str> = Vec::new();
        for (name, block) in &self.blocks {
            assert!(
                !names.contains(&name.as_str()),
                "{at}: duplicate block {name}"
            );
            names.push(name);
            assert!(
                block.len() <= MAX_BLOCK_BYTES,
                "{at}: block {name} too large"
            );
            if let Block::Fill(pattern, _) = block {
                assert!((1..=16).contains(&pattern.len()), "{at}: bad fill pattern");
            }
        }
        assert!(self.blocks.len() <= 64, "{at}: too many blocks");
        assert!(self.relocs.len() <= 256, "{at}: too many relocations");
        assert!(self.callbacks.len() <= 16, "{at}: too many callbacks");
        assert!(self.args.len() <= 16, "{at}: too many arguments");
        assert!(self.arena_bytes() <= ARENA_BYTES, "{at}: arena overflow");
        let len = |name: &str| {
            self.block_len(name)
                .unwrap_or_else(|| panic!("{at}: no block {name}"))
        };
        for arg in &self.args {
            match arg {
                Arg::Ptr(block, offset) => {
                    assert!(*offset as usize <= len(block), "{at}: pointer past {block}");
                }
                Arg::Cb(id) => {
                    assert!(
                        self.callbacks.iter().any(|(name, _)| name == id),
                        "{at}: no callback {id}"
                    );
                }
                Arg::Rec(bytes, relocs) => {
                    assert!(!bytes.is_empty(), "{at}: empty record");
                    let mut sites: Vec<u32> = Vec::new();
                    for reloc in relocs {
                        assert!(
                            reloc.at % 8 == 0 && reloc.at as usize + 8 <= bytes.len(),
                            "{at}: record relocation site {}",
                            reloc.at
                        );
                        assert!(
                            reloc.offset as usize <= len(&reloc.target),
                            "{at}: record relocation target past {}",
                            reloc.target
                        );
                        sites.push(reloc.at);
                    }
                    sites.sort_unstable();
                    assert!(
                        sites.windows(2).all(|pair| pair[0] + 8 <= pair[1]),
                        "{at}: overlapping record relocations"
                    );
                }
                Arg::Int(value) => assert!(
                    *value >= i128::from(i64::MIN) && *value <= i128::from(u64::MAX),
                    "{at}: integer out of range"
                ),
                Arg::Null => {}
            }
        }
        let mut sites: Vec<(&str, u32)> = Vec::new();
        for reloc in &self.relocs {
            assert!(
                reloc.at as usize + 8 <= len(&reloc.block),
                "{at}: relocation site past {}",
                reloc.block
            );
            assert!(
                reloc.offset as usize <= len(&reloc.target),
                "{at}: relocation target past {}",
                reloc.target
            );
            sites.push((&reloc.block, reloc.at));
        }
        sites.sort_unstable();
        for pair in sites.windows(2) {
            assert!(
                pair[0].0 != pair[1].0 || pair[0].1 + 8 <= pair[1].1,
                "{at}: overlapping relocations in {}",
                pair[0].0
            );
        }
        let mut callbacks: Vec<&str> = Vec::new();
        for (name, callback) in &self.callbacks {
            assert!(
                !callbacks.contains(&name.as_str()),
                "{at}: duplicate callback {name}"
            );
            callbacks.push(name);
            if let Callback::Reader(block) = callback {
                len(block);
            }
        }
    }
}

/// The cases of one export.
pub struct ExportPlan {
    pub name: String,
    pub seeded: bool,
    pub cases: Vec<Case>,
}

/// Builds one export's plan: the boundary cases as given, then `count`
/// deterministic cases drawn from the export's derived seed.
pub fn export(
    program: &str,
    name: &str,
    boundary: Vec<Case>,
    count: usize,
    mut deterministic: impl FnMut(&mut Rng) -> Case,
) -> ExportPlan {
    let mut rng = Rng::new(derived_seed(program, name));
    let mut cases = Vec::with_capacity(boundary.len() + count);
    for mut case in boundary {
        case.class = Class::Boundary;
        cases.push(case);
    }
    for _ in 0..count {
        let mut case = deterministic(&mut rng);
        case.class = Class::Deterministic;
        cases.push(case);
    }
    assert!(
        !cases.is_empty() && cases.len() <= MAX_CASES,
        "{program}/{name}: {} cases",
        cases.len()
    );
    ExportPlan {
        name: name.to_owned(),
        seeded: count != 0,
        cases,
    }
}

/// Boundary cases only.
pub fn fixed(program: &str, name: &str, boundary: Vec<Case>) -> ExportPlan {
    export(program, name, boundary, 0, |_| unreachable!())
}

/// One program's plan.
pub struct ProgramPlan {
    pub id: &'static str,
    pub notes: String,
    pub exports: Vec<ExportPlan>,
}

// ---------------------------------------------------------------------------
// Byte helpers shared by the program modules
// ---------------------------------------------------------------------------

/// `bytes` followed by zeros up to `size`.
pub fn pad(bytes: &[u8], size: usize) -> Vec<u8> {
    assert!(bytes.len() <= size, "pad: {} > {size}", bytes.len());
    let mut out = bytes.to_vec();
    out.resize(size, 0);
    out
}

/// `text` plus a NUL terminator, padded with zeros to `size`.
pub fn cstr(text: &[u8], size: usize) -> Vec<u8> {
    assert!(!text.contains(&0), "cstr with an embedded NUL");
    let mut out = text.to_vec();
    out.push(0);
    pad(&out, size.max(out.len()))
}

pub fn le16(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}

pub fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

pub fn le64(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

/// Little-endian words.
pub fn words32(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

pub fn words_i32(values: &[i32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Writes `bytes` into `buffer` at `at`.
pub fn put(buffer: &mut [u8], at: usize, bytes: &[u8]) {
    buffer[at..at + bytes.len()].copy_from_slice(bytes);
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn case_json(id: &str, case: &Case) -> String {
    let mut out = String::new();
    let class = match case.class {
        Class::Boundary => "boundary",
        Class::Deterministic => "deterministic",
    };
    let _ = write!(out, "{{\"id\":\"{id}\",\"class\":\"{class}\",\"args\":[");
    for (i, arg) in case.args.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        match arg {
            Arg::Int(value) => {
                let _ = write!(out, "{{\"kind\":\"int\",\"value\":{value}}}");
            }
            Arg::Ptr(block, offset) => {
                let _ = write!(
                    out,
                    "{{\"kind\":\"pointer\",\"block\":{},\"offset\":{offset}}}",
                    json_string(block)
                );
            }
            Arg::Null => out.push_str("{\"kind\":\"null\"}"),
            Arg::Cb(id) => {
                let _ = write!(out, "{{\"kind\":\"callback\",\"id\":{}}}", json_string(id));
            }
            Arg::Rec(bytes, relocs) => {
                let _ = write!(out, "{{\"kind\":\"record\",\"hex\":\"{}\"", hex(bytes));
                if !relocs.is_empty() {
                    out.push_str(",\"relocs\":[");
                    for (i, reloc) in relocs.iter().enumerate() {
                        if i != 0 {
                            out.push(',');
                        }
                        let _ = write!(
                            out,
                            "{{\"at\":{},\"target\":{},\"offset\":{}}}",
                            reloc.at,
                            json_string(&reloc.target),
                            reloc.offset
                        );
                    }
                    out.push(']');
                }
                out.push('}');
            }
        }
    }
    out.push(']');
    if !case.blocks.is_empty() {
        out.push_str(",\"blocks\":{");
        for (i, (name, block)) in case.blocks.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            match block {
                Block::Hex(bytes) => {
                    let _ = write!(out, "{}:{{\"hex\":\"{}\"}}", json_string(name), hex(bytes));
                }
                Block::Fill(pattern, len) => {
                    let _ = write!(
                        out,
                        "{}:{{\"fill\":{{\"pattern\":\"{}\",\"len\":{len}}}}}",
                        json_string(name),
                        hex(pattern)
                    );
                }
            }
        }
        out.push('}');
    }
    if !case.relocs.is_empty() {
        out.push_str(",\"relocs\":[");
        for (i, reloc) in case.relocs.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"block\":{},\"at\":{},\"target\":{},\"offset\":{}}}",
                json_string(&reloc.block),
                reloc.at,
                json_string(&reloc.target),
                reloc.offset
            );
        }
        out.push(']');
    }
    if !case.callbacks.is_empty() {
        out.push_str(",\"callbacks\":{");
        for (i, (name, callback)) in case.callbacks.iter().enumerate() {
            if i != 0 {
                out.push(',');
            }
            let body = match callback {
                Callback::CompareU32 => "{\"kind\":\"compare_u32\"}".to_owned(),
                Callback::CompareBytes(width) => {
                    format!("{{\"kind\":\"compare_bytes\",\"width\":{width}}}")
                }
                Callback::Record(None) => "{\"kind\":\"record\"}".to_owned(),
                Callback::Record(Some(value)) => {
                    format!("{{\"kind\":\"record\",\"returns\":{value}}}")
                }
                Callback::ArenaAlloc => "{\"kind\":\"arena_alloc\"}".to_owned(),
                Callback::ArenaFree => "{\"kind\":\"arena_free\"}".to_owned(),
                Callback::Reader(block) => {
                    format!("{{\"kind\":\"reader\",\"block\":{}}}", json_string(block))
                }
            };
            let _ = write!(out, "{}:{body}", json_string(name));
        }
        out.push('}');
    }
    out.push('}');
    out
}

/// The plan's JSON text: the envelope one field per line, each case on one
/// line.
pub fn plan_json(plan: &ProgramPlan) -> String {
    assert!(plan.notes.len() <= 4096, "{}: notes too long", plan.id);
    let mut out = String::new();
    out.push_str("{\n  \"format\": \"aletheia.inputs\",\n  \"version\": 1,\n");
    let _ = writeln!(out, "  \"program\": {},", json_string(plan.id));
    let _ = writeln!(out, "  \"notes\": {},", json_string(&plan.notes));
    out.push_str("  \"exports\": [\n");
    for (e, export) in plan.exports.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"name\": {},", json_string(&export.name));
        if export.seeded {
            let _ = writeln!(
                out,
                "      \"seed\": \"{:016x}\",",
                derived_seed(plan.id, &export.name)
            );
        }
        out.push_str("      \"cases\": [\n");
        let (mut boundary, mut deterministic) = (0usize, 0usize);
        for (c, case) in export.cases.iter().enumerate() {
            let id = match case.class {
                Class::Boundary => {
                    boundary += 1;
                    format!("b{:03}", boundary - 1)
                }
                Class::Deterministic => {
                    deterministic += 1;
                    format!("d{:03}", deterministic - 1)
                }
            };
            case.check(&format!("{}/{}/{id}", plan.id, export.name));
            out.push_str("        ");
            out.push_str(&case_json(&id, case));
            out.push_str(if c + 1 == export.cases.len() {
                "\n"
            } else {
                ",\n"
            });
        }
        out.push_str("      ]\n");
        out.push_str(if e + 1 == plan.exports.len() {
            "    }\n"
        } else {
            "    },\n"
        });
    }
    out.push_str("  ]\n}\n");
    out
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Builds the plan of one program.
pub fn build(id: &str) -> ProgramPlan {
    match id {
        "ord_musl_string" => musl::string(),
        "ord_musl_ctype" => musl::ctype(),
        "ord_musl_stdlib" => musl::stdlib(),
        "ord_musl_search" => musl::search(),
        "ord_musl_prng" => musl::prng(),
        "ord_zlib_inflate" => zlib::plan(),
        "ord_xxhash" => others::xxhash(),
        "ord_siphash" => others::siphash(),
        "ord_jsmn" => others::jsmn(),
        "ord_inih" => others::inih(),
        "ord_rxi_map" => others::rxi_map(),
        "ord_rxi_vec" => others::rxi_vec(),
        "ord_gap_switch" => gap::switch(),
        "ord_gap_loops" => gap::loops(),
        "ord_gap_recursion" => gap::recursion(),
        "ord_gap_records" => gap::records(),
        "ord_gap_calls" => gap::calls(),
        "ord_gap_crt" => gap::crt(),
        "ord_gap_integer" => gap::integer(),
        other => panic!("no plan builder for {other}"),
    }
}

/// Every plan file, as (repository-relative path, bytes), in [`PROGRAMS`]
/// order.
pub fn generate_all() -> Vec<(String, Vec<u8>)> {
    PROGRAMS
        .iter()
        .map(|id| {
            let plan = build(id);
            assert_eq!(plan.id, *id);
            (
                format!("test-corpus/plans/{id}/inputs.json"),
                plan_json(&plan).into_bytes(),
            )
        })
        .collect()
}

/// `generate <repository root> --check | --write`, or
/// `generate <directory> --dump-streams` to write every stored deflate
/// stream (and its expected data) for checking with another inflater.
pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 || !matches!(args[2].as_str(), "--check" | "--write" | "--dump-streams") {
        eprintln!("usage: generate <repository root> --check | --write | <dir> --dump-streams");
        std::process::exit(2);
    }
    if args[2] == "--dump-streams" {
        let dir = Path::new(&args[1]);
        std::fs::create_dir_all(dir).expect("create stream directory");
        for (name, wrapper, stream, data) in zlib::all_streams() {
            std::fs::write(dir.join(format!("{name}.{wrapper}")), &stream).expect("write stream");
            if let Some(data) = data {
                std::fs::write(dir.join(format!("{name}.expected")), &data).expect("write data");
            }
        }
        let (dictionary, data) = zlib::dictionary_sample();
        std::fs::write(dir.join("zlib_dict.dictionary"), dictionary).expect("write dictionary");
        std::fs::write(dir.join("zlib_dict.dictdata"), data).expect("write data");
        return;
    }
    let root = Path::new(&args[1]);
    let mut stale = 0;
    for (relative, bytes) in generate_all() {
        let path = root.join(&relative);
        if args[2] == "--write" {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("create plan directory");
            }
            std::fs::write(&path, &bytes).expect("write plan");
            println!("wrote {relative} ({} bytes)", bytes.len());
        } else if std::fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
            println!("differs: {relative}");
            stale += 1;
        } else {
            println!("matches: {relative}");
        }
    }
    if stale != 0 {
        std::process::exit(1);
    }
}
