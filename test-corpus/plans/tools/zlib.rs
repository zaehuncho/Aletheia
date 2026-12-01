//! Plan for zlib 1.3.1 inflate (built with Z_SOLO), with the deflate
//! streams the design names (stored, fixed, dynamic, dictionary,
//! truncated, corrupt) made here by a small deflate encoder and stored as
//! hex.
//!
//! Layouts are MSVC x64 (LLP64: `unsigned long` is 32 bits):
//! `z_stream` is 88 bytes, `gz_header` 72, `struct inflate_state` 7152;
//! `tools/layout_probe.c` checks every offset used here with
//! `static_assert` against the vendored headers.
//!
//! Z_SOLO has no default allocator, so `inflateStateCheck` needs non-null
//! `zalloc` and `zfree` in the `z_stream`. The input format can only point
//! a block field at another block, not at a harness callback, so those two
//! fields point at 8-byte sentinel blocks: an MSVC x64 pointer value that
//! zlib compares with NULL and never calls on any case here. Every state
//! has its window already allocated (a block), so neither `inflate` nor
//! `inflateSetDictionary` allocates, and no case reaches a `ZFREE` or
//! `ZALLOC` (`inflateEnd`, `inflateCopy`, the init functions, and
//! `inflateBackEnd` only get inputs their checks refuse first; see
//! `test-corpus/plans/README.md`).

use super::*;

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

pub fn adler32(start: u32, data: &[u8]) -> u32 {
    let (mut a, mut b) = (start & 0xffff, start >> 16);
    for &byte in data {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

pub fn crc32(start: u32, data: &[u8]) -> u32 {
    let mut crc = !start;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// A small deflate encoder (RFC 1951)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl Bits {
    fn put(&mut self, value: u32, count: u32) {
        if count == 0 {
            return;
        }
        self.acc |= u64::from(value & ((1u32 << count) - 1)) << self.n;
        self.n += count;
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// A Huffman code, most significant bit first.
    fn code(&mut self, code: u32, len: u32) {
        let mut rev = 0;
        for i in 0..len {
            rev |= ((code >> i) & 1) << (len - 1 - i);
        }
        self.put(rev, len);
    }

    fn align(&mut self) {
        if self.n > 0 {
            self.put(0, 8 - self.n);
        }
    }

    fn bit_len(&self) -> usize {
        self.out.len() * 8 + self.n as usize
    }

    fn finish(mut self) -> Vec<u8> {
        self.align();
        self.out
    }
}

#[derive(Clone, Copy, Debug)]
enum Tok {
    Lit(u8),
    Match(u16, u16),
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn len_symbol(len: u16) -> (usize, u32, u32) {
    let i = LEN_BASE
        .iter()
        .rposition(|&b| b <= len)
        .expect("length >= 3");
    let i = if len == 258 { 28 } else { i.min(27) };
    (257 + i, LEN_EXTRA[i], u32::from(len - LEN_BASE[i]))
}

fn dist_symbol(dist: u16) -> (usize, u32, u32) {
    let i = DIST_BASE
        .iter()
        .rposition(|&b| b <= dist)
        .expect("distance >= 1");
    (i, DIST_EXTRA[i], u32::from(dist - DIST_BASE[i]))
}

/// Greedy LZ77 with hash chains over `dict ++ data`; matches may reach
/// into `dict`.
fn lz77(dict: &[u8], data: &[u8], max_dist: usize, use_matches: bool) -> Vec<Tok> {
    let all: Vec<u8> = dict.iter().chain(data).copied().collect();
    let hash = |p: usize| {
        (usize::from(all[p]) << 10 ^ usize::from(all[p + 1]) << 5 ^ usize::from(all[p + 2]))
            & 0x7fff
    };
    let mut head = vec![usize::MAX; 0x8000];
    let mut prev = vec![usize::MAX; all.len()];
    let insert = |p: usize, head: &mut Vec<usize>, prev: &mut Vec<usize>| {
        if p + 2 < all.len() {
            let h = hash(p);
            prev[p] = head[h];
            head[h] = p;
        }
    };
    for p in 0..dict.len() {
        insert(p, &mut head, &mut prev);
    }
    let mut toks = Vec::new();
    let mut p = dict.len();
    while p < all.len() {
        let mut best = (0usize, 0usize);
        if use_matches && p + 2 < all.len() {
            let mut cand = head[hash(p)];
            let mut chain = 0;
            while cand != usize::MAX && chain < 128 && p - cand <= max_dist {
                let mut l = 0;
                while l < 258 && p + l < all.len() && all[cand + l] == all[p + l] {
                    l += 1;
                }
                if l >= 3 && l > best.0 {
                    best = (l, p - cand);
                }
                cand = prev[cand];
                chain += 1;
            }
        }
        if best.0 >= 3 {
            toks.push(Tok::Match(best.0 as u16, best.1 as u16));
            for q in p..p + best.0 {
                insert(q, &mut head, &mut prev);
            }
            p += best.0;
        } else {
            toks.push(Tok::Lit(all[p]));
            insert(p, &mut head, &mut prev);
            p += 1;
        }
    }
    toks
}

/// Huffman code lengths limited to `limit` bits, deterministic. Symbols
/// with zero frequency get length 0. One used symbol gets a partner so
/// every code is complete.
fn huffman_lengths(freq: &[u32], limit: u32) -> Vec<u32> {
    let mut freq = freq.to_vec();
    let used: Vec<usize> = (0..freq.len()).filter(|&s| freq[s] != 0).collect();
    if used.is_empty() {
        return vec![0; freq.len()];
    }
    if used.len() == 1 {
        if freq.len() == 1 {
            return vec![1];
        }
        let partner = if used[0] == 0 { 1 } else { 0 };
        freq[partner] = 1;
    }
    loop {
        // (weight, id) nodes; leaves are ids < n.
        let n = freq.len();
        let mut parent = vec![usize::MAX; 2 * n];
        let mut active: Vec<(u64, usize)> = (0..n)
            .filter(|&s| freq[s] != 0)
            .map(|s| (u64::from(freq[s]), s))
            .collect();
        let mut next = n;
        while active.len() > 1 {
            active.sort_unstable();
            let (wa, a) = active.remove(0);
            let (wb, b) = active.remove(0);
            parent[a] = next;
            parent[b] = next;
            active.push((wa + wb, next));
            next += 1;
        }
        let mut lengths = vec![0u32; n];
        for (s, length) in lengths.iter_mut().enumerate() {
            if freq[s] == 0 {
                continue;
            }
            let mut depth = 0;
            let mut node = s;
            while parent[node] != usize::MAX {
                node = parent[node];
                depth += 1;
            }
            *length = depth;
        }
        if lengths.iter().all(|&l| l <= limit) {
            return lengths;
        }
        for f in freq.iter_mut() {
            if *f != 0 {
                *f = (*f >> 1) | 1;
            }
        }
    }
}

/// Canonical codes for `lengths` (RFC 1951 3.2.2).
fn canonical(lengths: &[u32]) -> Vec<u32> {
    let mut count = [0u32; 16];
    for &l in lengths {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut next = [0u32; 16];
    let mut code = 0;
    for bits in 1..16 {
        code = (code + count[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|&l| {
            if l == 0 {
                0
            } else {
                let c = next[l as usize];
                next[l as usize] += 1;
                c
            }
        })
        .collect()
}

fn fixed_lengths() -> (Vec<u32>, Vec<u32>) {
    let mut lit = vec![8u32; 288];
    for l in lit.iter_mut().take(256).skip(144) {
        *l = 9;
    }
    for l in lit.iter_mut().take(280).skip(256) {
        *l = 7;
    }
    (lit, vec![5u32; 30])
}

fn write_tokens(bits: &mut Bits, toks: &[Tok], lit: &[u32], dist: &[u32]) {
    let lit_codes = canonical(lit);
    let dist_codes = canonical(dist);
    for tok in toks {
        match *tok {
            Tok::Lit(b) => bits.code(lit_codes[b as usize], lit[b as usize]),
            Tok::Match(len, d) => {
                let (s, eb, ev) = len_symbol(len);
                bits.code(lit_codes[s], lit[s]);
                bits.put(ev, eb);
                let (s, eb, ev) = dist_symbol(d);
                bits.code(dist_codes[s], dist[s]);
                bits.put(ev, eb);
            }
        }
    }
    bits.code(lit_codes[256], lit[256]);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stored,
    Fixed,
    Dynamic,
}

/// Code lengths of a dynamic block for `toks`.
fn dynamic_lengths(toks: &[Tok]) -> (Vec<u32>, Vec<u32>) {
    let mut lf = vec![0u32; 286];
    let mut df = vec![0u32; 30];
    lf[256] = 1;
    for tok in toks {
        match *tok {
            Tok::Lit(b) => lf[b as usize] += 1,
            Tok::Match(len, d) => {
                lf[len_symbol(len).0] += 1;
                df[dist_symbol(d).0] += 1;
            }
        }
    }
    if df.iter().all(|&f| f == 0) {
        df[0] = 1;
    }
    (huffman_lengths(&lf, 15), huffman_lengths(&df, 15))
}

/// Writes a dynamic block header; returns its bit count.
fn dynamic_header(bits: &mut Bits, last: bool, lit: &[u32], dist: &[u32]) -> usize {
    let start = bits.bit_len();
    let hlit = lit
        .iter()
        .rposition(|&l| l != 0)
        .map_or(257, |p| (p + 1).max(257));
    let hdist = dist.iter().rposition(|&l| l != 0).map_or(1, |p| p + 1);
    let seq: Vec<u32> = lit[..hlit].iter().chain(&dist[..hdist]).copied().collect();
    // Run-length encode with 16, 17, 18.
    let mut rle: Vec<(u32, u32, u32)> = Vec::new();
    let mut i = 0;
    while i < seq.len() {
        let v = seq[i];
        let mut run = 1;
        while i + run < seq.len() && seq[i + run] == v {
            run += 1;
        }
        let mut left = run;
        if v == 0 {
            while left >= 11 {
                let n = left.min(138);
                rle.push((18, 7, (n - 11) as u32));
                left -= n;
            }
            if left >= 3 {
                rle.push((17, 3, (left - 3) as u32));
                left = 0;
            }
        } else {
            rle.push((v, 0, 0));
            left -= 1;
            while left >= 3 {
                let n = left.min(6);
                rle.push((16, 2, (n - 3) as u32));
                left -= n;
            }
        }
        for _ in 0..left {
            rle.push((v, 0, 0));
        }
        i += run;
    }
    let mut cf = vec![0u32; 19];
    for &(s, _, _) in &rle {
        cf[s as usize] += 1;
    }
    let cl = huffman_lengths(&cf, 7);
    let codes = canonical(&cl);
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hclen = ORDER
        .iter()
        .rposition(|&s| cl[s] != 0)
        .map_or(4, |p| (p + 1).max(4));
    bits.put(u32::from(last), 1);
    bits.put(2, 2);
    bits.put((hlit - 257) as u32, 5);
    bits.put((hdist - 1) as u32, 5);
    bits.put((hclen - 4) as u32, 4);
    for &s in &ORDER[..hclen] {
        bits.put(cl[s], 3);
    }
    for &(s, eb, ev) in &rle {
        bits.code(codes[s as usize], cl[s as usize]);
        bits.put(ev, eb);
    }
    bits.bit_len() - start
}

/// One deflate block of `data` (with `dict` before it for matches).
fn block(bits: &mut Bits, kind: Kind, last: bool, dict: &[u8], data: &[u8]) {
    match kind {
        Kind::Stored => {
            bits.put(u32::from(last), 1);
            bits.put(0, 2);
            bits.align();
            let len = data.len() as u16;
            bits.put(u32::from(len), 16);
            bits.put(u32::from(!len), 16);
            for &b in data {
                bits.put(u32::from(b), 8);
            }
        }
        Kind::Fixed => {
            bits.put(u32::from(last), 1);
            bits.put(1, 2);
            let (lit, dist) = fixed_lengths();
            write_tokens(bits, &lz77(dict, data, 32768, true), &lit, &dist);
        }
        Kind::Dynamic => {
            let toks = lz77(dict, data, 32768, true);
            let (lit, dist) = dynamic_lengths(&toks);
            dynamic_header(bits, last, &lit, &dist);
            write_tokens(bits, &toks, &lit, &dist);
        }
    }
}

/// A raw deflate stream of `data` in blocks of the given kinds and sizes
/// (the last block gets the rest).
fn deflate(dict: &[u8], data: &[u8], blocks: &[Kind], split: usize) -> Vec<u8> {
    let mut bits = Bits::default();
    let mut at = 0;
    for (i, &kind) in blocks.iter().enumerate() {
        let last = i + 1 == blocks.len();
        let end = if last {
            data.len()
        } else {
            (at + split).min(data.len())
        };
        let history: Vec<u8> = dict.iter().chain(&data[..at]).copied().collect();
        block(&mut bits, kind, last, &history, &data[at..end]);
        at = end;
    }
    bits.finish()
}

fn zlib_wrap(raw: &[u8], data: &[u8], cinfo: u8, dict: Option<&[u8]>) -> Vec<u8> {
    let cmf = (cinfo << 4) | 8;
    let mut flg: u8 = 2 << 6;
    if dict.is_some() {
        flg |= 0x20;
    }
    let rem = (u16::from(cmf) * 256 + u16::from(flg)) % 31;
    if rem != 0 {
        flg += (31 - rem) as u8;
    }
    let mut out = vec![cmf, flg];
    if let Some(dict) = dict {
        out.extend_from_slice(&adler32(1, dict).to_be_bytes());
    }
    out.extend_from_slice(raw);
    out.extend_from_slice(&adler32(1, data).to_be_bytes());
    out
}

#[derive(Default, Clone)]
struct GzipHeader {
    text: bool,
    extra: Option<Vec<u8>>,
    name: Option<Vec<u8>>,
    comment: Option<Vec<u8>>,
    hcrc: bool,
}

fn gzip_wrap(raw: &[u8], data: &[u8], h: &GzipHeader) -> Vec<u8> {
    let mut flg = 0u8;
    if h.text {
        flg |= 1;
    }
    if h.hcrc {
        flg |= 2;
    }
    if h.extra.is_some() {
        flg |= 4;
    }
    if h.name.is_some() {
        flg |= 8;
    }
    if h.comment.is_some() {
        flg |= 16;
    }
    let mut out = vec![0x1f, 0x8b, 8, flg, 0x78, 0x56, 0x34, 0x12, 2, 3];
    if let Some(extra) = &h.extra {
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(extra);
    }
    if let Some(name) = &h.name {
        out.extend_from_slice(name);
        out.push(0);
    }
    if let Some(comment) = &h.comment {
        out.extend_from_slice(comment);
        out.push(0);
    }
    if h.hcrc {
        let crc = crc32(0, &out) as u16;
        out.extend_from_slice(&crc.to_le_bytes());
    }
    out.extend_from_slice(raw);
    out.extend_from_slice(&crc32(0, data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// inflate_table (inftrees.c), ported to build decoding tables for states
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Code {
    pub op: u8,
    pub bits: u8,
    pub val: u16,
}

const LBASE: [u16; 31] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258, 0, 0,
];
const LEXT: [u16; 31] = [
    16, 16, 16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 18, 18, 19, 19, 19, 19, 20, 20, 20, 20,
    21, 21, 21, 21, 16, 203, 77,
];
const DBASE: [u16; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 0, 0,
];
const DEXT: [u16; 32] = [
    16, 16, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 21, 21, 22, 22, 23, 23, 24, 24, 25, 25, 26, 26,
    27, 27, 28, 28, 29, 29, 64, 64,
];

/// Port of `inflate_table`: returns (status, table entries, root bits).
pub fn inflate_table(kind: u32, lens: &[u16], bits: u32) -> (i32, Vec<Code>, u32) {
    let codes = lens.len();
    let mut count = [0u16; 16];
    for &l in lens {
        count[l as usize] += 1;
    }
    let mut root = bits;
    let mut max = 15;
    while max >= 1 && count[max] == 0 {
        max -= 1;
    }
    if root > max as u32 {
        root = max as u32;
    }
    if max == 0 {
        let here = Code {
            op: 64,
            bits: 1,
            val: 0,
        };
        return (0, vec![here, here], 1);
    }
    let mut min = 1;
    while min < max && count[min] == 0 {
        min += 1;
    }
    if root < min as u32 {
        root = min as u32;
    }
    let mut left: i32 = 1;
    for &c in count.iter().skip(1) {
        left <<= 1;
        left -= i32::from(c);
        if left < 0 {
            return (-1, Vec::new(), bits);
        }
    }
    if left > 0 && (kind == 0 || max != 1) {
        return (-1, Vec::new(), bits);
    }
    let mut offs = [0u16; 16];
    for len in 1..15 {
        offs[len + 1] = offs[len] + count[len];
    }
    let mut work = vec![0u16; codes];
    for (sym, &l) in lens.iter().enumerate() {
        if l != 0 {
            work[offs[l as usize] as usize] = sym as u16;
            offs[l as usize] += 1;
        }
    }
    let (base, extra, matchv): (&[u16], &[u16], u32) = match kind {
        0 => (&[], &[], 20),
        1 => (&LBASE, &LEXT, 257),
        _ => (&DBASE, &DEXT, 0),
    };
    let mut table = vec![Code::default(); 1 << 15];
    let mut huff: u32 = 0;
    let mut sym = 0usize;
    let mut len = min as u32;
    let mut next = 0usize;
    let mut curr = root;
    let mut drop = 0u32;
    let mut low = u32::MAX;
    let mut used: u32 = 1 << root;
    let mask = used - 1;
    if (kind == 1 && used > 852) || (kind == 2 && used > 592) {
        return (1, Vec::new(), bits);
    }
    let mut min_fill;
    loop {
        let w = u32::from(work[sym]);
        let here = if w + 1 < matchv {
            Code {
                op: 0,
                bits: (len - drop) as u8,
                val: w as u16,
            }
        } else if w >= matchv {
            Code {
                op: extra[(w - matchv) as usize] as u8,
                bits: (len - drop) as u8,
                val: base[(w - matchv) as usize],
            }
        } else {
            Code {
                op: 96,
                bits: (len - drop) as u8,
                val: 0,
            }
        };
        let incr = 1u32 << (len - drop);
        let mut fill = 1u32 << curr;
        min_fill = fill;
        loop {
            fill -= incr;
            table[next + ((huff >> drop) + fill) as usize] = here;
            if fill == 0 {
                break;
            }
        }
        let mut incr = 1u32 << (len - 1);
        while huff & incr != 0 {
            incr >>= 1;
        }
        if incr != 0 {
            huff &= incr - 1;
            huff += incr;
        } else {
            huff = 0;
        }
        sym += 1;
        count[len as usize] -= 1;
        if count[len as usize] == 0 {
            if len as usize == max {
                break;
            }
            len = u32::from(lens[work[sym] as usize]);
        }
        if len > root && (huff & mask) != low {
            if drop == 0 {
                drop = root;
            }
            next += min_fill as usize;
            curr = len - drop;
            let mut left: i32 = 1 << curr;
            while ((curr + drop) as usize) < max {
                left -= i32::from(count[(curr + drop) as usize]);
                if left <= 0 {
                    break;
                }
                curr += 1;
                left <<= 1;
            }
            used += 1 << curr;
            if (kind == 1 && used > 852) || (kind == 2 && used > 592) {
                return (1, Vec::new(), bits);
            }
            low = huff & mask;
            table[low as usize] = Code {
                op: curr as u8,
                bits: root as u8,
                val: (next) as u16,
            };
        }
    }
    if huff != 0 {
        table[next + huff as usize] = Code {
            op: 64,
            bits: (len - drop) as u8,
            val: 0,
        };
    }
    table.truncate(used as usize);
    (0, table, root)
}

fn code_bytes(table: &[Code]) -> Vec<u8> {
    table
        .iter()
        .flat_map(|c| {
            let v = c.val.to_le_bytes();
            [c.op, c.bits, v[0], v[1]]
        })
        .collect()
}

// ---------------------------------------------------------------------------
// z_stream and inflate_state blocks
// ---------------------------------------------------------------------------

const Z_STREAM: usize = 88;
const STATE: usize = 7152;
const GZ_HEADER: usize = 72;
const WINDOW: usize = 32768;
const CODES_AT: usize = 1360;
const LENS_AT: usize = 144;

// inflate_mode values.
const HEAD: u32 = 16180;
const DICT: u32 = 16190;
const TYPE: u32 = 16191;
const STORED: u32 = 16193;
const COPY: u32 = 16195;
const LEN: u32 = 16200;
const MATCH: u32 = 16204;
const DONE: u32 = 16208;
const BAD: u32 = 16209;
const SYNC: u32 = 16211;

/// Everything a case needs to describe one z_stream and its state.
#[derive(Clone)]
struct Stream {
    // z_stream fields
    input: Option<Vec<u8>>,
    avail_in: u32,
    out_len: usize,
    out_prefix: usize,
    avail_out: u32,
    total_in: u32,
    total_out: u32,
    adler: u32,
    data_type: u32,
    zalloc: bool,
    zfree: bool,
    has_state: bool,
    state_strm_ok: bool,
    // inflate_state fields
    mode: u32,
    last: u32,
    wrap: i32,
    havedict: i32,
    flags: i32,
    dmax: u32,
    check: u32,
    total: u32,
    wbits: u32,
    wsize: u32,
    whave: u32,
    wnext: u32,
    window: Option<Vec<u8>>,
    hold: u32,
    bits: u32,
    length: u32,
    offset: u32,
    tables: Option<(Vec<Code>, Vec<Code>, u32, u32)>,
    next_codes: usize,
    lens_head: Vec<u16>,
    have: u32,
    sane: i32,
    back: i32,
    was: u32,
    head: Option<GzHead>,
}

#[derive(Clone)]
struct GzHead {
    extra_max: u32,
    name_max: u32,
    comm_max: u32,
}

impl Stream {
    /// As `inflateInit2_(windowBits)` leaves it, with the window already
    /// allocated (a later `inflateReset` keeps it) when `window`.
    fn init(window_bits: i32, window: bool) -> Self {
        let (wrap, wbits) = if window_bits < 0 {
            (0, (-window_bits) as u32)
        } else {
            let wrap = (window_bits >> 4) + 5;
            let wb = if window_bits < 48 {
                window_bits & 15
            } else {
                window_bits
            };
            (wrap, wb as u32)
        };
        Self {
            input: None,
            avail_in: 0,
            out_len: 0,
            out_prefix: 0,
            avail_out: 0,
            total_in: 0,
            total_out: 0,
            adler: if wrap != 0 { (wrap & 1) as u32 } else { 0 },
            data_type: 0,
            zalloc: true,
            zfree: true,
            has_state: true,
            state_strm_ok: true,
            mode: HEAD,
            last: 0,
            wrap,
            havedict: 0,
            flags: -1,
            dmax: 32768,
            check: 0,
            total: 0,
            wbits,
            wsize: 0,
            whave: 0,
            wnext: 0,
            // 1 << wbits bytes, or the largest window when the header
            // will choose it (windowBits 0).
            window: if window {
                Some(vec![
                    0;
                    if wbits == 0 {
                        WINDOW
                    } else {
                        1 << wbits.min(15)
                    }
                ])
            } else {
                None
            },
            hold: 0,
            bits: 0,
            length: 0,
            offset: 0,
            tables: None,
            next_codes: 0,
            lens_head: Vec::new(),
            have: 0,
            sane: 1,
            back: -1,
            was: 0,
            head: None,
        }
    }

    fn input(mut self, bytes: &[u8]) -> Self {
        self.avail_in = bytes.len() as u32;
        self.input = Some(bytes.to_vec());
        self
    }

    fn output(mut self, len: usize) -> Self {
        self.out_len = len;
        self.avail_out = len as u32;
        self
    }

    /// The blocks, in order: strm, state, window, input, output, head
    /// buffers, sentinels; the case's first argument is the stream.
    fn to_case(&self) -> Case {
        let mut strm = vec![0u8; Z_STREAM];
        put(&mut strm, 8, &le32(self.avail_in));
        put(&mut strm, 12, &le32(self.total_in));
        put(&mut strm, 24, &le32(self.avail_out));
        put(&mut strm, 28, &le32(self.total_out));
        put(&mut strm, 72, &le32(self.data_type));
        put(&mut strm, 76, &le32(self.adler));
        let mut case = Case::new().hex("strm", strm);
        if self.has_state {
            let mut s = vec![0u8; STATE];
            put(&mut s, 8, &le32(self.mode));
            put(&mut s, 12, &le32(self.last));
            put(&mut s, 16, &self.wrap.to_le_bytes());
            put(&mut s, 20, &self.havedict.to_le_bytes());
            put(&mut s, 24, &self.flags.to_le_bytes());
            put(&mut s, 28, &le32(self.dmax));
            put(&mut s, 32, &le32(self.check));
            put(&mut s, 36, &le32(self.total));
            put(&mut s, 48, &le32(self.wbits));
            put(&mut s, 52, &le32(self.wsize));
            put(&mut s, 56, &le32(self.whave));
            put(&mut s, 60, &le32(self.wnext));
            put(&mut s, 72, &le32(self.hold));
            put(&mut s, 76, &le32(self.bits));
            put(&mut s, 80, &le32(self.length));
            put(&mut s, 84, &le32(self.offset));
            put(&mut s, 132, &le32(self.have));
            for (i, l) in self.lens_head.iter().enumerate() {
                put(&mut s, LENS_AT + 2 * i, &l.to_le_bytes());
            }
            let (mut lencode, mut distcode) = (CODES_AT, CODES_AT);
            if let Some((lt, dt, lb, db)) = &self.tables {
                put(&mut s, CODES_AT, &code_bytes(lt));
                distcode = CODES_AT + 4 * lt.len();
                put(&mut s, distcode, &code_bytes(dt));
                put(&mut s, 112, &le32(*lb));
                put(&mut s, 116, &le32(*db));
                lencode = CODES_AT;
            }
            put(&mut s, 7136, &self.sane.to_le_bytes());
            put(&mut s, 7140, &self.back.to_le_bytes());
            put(&mut s, 7144, &le32(self.was));
            case = case.hex("state", s).reloc("strm", 40, "state", 0);
            if self.state_strm_ok {
                case = case.reloc("state", 0, "strm", 0);
            }
            case = case
                .reloc("state", 96, "state", lencode)
                .reloc("state", 104, "state", distcode)
                .reloc("state", 136, "state", CODES_AT + 4 * self.next_codes);
            if let Some(window) = &self.window {
                case = if window.iter().all(|&b| b == 0) {
                    case.fill("window", &[0], window.len())
                } else {
                    case.hex("window", window.clone())
                };
                case = case.reloc("state", 64, "window", 0);
            }
            if let Some(head) = &self.head {
                case = case
                    .hex("head", vec![0u8; GZ_HEADER])
                    .reloc("state", 40, "head", 0)
                    .fill("h_extra", &[0xa5], head.extra_max.max(1) as usize)
                    .fill("h_name", &[0xa5], head.name_max.max(1) as usize)
                    .fill("h_comment", &[0xa5], head.comm_max.max(1) as usize)
                    .reloc("head", 16, "h_extra", 0)
                    .reloc("head", 32, "h_name", 0)
                    .reloc("head", 48, "h_comment", 0);
                // As inflateGetHeader leaves it: buffers and sizes set by
                // the caller, done = 0.
                for (name, block) in case.blocks.iter_mut() {
                    if name == "head"
                        && let Block::Hex(bytes) = block
                    {
                        put(bytes, 28, &le32(head.extra_max));
                        put(bytes, 40, &le32(head.name_max));
                        put(bytes, 56, &le32(head.comm_max));
                    }
                }
            }
        }
        if let Some(input) = &self.input {
            let block = if input.is_empty() {
                vec![0u8]
            } else {
                input.clone()
            };
            case = case.hex("in", block).reloc("strm", 0, "in", 0);
        }
        if self.out_len != 0 || self.out_prefix != 0 {
            case = case
                .fill("out", &[0xa5], (self.out_len + self.out_prefix).max(1))
                .reloc("strm", 16, "out", self.out_prefix);
        }
        if self.zalloc {
            case = case
                .fill("zalloc_sentinel", &[0xcc], 8)
                .reloc("strm", 48, "zalloc_sentinel", 0);
        }
        if self.zfree {
            case = case
                .fill("zfree_sentinel", &[0xcc], 8)
                .reloc("strm", 56, "zfree_sentinel", 0);
        }
        case.ptr("strm", 0)
    }
}

// ---------------------------------------------------------------------------
// Sample data and streams
// ---------------------------------------------------------------------------

fn text_sample(len: usize) -> Vec<u8> {
    let words: [&[u8]; 12] = [
        b"the ",
        b"quick ",
        b"brown ",
        b"fox ",
        b"jumps ",
        b"over ",
        b"lazy ",
        b"dog ",
        b"and ",
        b"zlib ",
        b"inflates ",
        b"streams\n",
    ];
    let mut r = Rng::new(0x7e57_da7a);
    let mut out = Vec::new();
    while out.len() < len {
        out.extend_from_slice(r.pick(&words));
        if r.chance(1, 6) {
            out.extend_from_slice(r.below(1000).to_string().as_bytes());
            out.push(b' ');
        }
    }
    out.truncate(len);
    out
}

fn binary_sample(len: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    (0..len)
        .map(|i| {
            if i % 64 < 40 {
                r.next_u64() as u8
            } else {
                (i % 7) as u8
            }
        })
        .collect()
}

/// (name, raw deflate stream, data) for the stream kinds.
fn raw_streams() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    let text = text_sample(1000);
    let bin = binary_sample(600, 7);
    let long = text_sample(5000);
    vec![
        (
            "stored_empty",
            deflate(&[], &[], &[Kind::Stored], 0),
            Vec::new(),
        ),
        (
            "stored_one",
            deflate(&[], b"a", &[Kind::Stored], 0),
            b"a".to_vec(),
        ),
        (
            "stored",
            deflate(&[], &text, &[Kind::Stored], 0),
            text.clone(),
        ),
        (
            "stored_two",
            deflate(&[], &text, &[Kind::Stored, Kind::Stored], 300),
            text.clone(),
        ),
        (
            "fixed_empty",
            deflate(&[], &[], &[Kind::Fixed], 0),
            Vec::new(),
        ),
        (
            "fixed",
            deflate(&[], &text, &[Kind::Fixed], 0),
            text.clone(),
        ),
        (
            "fixed_bin",
            deflate(&[], &bin, &[Kind::Fixed], 0),
            bin.clone(),
        ),
        (
            "dynamic",
            deflate(&[], &text, &[Kind::Dynamic], 0),
            text.clone(),
        ),
        (
            "dynamic_bin",
            deflate(&[], &bin, &[Kind::Dynamic], 0),
            bin.clone(),
        ),
        (
            "dynamic_long",
            deflate(&[], &long, &[Kind::Dynamic], 0),
            long.clone(),
        ),
        (
            "mixed",
            deflate(
                &[],
                &long,
                &[Kind::Fixed, Kind::Stored, Kind::Dynamic],
                1500,
            ),
            long.clone(),
        ),
    ]
}

/// Every stream the plan stores, with its wrapper and expected data
/// (`None` for streams that must fail), for out-of-band checking.
/// (name, wrapper, stream bytes, expected data or `None` for a failure).
pub type NamedStream = (String, &'static str, Vec<u8>, Option<Vec<u8>>);

pub fn all_streams() -> Vec<NamedStream> {
    let mut out = Vec::new();
    for (name, raw, data) in raw_streams() {
        out.push((
            format!("raw_{name}"),
            "raw",
            raw.clone(),
            Some(data.clone()),
        ));
        out.push((
            format!("zlib_{name}"),
            "zlib",
            zlib_wrap(&raw, &data, 7, None),
            Some(data.clone()),
        ));
        out.push((
            format!("gzip_{name}"),
            "gzip",
            gzip_wrap(&raw, &data, &GzipHeader::default()),
            Some(data),
        ));
    }
    for (name, stream, data) in special_streams() {
        let wrapper = if name.starts_with("gzip") {
            "gzip"
        } else {
            "zlib"
        };
        out.push((name.to_owned(), wrapper, stream, data));
    }
    out
}

/// Dictionary, header-variant, and corrupt zlib/gzip streams.
/// (name, stream bytes, expected data or `None` for a failure).
type Special = (&'static str, Vec<u8>, Option<Vec<u8>>);

fn special_streams() -> Vec<Special> {
    let text = text_sample(1000);
    let raw = deflate(&[], &text, &[Kind::Dynamic], 0);
    let (dict, _) = dictionary_sample();
    let dict_raw = deflate(&dict, &text, &[Kind::Dynamic], 0);
    let mut v = vec![
        (
            "zlib_dict",
            zlib_wrap(&dict_raw, &text, 7, Some(&dict)),
            None,
        ),
        (
            "zlib_cinfo0",
            zlib_wrap(
                &deflate(&[], &text[..200], &[Kind::Fixed], 0),
                &text[..200],
                0,
                None,
            ),
            Some(text[..200].to_vec()),
        ),
    ];
    let mut bad_check = zlib_wrap(&raw, &text, 7, None);
    let n = bad_check.len();
    bad_check[n - 1] ^= 1;
    v.push(("zlib_bad_adler", bad_check, None));
    let mut bad_fcheck = zlib_wrap(&raw, &text, 7, None);
    bad_fcheck[1] ^= 1;
    v.push(("zlib_bad_fcheck", bad_fcheck, None));
    let mut bad_method = zlib_wrap(&raw, &text, 7, None);
    bad_method[0] = 0x77;
    let rem = (u16::from(bad_method[0]) * 256 + u16::from(bad_method[1] & 0xe0)) % 31;
    bad_method[1] = (bad_method[1] & 0xe0) + if rem == 0 { 0 } else { (31 - rem) as u8 };
    v.push(("zlib_bad_method", bad_method, None));
    v.push(("zlib_bad_window", wrap_cmf(0x88, &raw, &text), None));
    // Block type 3.
    v.push((
        "zlib_bad_btype",
        zlib_wrap(&[0x07, 0x00], b"", 7, None),
        None,
    ));
    // Stored block whose complement does not match.
    v.push((
        "zlib_bad_stored",
        zlib_wrap(&[0x01, 0x05, 0x00, 0xfa, 0xfe, 1, 2, 3, 4, 5], b"", 7, None),
        None,
    ));
    // Distance beyond the output so far.
    let mut bits = Bits::default();
    bits.put(1, 1);
    bits.put(1, 2);
    let (lit, dist) = fixed_lengths();
    write_tokens(&mut bits, &[Tok::Lit(b'a'), Tok::Match(4, 9)], &lit, &dist);
    v.push((
        "zlib_bad_distance",
        zlib_wrap(&bits.finish(), b"", 7, None),
        None,
    ));
    // Dynamic header claiming 30 distance codes plus one too many literals.
    let mut bits = Bits::default();
    bits.put(1, 1);
    bits.put(2, 2);
    bits.put(30, 5);
    bits.put(29, 5);
    bits.put(15, 4);
    v.push((
        "zlib_bad_counts",
        zlib_wrap(&bits.finish(), b"", 7, None),
        None,
    ));
    // Code-length code that is over-subscribed.
    let mut bits = Bits::default();
    bits.put(1, 1);
    bits.put(2, 2);
    bits.put(0, 5);
    bits.put(0, 5);
    bits.put(0, 4);
    for _ in 0..4 {
        bits.put(1, 3);
    }
    v.push((
        "zlib_bad_lenlens",
        zlib_wrap(&bits.finish(), b"", 7, None),
        None,
    ));
    // gzip header variants.
    let small = &text[..300];
    let raw_small = deflate(&[], small, &[Kind::Fixed], 0);
    let full = GzipHeader {
        text: true,
        extra: Some(b"XYex\x04\x00data".to_vec()),
        name: Some(b"sample.txt".to_vec()),
        comment: Some(b"a comment".to_vec()),
        hcrc: true,
    };
    v.push((
        "gzip_full_header",
        gzip_wrap(&raw_small, small, &full),
        Some(small.to_vec()),
    ));
    let mut bad_hcrc = gzip_wrap(&raw_small, small, &full);
    // The header CRC is the two bytes just before the deflate data.
    let header_len = bad_hcrc.len() - raw_small.len() - 8;
    bad_hcrc[header_len - 1] ^= 0x10;
    v.push(("gzip_bad_hcrc", bad_hcrc, None));
    let mut bad_len = gzip_wrap(&raw_small, small, &GzipHeader::default());
    let n = bad_len.len();
    bad_len[n - 4] ^= 1;
    v.push(("gzip_bad_isize", bad_len, None));
    let mut bad_flags = gzip_wrap(&raw_small, small, &GzipHeader::default());
    bad_flags[3] |= 0x20;
    v.push(("gzip_bad_flags", bad_flags, None));
    v
}

/// The preset dictionary of the `zlib_dict` stream and that stream's data.
pub fn dictionary_sample() -> (Vec<u8>, Vec<u8>) {
    (text_sample(300), text_sample(1000))
}

fn wrap_cmf(cmf: u8, raw: &[u8], data: &[u8]) -> Vec<u8> {
    let mut flg: u8 = 0x80;
    let rem = (u16::from(cmf) * 256 + u16::from(flg)) % 31;
    if rem != 0 {
        flg += (31 - rem) as u8;
    }
    let mut out = vec![cmf, flg];
    out.extend_from_slice(raw);
    out.extend_from_slice(&adler32(1, data).to_be_bytes());
    out
}

fn special(name: &str) -> Vec<u8> {
    special_streams()
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, s, _)| s)
        .expect("special stream")
}

fn raw_named(name: &str) -> (Vec<u8>, Vec<u8>) {
    raw_streams()
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, s, d)| (s, d))
        .expect("raw stream")
}

// ---------------------------------------------------------------------------
// The plan
// ---------------------------------------------------------------------------

pub fn plan() -> ProgramPlan {
    const P: &str = "ord_zlib_inflate";
    let mut exports = Vec::new();

    // adler32_z / crc32_z (value, buf, len); a NULL buf returns the start.
    for (name, init) in [("adler32_z", 1u32), ("crc32_z", 0u32)] {
        let mut b = vec![
            Case::new().int(init).null().int(0u64),
            Case::new().int(0x1234_5678u32).null().int(100u64),
        ];
        for &n in &[
            0usize, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 39, 40, 41, 63, 64, 65, 255, 256, 4095,
        ] {
            let data = binary_sample(n.max(1), n as u64);
            b.push(
                Case::new()
                    .int(init)
                    .hex("buf", data)
                    .ptr("buf", 0)
                    .int(n as u64),
            );
        }
        for &n in &[5551usize, 5552, 5553, 11104, 20000] {
            b.push(
                Case::new()
                    .int(init)
                    .fill("buf", &[0xff, 0xfe, 0x00, 0x80, 0x7f, 0x01, 0x10], n)
                    .ptr("buf", 0)
                    .int(n as u64),
            );
        }
        for &start in &I32_EDGES {
            b.push(
                Case::new()
                    .int(start)
                    .hex("buf", b"0123456789abcdefghij".to_vec())
                    .ptr("buf", 0)
                    .int(20u64),
            );
        }
        for off in 1..=7 {
            b.push(
                Case::new()
                    .int(init)
                    .hex("buf", binary_sample(100, 3))
                    .ptr("buf", off)
                    .int((100 - off) as u64),
            );
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let n = if r.chance(1, 8) {
                r.usize_range(0, 9000)
            } else {
                r.usize_range(0, 120)
            };
            let start = r.u32_mixed();
            let off = r.usize_range(0, 7);
            Case::new()
                .int(start)
                .hex("buf", r.bytes(n + off + 1))
                .ptr("buf", off)
                .int(n as u64)
        }));
    }
    let crc_pos = exports
        .iter()
        .position(|e| e.name == "crc32_z")
        .expect("crc32_z");
    exports.insert(crc_pos, fixed(P, "get_crc_table", vec![Case::new()]));

    // crc32_combine64 / gen64: len2 is a length (non-negative).
    let lens2 = [
        0i64,
        1,
        2,
        3,
        7,
        8,
        1000,
        65536,
        0x7fff_ffff,
        0x1_0000_0000,
        i64::MAX,
    ];
    let mut b = Vec::new();
    for (i, &l) in lens2.iter().enumerate() {
        b.push(Case::new().int(I32_EDGES[i]).int(I32_EDGES[15 - i]).int(l));
    }
    exports.push(export(P, "crc32_combine64", b, DETERMINISTIC, |r| {
        Case::new()
            .int(r.next_u32())
            .int(r.next_u32())
            .int(r.range(0, i64::MAX))
    }));
    let b = lens2.iter().map(|&l| Case::new().int(l)).collect();
    exports.push(export(P, "crc32_combine_gen64", b, DETERMINISTIC, |r| {
        Case::new().int(r.range(0, 1 << 40))
    }));
    let mut b = Vec::new();
    for i in 0..16 {
        b.push(
            Case::new()
                .int(I32_EDGES[i])
                .int(I32_EDGES[(i + 5) % 16])
                .int(I32_EDGES[(i + 9) % 16]),
        );
    }
    exports.push(export(P, "crc32_combine_op", b, DETERMINISTIC, |r| {
        Case::new()
            .int(r.next_u32())
            .int(r.next_u32())
            .int(r.next_u32())
    }));

    exports.extend(state_functions(P));
    exports.push(inflate_plan(P));
    exports.extend(end_copy_plans(P));
    exports.extend(back_plans(P));
    exports.push(inflate_table_plan(P));
    exports.push(inflate_fast_plan(P));

    exports.push(fixed(P, "zlibVersion", vec![Case::new()]));
    exports.push(fixed(P, "zlibCompileFlags", vec![Case::new()]));
    exports.push(fixed(
        P,
        "zError",
        (-6..=2).map(|e| Case::new().int(e)).collect(),
    ));

    // zmemcpy / zmemcmp / zmemzero (uInt lengths); zmemcpy's blocks never
    // overlap (it stands in for memcpy).
    let mut b = Vec::new();
    for &n in &LENGTHS {
        b.push(
            Case::new()
                .fill("dest", &[0xa5], n + 8)
                .hex("src", binary_sample(n + 1, 9))
                .ptr("dest", 0)
                .ptr("src", 0)
                .int(n as u32),
        );
    }
    exports.push(export(P, "zmemcpy", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 200);
        Case::new()
            .fill("dest", &[0xa5], n + 1)
            .hex("src", r.bytes(n + 1))
            .ptr("dest", 0)
            .ptr("src", 0)
            .int(n as u32)
    }));
    let mut b = Vec::new();
    for &n in &LENGTHS {
        let a = binary_sample(n.max(1), 4);
        b.push(
            Case::new()
                .hex("a", a.clone())
                .hex("b", a)
                .ptr("a", 0)
                .ptr("b", 0)
                .int(n as u32),
        );
    }
    for (at, x, y) in [
        (0usize, 0x7fu8, 0x80u8),
        (0, 0x80, 0x7f),
        (9, 0, 0xff),
        (9, 0xff, 0),
    ] {
        let mut a = binary_sample(10, 5);
        let mut c = a.clone();
        a[at] = x;
        c[at] = y;
        b.push(
            Case::new()
                .hex("a", a)
                .hex("b", c)
                .ptr("a", 0)
                .ptr("b", 0)
                .int(10u32),
        );
    }
    exports.push(export(P, "zmemcmp", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 60);
        let a = r.bytes(n.max(1));
        let mut c = a.clone();
        if r.chance(1, 2) {
            let at = r.usize_range(0, c.len() - 1);
            c[at] = r.next_u64() as u8;
        }
        Case::new()
            .hex("a", a)
            .hex("b", c)
            .ptr("a", 0)
            .ptr("b", 0)
            .int(n as u32)
    }));
    let mut b = Vec::new();
    for &n in &LENGTHS {
        b.push(
            Case::new()
                .fill("dest", &[0x5a], n + 8)
                .ptr("dest", 0)
                .int(n as u32),
        );
    }
    exports.push(export(P, "zmemzero", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 200);
        Case::new()
            .hex("dest", r.bytes(n + 1))
            .ptr("dest", 0)
            .int(n as u32)
    }));

    ProgramPlan {
        id: P,
        notes: "zlib 1.3.1 (Z_SOLO) plan (corpus WP7). Streams (stored, fixed, dynamic, dictionary, truncated, corrupt; zlib, gzip, raw) are made by tools/zlib.rs and stored as hex. Every z_stream has a state reachable through the API, its window already allocated (a block), and zalloc/zfree pointing at 8-byte sentinel blocks that zlib compares with NULL and never calls: no case reaches ZALLOC or ZFREE (inflateEnd, inflateCopy, the init functions, and inflateBackEnd only get inputs their checks refuse first). Layouts are MSVC x64 (z_stream 88, gz_header 72, inflate_state 7152 bytes; tools/layout_probe.c). See test-corpus/plans/README.md.".to_owned(),
        exports,
    }
}

/// inflateResetKeep, inflateReset, inflateReset2, inflateInit2_,
/// inflateInit_, inflatePrime, in program.json order.
fn state_functions(p: &str) -> Vec<ExportPlan> {
    let mut out = Vec::new();
    let broken = broken_streams();

    for name in ["inflateResetKeep", "inflateReset"] {
        let mut b: Vec<Case> = broken.iter().map(|s| s.to_case()).collect();
        b.push(Case::new().null());
        for wb in [15, -15, 31, 47, 8, 0] {
            let mut s = Stream::init(wb, true);
            s.mode = LEN;
            s.total_in = 999;
            s.total_out = 1234;
            if s.wbits >= 8 {
                s.wsize = 1 << s.wbits;
                s.whave = 100;
                s.wnext = 100;
            }
            s.hold = 0x1ff;
            s.bits = 9;
            b.push(s.to_case());
        }
        out.push(fixed(p, name, b));
    }

    // inflateReset2: a window is only kept when the new wbits equals the
    // old (otherwise it would be freed), so those cases have none.
    let mut b: Vec<Case> = broken.iter().map(|s| s.to_case().int(15)).collect();
    b.push(Case::new().null().int(15));
    for wb in [
        -16,
        -15,
        -9,
        -8,
        -7,
        0,
        7,
        8,
        9,
        15,
        16,
        24,
        31,
        32,
        39,
        40,
        47,
        48,
        63,
        i32::MIN,
        i32::MAX,
    ] {
        for keep in [true, false] {
            let s = Stream::init(15, true);
            let new_bits = if wb < 0 {
                wb.checked_neg().unwrap_or(0)
            } else if wb < 48 {
                wb & 15
            } else {
                wb
            };
            let valid = wb >= -15 && !(new_bits != 0 && !(8..=15).contains(&new_bits));
            let mut s = s;
            if !keep || (valid && new_bits as u32 != s.wbits) {
                s.window = None;
            }
            b.push(s.to_case().int(wb));
        }
    }
    out.push(fixed(p, "inflateReset2", b));

    // inflateInit2_ / inflateInit_: only inputs refused before the state
    // allocation (version, stream size, NULL stream, Z_SOLO's missing
    // allocator or free function).
    let version = |case: Case, v: Option<&[u8]>| match v {
        Some(v) => case.hex("version", cstr(v, v.len() + 1)).ptr("version", 0),
        None => case.null(),
    };
    for (name, with_bits) in [("inflateInit2_", true), ("inflateInit_", false)] {
        let mut b = Vec::new();
        let bits_arg = |case: Case, wb: i32| if with_bits { case.int(wb) } else { case };
        for (v, size) in [
            (None, 88),
            (Some(&b"2.0.0"[..]), 88),
            (Some(b""), 88),
            (Some(b"1.3.1"), 87),
            (Some(b"1.3.1"), 89),
            (Some(b"1.3.1"), 0),
            (Some(b"1.3.1"), -1),
        ] {
            let mut s = Stream::init(15, false);
            s.has_state = false;
            b.push(version(bits_arg(s.to_case(), 15), v).int(size));
        }
        b.push(version(bits_arg(Case::new().null(), 15), Some(b"1.3.1")).int(88));
        for (zalloc, zfree) in [(false, false), (false, true), (true, false)] {
            for wb in [15, -15, 31, 7] {
                let mut s = Stream::init(15, false);
                s.has_state = false;
                s.zalloc = zalloc;
                s.zfree = zfree;
                b.push(version(bits_arg(s.to_case(), wb), Some(b"1.3.1")).int(88));
            }
        }
        out.push(fixed(p, name, b));
    }

    // inflatePrime(strm, bits, value).
    let mut b: Vec<Case> = broken.iter().map(|s| s.to_case().int(3).int(5)).collect();
    for (held, bits, value) in [
        (0u32, 0i32, 5i32),
        (0, -1, 0),
        (12, -5, 7),
        (0, 1, 1),
        (0, 16, 0xffff),
        (0, 16, -1),
        (0, 17, 1),
        (16, 16, 0x1234),
        (17, 16, 1),
        (31, 1, 1),
        (24, 8, 0xab),
        (3, 5, i32::MIN),
        (0, i32::MIN, 0),
        (0, i32::MAX, 0),
    ] {
        let mut s = Stream::init(15, true);
        s.bits = held;
        s.hold = if held == 0 {
            0
        } else {
            0x5555_5555 & ((1u64 << held) - 1) as u32
        };
        b.push(s.to_case().int(bits).int(value));
    }
    out.push(fixed(p, "inflatePrime", b));
    out
}

/// Streams whose `inflateStateCheck` fails.
fn broken_streams() -> Vec<Stream> {
    let mut out = Vec::new();
    let mut s = Stream::init(15, true);
    s.zalloc = false;
    out.push(s);
    let mut s = Stream::init(15, true);
    s.zfree = false;
    out.push(s);
    let mut s = Stream::init(15, true);
    s.has_state = false;
    out.push(s);
    let mut s = Stream::init(15, true);
    s.state_strm_ok = false;
    out.push(s);
    let mut s = Stream::init(15, true);
    s.mode = HEAD - 1;
    out.push(s);
    let mut s = Stream::init(15, true);
    s.mode = SYNC + 1;
    out.push(s);
    out
}

fn inflate_plan(p: &str) -> ExportPlan {
    let mut b = Vec::new();
    for s in broken_streams() {
        b.push(s.input(b"x").output(16).to_case().int(0));
    }
    // next_out NULL; next_in NULL with input available.
    let mut s = Stream::init(15, true).input(b"x");
    s.out_len = 0;
    b.push(s.to_case().int(0));
    let mut s = Stream::init(15, true).output(16);
    s.avail_in = 5;
    b.push(s.to_case().int(0));
    b.push(Stream::init(15, true).output(16).to_case().int(4));

    // Whole streams, every kind and wrapper, Z_NO_FLUSH and Z_FINISH.
    for (name, raw, data) in raw_streams() {
        let room = data.len() + 64;
        let wrapped = [
            (15, zlib_wrap(&raw, &data, 7, None)),
            (-15, raw.clone()),
            (31, gzip_wrap(&raw, &data, &GzipHeader::default())),
        ];
        for (k, (wb, stream)) in wrapped.into_iter().enumerate() {
            let flush = if (k + name.len()) % 2 == 0 { 0 } else { 4 };
            b.push(
                Stream::init(wb, true)
                    .input(&stream)
                    .output(room)
                    .to_case()
                    .int(flush),
            );
        }
    }
    let (raw, data) = raw_named("dynamic");
    let zlib = zlib_wrap(&raw, &data, 7, None);
    let gzip = gzip_wrap(&raw, &data, &GzipHeader::default());
    // Auto-detecting wrapper, window size from the header, small windows.
    for (wb, stream) in [
        (47, &zlib),
        (47, &gzip),
        (0, &zlib),
        (15 + 16, &zlib),
        (14, &zlib),
        (8, &zlib),
    ] {
        b.push(
            Stream::init(wb, true)
                .input(stream)
                .output(data.len() + 8)
                .to_case()
                .int(0),
        );
    }
    let cinfo0 = special("zlib_cinfo0");
    for wb in [8, 9, 0] {
        b.push(
            Stream::init(wb, true)
                .input(&cinfo0)
                .output(256)
                .to_case()
                .int(4),
        );
    }
    // Truncated input and short output.
    for cut in [
        1usize,
        2,
        3,
        10,
        zlib.len() / 2,
        zlib.len() - 4,
        zlib.len() - 1,
    ] {
        b.push(
            Stream::init(15, true)
                .input(&zlib[..cut])
                .output(data.len() + 8)
                .to_case()
                .int(0),
        );
        b.push(
            Stream::init(15, true)
                .input(&zlib[..cut])
                .output(data.len() + 8)
                .to_case()
                .int(4),
        );
    }
    for room in [0usize, 1, 10, 257, 258, 999] {
        let mut s = Stream::init(15, true).input(&zlib).output(room);
        if room == 0 {
            s.out_prefix = 1;
        }
        b.push(s.to_case().int(0));
    }
    // Z_BLOCK and Z_TREES stop at block boundaries.
    let (mixed_raw, mixed_data) = raw_named("mixed");
    let mixed = zlib_wrap(&mixed_raw, &mixed_data, 7, None);
    for flush in [5, 6, 2, 1, 3] {
        b.push(
            Stream::init(15, true)
                .input(&mixed)
                .output(mixed_data.len() + 8)
                .to_case()
                .int(flush),
        );
    }
    // Dictionary, corrupt streams, gzip header variants.
    for name in [
        "zlib_dict",
        "zlib_bad_adler",
        "zlib_bad_fcheck",
        "zlib_bad_method",
        "zlib_bad_window",
        "zlib_bad_btype",
        "zlib_bad_stored",
        "zlib_bad_distance",
        "zlib_bad_counts",
        "zlib_bad_lenlens",
    ] {
        b.push(
            Stream::init(15, true)
                .input(&special(name))
                .output(1100)
                .to_case()
                .int(0),
        );
    }
    for name in [
        "gzip_full_header",
        "gzip_bad_hcrc",
        "gzip_bad_isize",
        "gzip_bad_flags",
    ] {
        b.push(
            Stream::init(31, true)
                .input(&special(name))
                .output(400)
                .to_case()
                .int(4),
        );
        let mut s = Stream::init(31, true).input(&special(name)).output(400);
        s.head = Some(GzHead {
            extra_max: 6,
            name_max: 32,
            comm_max: 4,
        });
        b.push(s.to_case().int(4));
    }
    // Validation off (inflateValidate(0) clears wrap bit 2).
    let mut s = Stream::init(15, true)
        .input(&special("zlib_bad_adler"))
        .output(1100);
    s.wrap &= !4;
    b.push(s.to_case().int(4));
    // Resuming at TYPE after the zlib header was read.
    let mut s = Stream::init(15, true)
        .input(&zlib[2..])
        .output(data.len() + 8);
    s.mode = TYPE;
    s.flags = 0;
    s.check = 1;
    s.adler = 1;
    b.push(s.to_case().int(4));
    // Already finished, and already failed.
    for mode in [DONE, BAD] {
        let mut s = Stream::init(15, true).input(b"abc").output(16);
        s.mode = mode;
        b.push(s.to_case().int(0));
    }
    export(p, "inflate", b, 24, |r| {
        let n = r.usize_range(0, 400);
        let data = if r.chance(1, 2) {
            text_sample(n)
        } else {
            binary_sample(n, r.next_u64())
        };
        let kind = r.pick(&[Kind::Stored, Kind::Fixed, Kind::Dynamic]);
        let raw = deflate(&[], &data, &[kind], 0);
        let (wb, stream) = match r.below(3) {
            0 => (15, zlib_wrap(&raw, &data, 7, None)),
            1 => (-15, raw),
            _ => (31, gzip_wrap(&raw, &data, &GzipHeader::default())),
        };
        let cut = if r.chance(1, 4) {
            r.usize_range(0, stream.len())
        } else {
            stream.len()
        };
        let room = if r.chance(1, 4) {
            r.usize_range(0, n + 8)
        } else {
            n + 8
        };
        let mut s = Stream::init(wb, true).input(&stream[..cut]).output(room);
        if room == 0 {
            s.out_prefix = 1;
        }
        s.to_case().int(r.pick(&[0, 2, 4, 5]))
    })
}

/// inflateEnd through inflateCodesUsed, in program.json order.
fn end_copy_plans(p: &str) -> Vec<ExportPlan> {
    let mut out = Vec::new();
    let broken = broken_streams();
    let mut b: Vec<Case> = broken.iter().map(|s| s.to_case()).collect();
    b.push(Case::new().null());
    out.push(fixed(p, "inflateEnd", b));

    // inflateGetDictionary(strm, dictionary, dictLength).
    let mut b: Vec<Case> = broken.iter().map(|s| s.to_case().null().null()).collect();
    let history = text_sample(WINDOW);
    for (whave, wnext, dict, len) in [
        (0u32, 0u32, true, true),
        (100, 100, true, true),
        (100, 100, false, true),
        (100, 100, true, false),
        (32768, 0, true, true),
        (32768, 5000, true, true),
        (32768, 32767, true, true),
        (300, 0, true, true),
    ] {
        let mut s = Stream::init(15, true);
        s.wsize = 32768;
        s.whave = whave;
        s.wnext = wnext;
        let mut window = vec![0u8; WINDOW];
        window[..whave as usize].copy_from_slice(&history[..whave as usize]);
        s.window = Some(window);
        let mut case = s.to_case();
        case = if dict {
            case.fill("dict", &[0xa5], WINDOW).ptr("dict", 0)
        } else {
            case.null()
        };
        case = if len {
            case.fill("dict_len", &[0xa5], 4).ptr("dict_len", 0)
        } else {
            case.null()
        };
        b.push(case);
    }
    out.push(fixed(p, "inflateGetDictionary", b));

    // inflateSetDictionary(strm, dictionary, dictLength): DICT mode with the
    // matching or a different identifier, or a raw stream in any mode.
    let dict = text_sample(300);
    let mut b: Vec<Case> = broken
        .iter()
        .map(|s| {
            s.to_case()
                .hex("dict", dict.clone())
                .ptr("dict", 0)
                .int(300u32)
        })
        .collect();
    for (mode, wrap, check, len, whave) in [
        (DICT, 5, adler32(1, &dict), 300u32, 0u32),
        (DICT, 5, adler32(1, &dict) ^ 1, 300, 0),
        (DICT, 5, adler32(1, &dict[..10]), 10, 0),
        (DICT, 5, 1, 0, 0),
        (HEAD, 5, 0, 300, 0),
        (TYPE, 5, 0, 300, 0),
        (HEAD, 0, 0, 300, 0),
        (TYPE, 0, 0, 300, 32000),
        (TYPE, 0, 0, 300, 32768),
        (TYPE, 0, 0, 0, 10),
    ] {
        let mut s = Stream::init(15, true);
        s.mode = mode;
        s.wrap = wrap;
        s.check = check;
        if whave != 0 {
            s.wsize = 32768;
            s.whave = whave;
            s.wnext = whave % 32768;
        }
        b.push(
            s.to_case()
                .hex("dict", dict.clone())
                .ptr("dict", 0)
                .int(len),
        );
    }
    out.push(fixed(p, "inflateSetDictionary", b));

    // inflateGetHeader(strm, head): wrap bit 1 (gzip) or refused.
    let mut b: Vec<Case> = broken
        .iter()
        .map(|s| s.to_case().fill("head", &[0xa5], GZ_HEADER).ptr("head", 0))
        .collect();
    for wb in [31, 47, 15, -15, 16 + 8] {
        b.push(
            Stream::init(wb, true)
                .to_case()
                .fill("head", &[0xa5], GZ_HEADER)
                .ptr("head", 0),
        );
    }
    out.push(fixed(p, "inflateGetHeader", b));

    // inflateSync: input with and without the 00 00 ff ff marker.
    let mut b: Vec<Case> = broken.iter().map(|s| s.to_case()).collect();
    for (input, bits, hold, mode, flags, have) in [
        (&b""[..], 0u32, 0u32, HEAD, -1i32, 0u32),
        (b"", 8, 0, LEN, 0, 0),
        (b"", 16, 0xffff_0000, LEN, 0, 0),
        (b"abc\0\0\xff\xffrest", 0, 0, LEN, 0, 0),
        (b"abc\0\0\xff\xffrest", 0, 0, HEAD, -1, 0),
        (b"\0\xff\xff", 0, 0, SYNC, 0, 1),
        (b"\xff", 0, 0, SYNC, 0, 3),
        (b"no marker here", 3, 5, LEN, 0, 0),
        (b"\0\0\0\xff\xff", 0, 0, LEN, 0, 0),
        (b"\0\0\xfe\xff", 0, 0, LEN, 0, 0),
    ] {
        let mut s = Stream::init(15, true).input(input);
        s.bits = bits;
        s.hold = hold;
        s.mode = mode;
        s.flags = flags;
        s.have = have;
        b.push(s.to_case());
    }
    out.push(fixed(p, "inflateSync", b));

    let mut b: Vec<Case> = broken.iter().map(|s| s.to_case()).collect();
    for (mode, bits) in [(STORED, 0u32), (STORED, 3), (TYPE, 0), (HEAD, 0), (LEN, 0)] {
        let mut s = Stream::init(15, true);
        s.mode = mode;
        s.bits = bits;
        b.push(s.to_case());
    }
    out.push(fixed(p, "inflateSyncPoint", b));

    // inflateCopy(dest, source): only refusals (a copy allocates). Built as
    // (source, dest), then reordered.
    let mut b: Vec<Case> = broken
        .iter()
        .map(|s| s.to_case().fill("dest", &[0xa5], Z_STREAM).ptr("dest", 0))
        .collect();
    b.push(Stream::init(15, true).to_case().null());
    b.push(
        Case::new()
            .null()
            .fill("dest", &[0xa5], Z_STREAM)
            .ptr("dest", 0),
    );
    let b: Vec<Case> = b
        .into_iter()
        .map(|mut c| {
            c.args.reverse();
            c
        })
        .collect();
    out.push(fixed(p, "inflateCopy", b));

    for name in ["inflateUndermine", "inflateValidate"] {
        let mut b: Vec<Case> = broken.iter().map(|s| s.to_case().int(1)).collect();
        for (wb, arg) in [
            (15, 0),
            (15, 1),
            (-15, 1),
            (31, 0),
            (47, 1),
            (15, -1),
            (15, i32::MIN),
        ] {
            b.push(Stream::init(wb, true).to_case().int(arg));
        }
        out.push(fixed(p, name, b));
    }

    // inflateMark: back, and the copy or match progress.
    let mut b: Vec<Case> = broken.iter().map(|s| s.to_case()).collect();
    for (mode, back, length, was) in [
        (HEAD, -1i32, 0u32, 0u32),
        (COPY, 0, 77, 0),
        (COPY, -1, 300, 0),
        (MATCH, 5, 3, 10),
        (MATCH, 7, 0, 258),
        (LEN, 12, 9, 9),
        (TYPE, 0, 0, 0),
    ] {
        let mut s = Stream::init(15, true);
        s.mode = mode;
        s.back = back;
        s.length = length;
        s.was = was;
        b.push(s.to_case());
    }
    out.push(fixed(p, "inflateMark", b));

    let mut b: Vec<Case> = broken.iter().map(|s| s.to_case()).collect();
    for next in [0usize, 1, 544, 852, 1443] {
        let mut s = Stream::init(15, true);
        s.next_codes = next;
        b.push(s.to_case());
    }
    out.push(fixed(p, "inflateCodesUsed", b));
    out
}

/// A state as `inflateBackInit_(windowBits, window)` leaves it.
fn back_state(window_bits: u32) -> Stream {
    let mut s = Stream::init(15, false);
    s.mode = 0;
    s.flags = 0;
    s.wrap = 0;
    s.back = 0;
    s.wbits = window_bits;
    s.wsize = 1 << window_bits;
    s.window = Some(vec![0; 1 << window_bits]);
    s.zalloc = false;
    s.zfree = false;
    s.adler = 0;
    s
}

/// inflateBackInit_, inflateBack, inflateBackEnd.
fn back_plans(p: &str) -> Vec<ExportPlan> {
    let mut out = Vec::new();
    // inflateBackInit_(strm, windowBits, window, version, stream_size):
    // only refusals (success allocates the state).
    let mut b = Vec::new();
    for (strm, wb, window, version, size, zalloc, zfree) in [
        (true, 15, true, Some(&b"1.3.1"[..]), 88, true, true),
        (true, 15, true, Some(b"2"), 88, true, true),
        (true, 15, true, None, 88, true, true),
        (true, 15, true, Some(b"1.3.1"), 80, true, true),
        (false, 15, true, Some(b"1.3.1"), 88, true, true),
        (true, 15, false, Some(b"1.3.1"), 88, true, true),
        (true, 7, true, Some(b"1.3.1"), 88, true, true),
        (true, 16, true, Some(b"1.3.1"), 88, true, true),
        (true, 15, true, Some(b"1.3.1"), 88, false, true),
        (true, 8, true, Some(b"1.3.1"), 88, false, false),
        (true, 12, true, Some(b"1.3.1"), 88, true, false),
    ] {
        // Refused unless something above is wrong; the first row is kept
        // valid except for the allocator, which Z_SOLO refuses.
        let (zalloc, zfree) = if (zalloc, zfree) == (true, true)
            && strm
            && window
            && version == Some(b"1.3.1")
            && size == 88
            && (8..=15).contains(&wb)
        {
            (false, true)
        } else {
            (zalloc, zfree)
        };
        let mut case = if strm {
            let mut s = Stream::init(15, false);
            s.has_state = false;
            s.zalloc = zalloc;
            s.zfree = zfree;
            s.to_case()
        } else {
            Case::new().null()
        };
        case = case.int(wb);
        case = if window {
            case.fill("bwindow", &[0], 1 << 15).ptr("bwindow", 0)
        } else {
            case.null()
        };
        case = match version {
            Some(v) => case.hex("version", cstr(v, v.len() + 1)).ptr("version", 0),
            None => case.null(),
        };
        b.push(case.int(size));
    }
    out.push(fixed(p, "inflateBackInit_", b));

    // inflateBack(strm, in, in_desc, out, out_desc): raw deflate from the
    // harness reader; out returns 0 (accepted) or 1 (refused).
    let back = |s: &Stream, stream: &[u8], out_ok: bool| -> Case {
        let case = s.to_case().hex(
            "src",
            if stream.is_empty() {
                vec![0]
            } else {
                stream.to_vec()
            },
        );
        case.callback("in", Callback::Reader("src".to_owned()))
            .cb("in")
            .ptr("src", 0)
            .callback("out", Callback::Record(Some(i64::from(!out_ok))))
            .cb("out")
            .null()
    };
    let mut b = Vec::new();
    b.push(
        Case::new()
            .null()
            .callback("in", Callback::Reader("src".to_owned()))
            .hex("src", vec![0])
            .cb("in")
            .null()
            .callback("out", Callback::Record(Some(0)))
            .cb("out")
            .null(),
    );
    let mut no_state = back_state(15);
    no_state.has_state = false;
    b.push(back(&no_state, b"\x03\x00", true));
    for (name, raw, _) in raw_streams() {
        for wb in [15u32, 9] {
            if wb == 9 && name.len() % 2 == 0 {
                continue;
            }
            b.push(back(&back_state(wb), &raw, true));
        }
    }
    let (raw, _) = raw_named("dynamic");
    b.push(back(&back_state(15), &raw, false));
    b.push(back(&back_state(8), &raw, false));
    for cut in [0usize, 1, 5, raw.len() / 2, raw.len() - 1] {
        b.push(back(&back_state(15), &raw[..cut], true));
    }
    for name in [
        "zlib_bad_btype",
        "zlib_bad_stored",
        "zlib_bad_distance",
        "zlib_bad_counts",
        "zlib_bad_lenlens",
    ] {
        let stream = special(name);
        b.push(back(&back_state(15), &stream[2..stream.len() - 4], true));
    }
    // Input already in next_in before the reader is asked.
    let mut s = back_state(15).input(&raw);
    s.avail_in = raw.len() as u32;
    b.push(back(&s, b"", true));
    out.push(export(p, "inflateBack", b, 16, |r| {
        let n = r.usize_range(0, 600);
        let data = if r.chance(1, 2) {
            text_sample(n)
        } else {
            binary_sample(n, r.next_u64())
        };
        let kind = r.pick(&[Kind::Stored, Kind::Fixed, Kind::Dynamic]);
        let raw = deflate(&[], &data, &[kind], 0);
        let wb = r.range(8, 15) as u32;
        back(&back_state(wb), &raw, r.chance(7, 8))
    }));

    // inflateBackEnd: only refusals (success frees the state).
    let mut b = vec![Case::new().null()];
    let mut s = back_state(15);
    s.has_state = false;
    b.push(s.to_case());
    let mut s = back_state(15);
    s.zfree = false;
    s.zalloc = true;
    b.push(s.to_case());
    out.push(fixed(p, "inflateBackEnd", b));
    out
}

fn table_case(kind: i32, lens: &[u16], bits: u32) -> Case {
    let lens_bytes: Vec<u8> = if lens.is_empty() {
        vec![0, 0]
    } else {
        lens.iter().flat_map(|l| l.to_le_bytes()).collect()
    };
    Case::new()
        .int(kind)
        .hex("lens", lens_bytes)
        .ptr("lens", 0)
        .int(lens.len() as u32)
        .fill("codes", &[0xa5], 852 * 4)
        .hex("table", vec![0u8; 8])
        .reloc("table", 0, "codes", 0)
        .ptr("table", 0)
        .hex("bits", le32(bits).to_vec())
        .ptr("bits", 0)
        .fill("work", &[0xa5], 2 * 320)
        .ptr("work", 0)
}

fn inflate_table_plan(p: &str) -> ExportPlan {
    // type: 0 CODES (19 symbols, lengths <= 7, root 7), 1 LENS (<= 288
    // symbols, root 9), 2 DISTS (<= 32 symbols, root 6); lengths <= 15.
    let mut b = Vec::new();
    let (lit, dist) = fixed_lengths();
    let lit: Vec<u16> = lit.iter().map(|&l| l as u16).collect();
    let fixed_dist = vec![5u16; 32];
    let _ = dist;
    b.push(table_case(1, &lit, 9));
    b.push(table_case(2, &fixed_dist, 5));
    b.push(table_case(1, &lit, 7));
    b.push(table_case(1, &lit, 10));
    b.push(table_case(2, &fixed_dist, 6));
    b.push(table_case(1, &[0; 30], 9));
    b.push(table_case(2, &[0; 30], 6));
    b.push(table_case(0, &[0; 19], 7));
    b.push(table_case(
        2,
        &{
            let mut l = vec![0u16; 30];
            l[3] = 1;
            l
        },
        6,
    ));
    b.push(table_case(
        1,
        &{
            let mut l = vec![0u16; 257];
            l[256] = 1;
            l
        },
        9,
    ));
    b.push(table_case(
        0,
        &{
            let mut l = vec![0u16; 19];
            l[0] = 1;
            l
        },
        7,
    ));
    b.push(table_case(1, &[1, 1, 1], 9));
    b.push(table_case(2, &[1, 2, 2, 2], 6));
    b.push(table_case(
        0,
        &[2, 2, 2, 3, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        7,
    ));
    let mut deep = vec![0u16; 286];
    for (i, l) in deep.iter_mut().enumerate().take(16) {
        *l = (i as u16 + 1).min(15);
    }
    deep[15] = 15;
    b.push(table_case(1, &deep, 9));
    b.push(table_case(1, &deep, 1));
    b.push(table_case(1, &deep, 15));
    let mut deep_dist = vec![0u16; 30];
    for (i, l) in deep_dist.iter_mut().enumerate().take(16) {
        *l = (i as u16 + 1).min(15);
    }
    deep_dist[15] = 15;
    b.push(table_case(2, &deep_dist, 6));
    b.push(table_case(2, &deep_dist, 7));
    for (name, raw, _) in raw_streams() {
        if !name.starts_with("dynamic") {
            continue;
        }
        let _ = raw;
        let data = text_sample(700 + name.len() * 50);
        let toks = lz77(&[], &data, 32768, true);
        let (l, d) = dynamic_lengths(&toks);
        let l: Vec<u16> = l.iter().map(|&x| x as u16).collect();
        let d: Vec<u16> = d.iter().map(|&x| x as u16).collect();
        b.push(table_case(1, &l, 9));
        b.push(table_case(2, &d, 6));
    }
    export(p, "inflate_table", b, DETERMINISTIC, |r| {
        let kind = r.below(3) as i32;
        let (n, limit, root) = match kind {
            0 => (19usize, 7u32, 7u32),
            1 => (r.usize_range(257, 286), 15, 9),
            _ => (r.usize_range(1, 30), 15, 6),
        };
        let freq: Vec<u32> = (0..n)
            .map(|_| {
                if r.chance(1, 3) {
                    0
                } else {
                    r.below(1000) as u32 + 1
                }
            })
            .collect();
        let mut lens: Vec<u16> = huffman_lengths(&freq, limit)
            .iter()
            .map(|&l| l as u16)
            .collect();
        if r.chance(1, 4) {
            let at = r.usize_range(0, n - 1);
            lens[at] = (r.below(u64::from(limit)) + 1) as u16;
        }
        table_case(kind, &lens, root)
    })
}

/// A state at mode LEN inside a fixed or dynamic block for
/// `inflate_fast`: tables in the state's codes[], `prefix` bytes of
/// output already written in the out block, `history` in the window.
fn fast_case(
    kind: Kind,
    history: &[u8],
    prefix: &[u8],
    body: &[u8],
    avail_out: usize,
    cut: usize,
) -> Case {
    let dict: Vec<u8> = history.iter().chain(prefix).copied().collect();
    let mut bits = Bits::default();
    let (tables, header_bits) = match kind {
        Kind::Dynamic => {
            let toks = lz77(&dict, body, 32768, true);
            let (l, d) = dynamic_lengths(&toks);
            let header = dynamic_header(&mut bits, true, &l, &d);
            write_tokens(&mut bits, &toks, &l, &d);
            let hl = l
                .iter()
                .rposition(|&x| x != 0)
                .map_or(257, |p| (p + 1).max(257));
            let hd = d.iter().rposition(|&x| x != 0).map_or(1, |p| p + 1);
            let l16: Vec<u16> = l[..hl].iter().map(|&x| x as u16).collect();
            let d16: Vec<u16> = d[..hd].iter().map(|&x| x as u16).collect();
            (tables_for(&l16, &d16), header)
        }
        _ => {
            bits.put(1, 1);
            bits.put(1, 2);
            let (l, _) = fixed_lengths();
            let l16: Vec<u16> = l.iter().map(|&x| x as u16).collect();
            let toks = lz77(&dict, body, 32768, true);
            let (fl, fd) = fixed_lengths();
            write_tokens(&mut bits, &toks, &fl, &fd);
            (tables_for(&l16, &[5u16; 32]), 3)
        }
    };
    let stream = bits.finish();
    let byte = header_bits / 8;
    let used = (header_bits % 8) as u32;
    // A 1 KiB window (windowBits 10) holds every history used here.
    let mut s = Stream::init(-10, true);
    s.mode = LEN;
    s.flags = 0;
    if used != 0 {
        s.hold = u32::from(stream[byte]) >> used;
        s.bits = 8 - used;
    }
    let start = if used != 0 { byte + 1 } else { byte };
    // inflate_fast needs avail_in >= 6; bytes after the block are padding.
    let mut rest = stream[start..].to_vec();
    rest.truncate(cut.max(6));
    if rest.len() < 6 {
        rest.resize(6, 0);
    }
    s = s.input(&rest).output(avail_out);
    s.out_prefix = prefix.len();
    s.tables = Some(tables);
    if !history.is_empty() {
        assert!(history.len() <= 1024, "history larger than the window");
        s.wsize = 1024;
        s.whave = history.len() as u32;
        s.wnext = (history.len() % 1024) as u32;
        let mut window = vec![0u8; 1024];
        window[..history.len()].copy_from_slice(history);
        s.window = Some(window);
    }
    let mut case = s.to_case();
    // The prefix is output already written: put it before next_out.
    for (name, block) in case.blocks.iter_mut() {
        if name == "out" {
            let mut bytes = vec![0xa5u8; block.len()];
            bytes[..prefix.len()].copy_from_slice(prefix);
            *block = Block::Hex(bytes);
        }
    }
    case.int((avail_out + prefix.len()) as u32)
}

/// Decoding tables (inflate_table of the lengths) for a state.
fn tables_for(lit: &[u16], dist: &[u16]) -> (Vec<Code>, Vec<Code>, u32, u32) {
    let (s1, lt, lb) = inflate_table(1, lit, 9);
    let (s2, dt, db) = inflate_table(2, dist, if dist.len() == 32 { 5 } else { 6 });
    assert!(s1 == 0 && s2 == 0, "tables for a valid code");
    (lt, dt, lb, db)
}

fn inflate_fast_plan(p: &str) -> ExportPlan {
    let text = text_sample(3000);
    let bin = binary_sample(800, 11);
    let mut b = Vec::new();
    for kind in [Kind::Fixed, Kind::Dynamic] {
        b.push(fast_case(kind, &[], &[], &text[..1000], 2000, 4000));
        b.push(fast_case(kind, &[], &[], &bin, 1000, 4000));
        b.push(fast_case(
            kind,
            &[],
            &text[..200],
            &text[200..900],
            1000,
            4000,
        ));
        b.push(fast_case(
            kind,
            &text[..1000],
            &[],
            &text[1000..1600],
            1000,
            4000,
        ));
        b.push(fast_case(
            kind,
            &text[..1000],
            &text[1000..1100],
            &text[1100..2000],
            1200,
            4000,
        ));
        b.push(fast_case(kind, &[], &[], &text[..1000], 258, 4000));
        b.push(fast_case(kind, &[], &[], &text[..1000], 300, 4000));
        b.push(fast_case(kind, &[], &[], &text[..1000], 2000, 6));
        b.push(fast_case(kind, &[], &[], &text[..1000], 2000, 20));
        b.push(fast_case(kind, &[], &[], &bin[..300], 2000, 4000));
    }
    // A back-reference past the start of the output and window.
    let mut bits = Bits::default();
    bits.put(1, 1);
    bits.put(1, 2);
    let (fl, fd) = fixed_lengths();
    write_tokens(
        &mut bits,
        &[Tok::Lit(b'q'), Tok::Match(10, 50), Tok::Lit(b'r')],
        &fl,
        &fd,
    );
    let stream = bits.finish();
    let mut s = Stream::init(-15, true);
    s.mode = LEN;
    s.hold = u32::from(stream[0]) >> 3;
    s.bits = 5;
    let mut input = stream[1..].to_vec();
    input.resize(input.len().max(8), 0);
    s = s.input(&input).output(300);
    let l16: Vec<u16> = fl.iter().map(|&x| x as u16).collect();
    s.tables = Some(tables_for(&l16, &[5u16; 32]));
    b.push(s.to_case().int(300u32));
    export(p, "inflate_fast", b, 16, |r| {
        let kind = if r.chance(1, 2) {
            Kind::Fixed
        } else {
            Kind::Dynamic
        };
        let h = if r.chance(1, 2) {
            r.usize_range(0, 800)
        } else {
            0
        };
        let pre = r.usize_range(0, 100);
        let body = r.usize_range(1, 1200);
        let data = if r.chance(1, 2) {
            text_sample(h + pre + body)
        } else {
            binary_sample(h + pre + body, r.next_u64())
        };
        let room = r.usize_range(258, 1500);
        let cut = r.usize_range(6, 3000);
        fast_case(
            kind,
            &data[..h],
            &data[h..h + pre],
            &data[h + pre..],
            room,
            cut,
        )
    })
}
