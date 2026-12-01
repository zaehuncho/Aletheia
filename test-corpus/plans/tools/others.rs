//! Plans for xxHash 0.8.3, SipHash, jsmn, inih r63, and rxi map and vec.
//! Streaming states (xxHash), maps (rxi map), and vectors (rxi vec) are
//! built by exact ports of the upstream update logic, so every state a
//! case passes is one the upstream API produces.

use super::*;

const NOTE: &str = "Upstream plan (corpus WP7). Cases follow the documented contract of each upstream function and are defined behaviour in C (test-corpus/plans/README.md).";

fn rand_len(r: &mut Rng, max: usize) -> usize {
    if r.chance(1, 8) {
        r.usize_range(0, 4095)
    } else {
        r.usize_range(0, max)
    }
}

/// Input bytes at `offset` inside a block (filler before, slack after).
fn input_block(case: Case, name: &str, bytes: &[u8], offset: usize) -> Case {
    let mut block = vec![0x5a; offset];
    block.extend_from_slice(bytes);
    block.extend_from_slice(&[0xc3; 8]);
    case.hex(name, block).ptr(name, offset)
}

fn data(len: usize, phase: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 31 + phase * 7) % 256) as u8)
        .collect()
}

// ---------------------------------------------------------------------------
// xxHash
// ---------------------------------------------------------------------------

const P32: [u32; 5] = [
    0x9E37_79B1,
    0x85EB_CA77,
    0xC2B2_AE3D,
    0x27D4_EB2F,
    0x1656_67B1,
];
const P64: [u64; 5] = [
    0x9E37_79B1_85EB_CA87,
    0xC2B2_AE3D_27D4_EB4F,
    0x1656_67B1_9E37_79F9,
    0x85EB_CA77_C2B2_AE63,
    0x27D4_EB2F_1656_67C5,
];

/// `XXH32_state_t` (48 bytes) after `XXH32_reset(seed)` and `XXH32_update`
/// of each chunk, following xxhash.h's update logic exactly.
struct State32 {
    total: u32,
    large: u32,
    acc: [u32; 4],
    buffer: [u8; 16],
    buffered: u32,
}

impl State32 {
    fn new(seed: u32) -> Self {
        Self {
            total: 0,
            large: 0,
            acc: [
                seed.wrapping_add(P32[0]).wrapping_add(P32[1]),
                seed.wrapping_add(P32[1]),
                seed,
                seed.wrapping_sub(P32[0]),
            ],
            buffer: [0; 16],
            buffered: 0,
        }
    }

    fn stripe(&mut self, bytes: &[u8]) {
        for lane in 0..4 {
            let v = u32::from_le_bytes([
                bytes[4 * lane],
                bytes[4 * lane + 1],
                bytes[4 * lane + 2],
                bytes[4 * lane + 3],
            ]);
            self.acc[lane] = self.acc[lane]
                .wrapping_add(v.wrapping_mul(P32[1]))
                .rotate_left(13)
                .wrapping_mul(P32[0]);
        }
    }

    fn update(&mut self, input: &[u8]) {
        let len = input.len();
        self.total = self.total.wrapping_add(len as u32);
        self.large |= u32::from(len >= 16) | u32::from(self.total >= 16);
        let buffered = self.buffered as usize;
        if len < 16 - buffered {
            self.buffer[buffered..buffered + len].copy_from_slice(input);
            self.buffered += len as u32;
            return;
        }
        let mut at = 0;
        if buffered != 0 {
            let take = 16 - buffered;
            self.buffer[buffered..].copy_from_slice(&input[..take]);
            at = take;
            let buffer = self.buffer;
            self.stripe(&buffer);
            self.buffered = 0;
        }
        if len - at >= 16 {
            while len - at >= 16 {
                self.stripe(&input[at..at + 16]);
                at += 16;
            }
        }
        if at < len {
            self.buffer[..len - at].copy_from_slice(&input[at..]);
            self.buffered = (len - at) as u32;
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = words32(&[self.total, self.large]);
        out.extend(words32(&self.acc));
        out.extend_from_slice(&self.buffer);
        out.extend(words32(&[self.buffered, 0]));
        out
    }
}

/// `XXH64_state_t` (88 bytes), as [`State32`].
struct State64 {
    total: u64,
    acc: [u64; 4],
    buffer: [u8; 32],
    buffered: u32,
}

impl State64 {
    fn new(seed: u64) -> Self {
        Self {
            total: 0,
            acc: [
                seed.wrapping_add(P64[0]).wrapping_add(P64[1]),
                seed.wrapping_add(P64[1]),
                seed,
                seed.wrapping_sub(P64[0]),
            ],
            buffer: [0; 32],
            buffered: 0,
        }
    }

    fn stripe(&mut self, bytes: &[u8]) {
        for lane in 0..4 {
            let mut word = [0u8; 8];
            word.copy_from_slice(&bytes[8 * lane..8 * lane + 8]);
            let v = u64::from_le_bytes(word);
            self.acc[lane] = self.acc[lane]
                .wrapping_add(v.wrapping_mul(P64[1]))
                .rotate_left(31)
                .wrapping_mul(P64[0]);
        }
    }

    fn update(&mut self, input: &[u8]) {
        let len = input.len();
        self.total = self.total.wrapping_add(len as u64);
        let buffered = self.buffered as usize;
        if len < 32 - buffered {
            self.buffer[buffered..buffered + len].copy_from_slice(input);
            self.buffered += len as u32;
            return;
        }
        let mut at = 0;
        if buffered != 0 {
            let take = 32 - buffered;
            self.buffer[buffered..].copy_from_slice(&input[..take]);
            at = take;
            let buffer = self.buffer;
            self.stripe(&buffer);
            self.buffered = 0;
        }
        while len - at >= 32 {
            self.stripe(&input[at..at + 32]);
            at += 32;
        }
        if at < len {
            self.buffer[..len - at].copy_from_slice(&input[at..]);
            self.buffered = (len - at) as u32;
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = le64(self.total).to_vec();
        for acc in self.acc {
            out.extend_from_slice(&le64(acc));
        }
        out.extend_from_slice(&self.buffer);
        out.extend(words32(&[self.buffered, 0]));
        out.extend_from_slice(&le64(0));
        out
    }
}

/// A state after reset and a random series of updates.
fn state32(r: &mut Rng) -> Vec<u8> {
    let mut s = State32::new(r.u32_mixed());
    for _ in 0..r.below(5) {
        let chunk = r.bytes_in(0, 40);
        s.update(&chunk);
    }
    s.bytes()
}

fn state64(r: &mut Rng) -> Vec<u8> {
    let mut s = State64::new(r.u64_mixed());
    for _ in 0..r.below(5) {
        let n = r.usize_range(0, 80);
        let chunk = r.bytes(n);
        s.update(&chunk);
    }
    s.bytes()
}

/// States with every interesting buffered size, from fixed histories.
fn fixed_states32() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (seed, chunks) in [
        (0u32, vec![]),
        (0, vec![0usize]),
        (1, vec![1]),
        (2, vec![15]),
        (3, vec![16]),
        (4, vec![17]),
        (5, vec![3, 13]),
        (6, vec![7, 7, 7]),
        (u32::MAX, vec![100]),
        (0x8000_0000, vec![31, 1]),
    ] {
        let mut s = State32::new(seed);
        for (k, n) in chunks.into_iter().enumerate() {
            s.update(&data(n, k));
        }
        out.push(s.bytes());
    }
    out
}

fn fixed_states64() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (seed, chunks) in [
        (0u64, vec![]),
        (0, vec![0usize]),
        (1, vec![1]),
        (2, vec![31]),
        (3, vec![32]),
        (4, vec![33]),
        (5, vec![5, 27]),
        (6, vec![9, 9, 9, 9]),
        (u64::MAX, vec![200]),
        (0x8000_0000_0000_0000, vec![63, 1]),
    ] {
        let mut s = State64::new(seed);
        for (k, n) in chunks.into_iter().enumerate() {
            s.update(&data(n, k));
        }
        out.push(s.bytes());
    }
    out
}

pub fn xxhash() -> ProgramPlan {
    const P: &str = "ord_xxhash";
    let mut exports = Vec::new();
    exports.push(fixed(P, "XXH_versionNumber", vec![Case::new()]));

    for (wide, name) in [(false, "XXH32"), (true, "XXH64")] {
        let mut b = vec![Case::new().null().int(0u64)];
        b[0] = if wide {
            b[0].clone().int(0u64)
        } else {
            b[0].clone().int(0u32)
        };
        for (i, &n) in LENGTHS.iter().enumerate() {
            let case = input_block(Case::new(), "input", &data(n, i), i % 8).int(n as u64);
            b.push(if wide {
                case.int(WIDE_EDGES[i % 14])
            } else {
                case.int(I32_EDGES[i])
            });
        }
        for n in [
            3usize, 4, 5, 12, 13, 14, 20, 24, 28, 31, 32, 33, 48, 96, 100,
        ] {
            let case = input_block(Case::new(), "input", &data(n, n), 0).int(n as u64);
            b.push(if wide { case.int(0u64) } else { case.int(0u32) });
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let n = rand_len(r, 120);
            let off = r.usize_range(0, 7);
            let bytes = r.bytes(n);
            let case = input_block(Case::new(), "input", &bytes, off).int(n as u64);
            if wide {
                case.int(r.u64_mixed())
            } else {
                case.int(r.u32_mixed())
            }
        }));

        let size = if wide { 88 } else { 48 };
        let states = if wide {
            fixed_states64()
        } else {
            fixed_states32()
        };
        let state = |r: &mut Rng| if wide { state64(r) } else { state32(r) };
        let pre = if wide { "XXH64" } else { "XXH32" };

        exports.push(fixed(
            P,
            &format!("{pre}_createState"),
            vec![Case::new(), Case::new()],
        ));
        // freeState only gets NULL: a state from createState does not
        // outlive its case, and a plan block is not a heap block.
        exports.push(fixed(
            P,
            &format!("{pre}_freeState"),
            vec![Case::new().null(), Case::new().null()],
        ));

        let b = states
            .iter()
            .map(|s| {
                Case::new()
                    .fill("dst", &[0xa5], size)
                    .hex("src", s.clone())
                    .ptr("dst", 0)
                    .ptr("src", 0)
            })
            .collect();
        exports.push(export(P, &format!("{pre}_copyState"), b, 8, |r| {
            let s = state(r);
            Case::new()
                .fill("dst", &[0xa5], size)
                .hex("src", s)
                .ptr("dst", 0)
                .ptr("src", 0)
        }));

        let mut b = Vec::new();
        for i in 0..14 {
            let case = Case::new()
                .fill("state", &[0xa5, 0x5a], size)
                .ptr("state", 0);
            b.push(if wide {
                case.int(WIDE_EDGES[i])
            } else {
                case.int(I32_EDGES[i])
            });
        }
        exports.push(export(P, &format!("{pre}_reset"), b, 8, |r| {
            let case = Case::new().hex("state", r.bytes(size)).ptr("state", 0);
            if wide {
                case.int(r.u64_mixed())
            } else {
                case.int(r.u32_mixed())
            }
        }));

        let mut b = Vec::new();
        for (k, s) in states.iter().enumerate() {
            for n in [0usize, 1, 15, 16, 17, 31, 32, 33, 64] {
                let case = Case::new().hex("state", s.clone()).ptr("state", 0);
                b.push(input_block(case, "input", &data(n, k), k % 4).int(n as u64));
            }
            b.push(
                Case::new()
                    .hex("state", s.clone())
                    .ptr("state", 0)
                    .null()
                    .int(0u64),
            );
        }
        exports.push(export(P, &format!("{pre}_update"), b, DETERMINISTIC, |r| {
            let s = state(r);
            let n = r.usize_range(0, 100);
            let bytes = r.bytes(n);
            let case = Case::new().hex("state", s).ptr("state", 0);
            input_block(case, "input", &bytes, r.usize_range(0, 7)).int(n as u64)
        }));

        let b = states
            .iter()
            .map(|s| Case::new().hex("state", s.clone()).ptr("state", 0))
            .collect();
        exports.push(export(P, &format!("{pre}_digest"), b, DETERMINISTIC, |r| {
            Case::new().hex("state", state(r)).ptr("state", 0)
        }));

        let canonical = if wide { 8 } else { 4 };
        let mut b = Vec::new();
        for i in 0..14 {
            let case = Case::new().fill("dst", &[0xa5], canonical).ptr("dst", 0);
            b.push(if wide {
                case.int(WIDE_EDGES[i])
            } else {
                case.int(I32_EDGES[i])
            });
        }
        exports.push(export(P, &format!("{pre}_canonicalFromHash"), b, 8, |r| {
            let case = Case::new().fill("dst", &[0xa5], canonical).ptr("dst", 0);
            if wide {
                case.int(r.next_u64())
            } else {
                case.int(r.next_u32())
            }
        }));
    }

    // Export order of program.json.
    let order = [
        "XXH_versionNumber",
        "XXH32",
        "XXH32_createState",
        "XXH32_freeState",
        "XXH32_copyState",
        "XXH32_reset",
        "XXH32_update",
        "XXH32_digest",
        "XXH32_canonicalFromHash",
        "XXH64",
        "XXH64_createState",
        "XXH64_freeState",
        "XXH64_copyState",
        "XXH64_reset",
        "XXH64_update",
        "XXH64_digest",
        "XXH64_canonicalFromHash",
    ];
    exports.sort_by_key(|e| {
        order
            .iter()
            .position(|n| *n == e.name)
            .unwrap_or(usize::MAX)
    });

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE} Streaming states come from an exact port of XXH32/XXH64 reset and update, so update, digest, and copyState only see API-reachable states; a NULL input is only passed with length 0. freeState only gets NULL; createState allocates through the interposed heap."
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// SipHash
// ---------------------------------------------------------------------------

pub fn siphash() -> ProgramPlan {
    const P: &str = "ord_siphash";
    let mut exports = Vec::new();
    for (name, key_len, outs) in [("siphash", 16usize, [8u64, 16]), ("halfsiphash", 8, [4, 8])] {
        let key: Vec<u8> = (0..key_len as u8).collect();
        let mut b = Vec::new();
        for n in 0..=64usize {
            let outlen = outs[n % 2];
            let case =
                input_block(Case::new(), "in", &(0..n as u8).collect::<Vec<u8>>(), 0).int(n as u64);
            let case = case.hex("k", key.clone()).ptr("k", 0);
            b.push(case.fill("out", &[0xa5], 16).ptr("out", 0).int(outlen));
        }
        for (n, off) in [(4095usize, 0usize), (100, 1), (100, 3), (100, 7), (63, 5)] {
            for outlen in outs {
                let case = input_block(Case::new(), "in", &data(n, off), off).int(n as u64);
                let case = case.hex("k", key.clone()).ptr("k", 0);
                b.push(case.fill("out", &[0xa5], 16).ptr("out", 0).int(outlen));
            }
        }
        for k in [vec![0u8; key_len], vec![0xff; key_len]] {
            for outlen in outs {
                let case = input_block(Case::new(), "in", b"abcdefghijklmnopq", 0).int(17u64);
                b.push(
                    case.hex("k", k.clone())
                        .ptr("k", 0)
                        .fill("out", &[0xa5], 16)
                        .ptr("out", 0)
                        .int(outlen),
                );
            }
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let n = rand_len(r, 100);
            let bytes = r.bytes(n);
            let case = input_block(Case::new(), "in", &bytes, r.usize_range(0, 7)).int(n as u64);
            let k = r.bytes(key_len);
            let outlen = r.pick(&outs);
            case.hex("k", k)
                .ptr("k", 0)
                .fill("out", &[0xa5], 16)
                .ptr("out", 0)
                .int(outlen)
        }));
    }
    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE} outlen is always one of the two values each function documents (8 or 16 for siphash, 4 or 8 for halfsiphash); the key block has the documented 16 or 8 bytes and out has room for 16."
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// jsmn
// ---------------------------------------------------------------------------

fn fresh_parser() -> Vec<u8> {
    let mut p = words32(&[0, 0]);
    p.extend_from_slice(&(-1i32).to_le_bytes());
    p
}

pub fn jsmn() -> ProgramPlan {
    const P: &str = "ord_jsmn";
    let mut exports = Vec::new();
    let samples: [&[u8]; 34] = [
        b"",
        b"{}",
        b"[]",
        b"{\"a\":1}",
        b"{\"a\": [1, 2, {\"b\": null}], \"c\": \"d\"}",
        b"[1,2,3,4,5,6,7,8,9,10]",
        b"\"just a string\"",
        b"true",
        b"-12.5e3",
        b"{\"esc\": \"\\\"\\\\\\/\\b\\f\\n\\r\\t\"}",
        b"{\"u\": \"\\u00e9\\uABCD\"}",
        b"{\"bad\": \"\\u00g0\"}",
        b"{\"bad\": \"\\x\"}",
        b"{\"open\": [1, 2",
        b"{\"unterminated",
        b"[1, 2]]",
        b"{]",
        b"[}",
        b"}",
        b"{\"a\" 1}",
        b"{\"k\": tru\x01e}",
        b"[\x7f]",
        b"[\"\xc3\xa9\"]",
        b"[1,\n\t2 ,\r 3]",
        b"{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":[[[[[]]]]]}}}}}",
        b"[1,,2]",
        b"{\"a\":1,}",
        b"nul\0l",
        b"{\"a\":1}{\"b\":2}",
        b"[\"a\", \"b\", \"c\", \"d\", \"e\", \"f\", \"g\", \"h\", \"i\", \"j\"]",
        b"k:v",
        b"\"\\",
        b"[\"\\u12",
        b"   ",
    ];
    let mut b = Vec::new();
    for (i, s) in samples.iter().enumerate() {
        for &num in &[0u32, 1, 3, 64] {
            let case = Case::new().hex("parser", fresh_parser()).ptr("parser", 0);
            let case = case
                .hex("js", pad(s, s.len() + 4))
                .ptr("js", 0)
                .int(s.len() as u64);
            let case = if num == 64 && i % 3 == 0 {
                case.null().int(num)
            } else {
                case.fill("tokens", &[0xa5], 16 * num.max(1) as usize)
                    .ptr("tokens", 0)
                    .int(num)
            };
            b.push(case);
        }
    }
    // len shorter than the text, and len past a NUL.
    for (s, len) in [
        (&b"{\"a\":1}"[..], 4u64),
        (b"[1,2]", 3),
        (b"[1]\0[2]", 7),
        (b"[1]\0[2]", 3),
    ] {
        let case = Case::new().hex("parser", fresh_parser()).ptr("parser", 0);
        let case = case.hex("js", pad(s, s.len() + 4)).ptr("js", 0).int(len);
        b.push(
            case.fill("tokens", &[0xa5], 16 * 16)
                .ptr("tokens", 0)
                .int(16u32),
        );
    }
    exports.push(export(P, "jsmn_parse", b, DETERMINISTIC, |r| {
        let mut text = Vec::new();
        random_json(r, &mut text, 0);
        if r.chance(1, 6) {
            let cut = r.usize_range(0, text.len());
            text.truncate(cut);
        }
        let num = r.range(0, 48) as u32;
        let case = Case::new().hex("parser", fresh_parser()).ptr("parser", 0);
        let case = case
            .hex("js", pad(&text, text.len() + 1))
            .ptr("js", 0)
            .int(text.len() as u64);
        if r.chance(1, 5) {
            case.null().int(num)
        } else {
            case.fill("tokens", &[0xa5], 16 * num.max(1) as usize)
                .ptr("tokens", 0)
                .int(num)
        }
    }));

    let b = vec![
        Case::new().fill("parser", &[0xa5], 12).ptr("parser", 0),
        Case::new().hex("parser", vec![0u8; 12]).ptr("parser", 0),
        Case::new().fill("parser", &[0xff], 12).ptr("parser", 0),
    ];
    exports.push(fixed(P, "jsmn_init", b));

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE} jsmn_parse always gets a freshly initialized parser (pos 0, toknext 0, toksuper -1), a text block at least len bytes long, and either NULL tokens or a token array of num_tokens 16-byte jsmntok_t."
        ),
        exports,
    }
}

fn random_json(r: &mut Rng, out: &mut Vec<u8>, depth: u32) {
    match r.below(if depth > 3 { 3 } else { 6 }) {
        0 => out.extend_from_slice(r.pick(&[&b"true"[..], b"false", b"null", b"-1", b"3.25"])),
        1 => {
            out.push(b'"');
            let len = r.usize_range(0, 6);
            out.extend(r.text(b"abc \\\"\x80", len));
            out.push(b'"');
        }
        2 => out.extend_from_slice(r.below(1000).to_string().as_bytes()),
        3 => {
            out.push(b'[');
            for i in 0..r.below(4) {
                if i != 0 {
                    out.push(b',');
                }
                random_json(r, out, depth + 1);
            }
            out.push(b']');
        }
        _ => {
            out.push(b'{');
            for i in 0..r.below(4) {
                if i != 0 {
                    out.push(b',');
                }
                out.extend_from_slice(b"\"k\":");
                random_json(r, out, depth + 1);
            }
            out.push(b'}');
        }
    }
}

// ---------------------------------------------------------------------------
// inih
// ---------------------------------------------------------------------------

pub fn inih() -> ProgramPlan {
    const P: &str = "ord_inih";
    let mut long_line = b"key = ".to_vec();
    long_line.extend(std::iter::repeat_n(b'v', 250));
    long_line.extend_from_slice(b"\nnext = 1\n");
    let mut long_section = b"[".to_vec();
    long_section.extend(std::iter::repeat_n(b's', 60));
    long_section.extend_from_slice(b"]\nk=v\n");
    let mut long_name = std::iter::repeat_n(b'n', 60).collect::<Vec<u8>>();
    long_name.extend_from_slice(b"=v\n");
    let exact: Vec<u8> = std::iter::repeat_n(b'x', 197).chain(*b"=\n").collect();
    let samples: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"a=1".to_vec(),
        b"[s]\na=1\nb = 2\n".to_vec(),
        b"; comment\n# comment\n[sec]\nk: v\n".to_vec(),
        b"name = value ; inline comment\nother=x;not comment\n".to_vec(),
        b"[unterminated\nx=1\n".to_vec(),
        b"novalue\nk=v\n".to_vec(),
        b"\xef\xbb\xbfbom=1\n".to_vec(),
        b"multi = one\n  two\n  three\nnext=4\n".to_vec(),
        b"a=1\r\nb=2\r\n".to_vec(),
        long_line,
        long_section,
        long_name,
        exact,
        b"=value\n".to_vec(),
        b"[]\nk=v\n".to_vec(),
        b"  [ spaced ]  \n  key  =  val  \n".to_vec(),
        b"[a]\nx=1\n[b]\nx=2\n[a]\nx=3\n".to_vec(),
        b"\n\n\n".to_vec(),
        b"k=\xe9\xff\n".to_vec(),
        b"[s] ; comment\nk=v\n".to_vec(),
        b"  indented=1\n".to_vec(),
    ];
    let handler = |case: Case, returns: i64| {
        case.callback("handler", Callback::Record(Some(returns)))
            .cb("handler")
    };
    let user = |case: Case, k: usize| {
        if k.is_multiple_of(2) {
            case.null()
        } else {
            case.fill("user", &[0], 16).ptr("user", 0)
        }
    };

    let mut exports = Vec::new();
    for name in [
        "ini_parse_stream",
        "ini_parse_string",
        "ini_parse_string_length",
    ] {
        let make = |text: &[u8], len: Option<usize>, returns: i64, k: usize| -> Case {
            let block = cstr_any(text);
            let case = match name {
                "ini_parse_stream" => Case::new()
                    .hex("ini", block)
                    .callback("reader", Callback::Reader("ini".to_owned()))
                    .cb("reader")
                    .ptr("ini", 0),
                "ini_parse_string" => Case::new().hex("ini", block).ptr("ini", 0),
                _ => Case::new()
                    .hex("ini", block)
                    .ptr("ini", 0)
                    .int(len.unwrap_or(text.len()) as u64),
            };
            user(handler(case, returns), k)
        };
        let mut b = Vec::new();
        for (k, text) in samples.iter().enumerate() {
            b.push(make(text, None, 1, k));
            if k % 4 == 1 {
                b.push(make(text, None, 0, k + 1));
            }
        }
        if name == "ini_parse_string_length" {
            b.push(make(b"a=1\0b=2\n", Some(8), 1, 0));
            b.push(make(b"a=1\nb=2\n", Some(5), 1, 1));
            b.push(make(b"a=1\nb=2\n", Some(0), 1, 0));
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let mut text = Vec::new();
            for _ in 0..r.below(8) {
                match r.below(6) {
                    0 => text.extend_from_slice(b"[sec]\n"),
                    1 => text.extend_from_slice(b"; note\n"),
                    2 => text.extend_from_slice(b"  continued\n"),
                    3 => text.extend_from_slice(b"\n"),
                    _ => {
                        let len = r.usize_range(1, 8);
                        text.extend(r.text(b"abc", len));
                        text.extend_from_slice(r.pick(&[&b"="[..], b" = ", b":", b""]));
                        let len = r.usize_range(0, 8);
                        text.extend(r.text(b"xyz ;", len));
                        text.push(b'\n');
                    }
                }
            }
            let returns = if r.chance(1, 4) { 0 } else { 1 };
            let k = r.usize_range(0, 1);
            make(&text, None, returns, k)
        }));
    }

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE} Texts are NUL-terminated (ini_parse_string_length's length never passes the block). The handler is a record callback returning the case's value (1 success, 0 error), user is NULL or a 16-byte block. ini_parse_stream's reader is the harness reader over the text block with fgets semantics (at most num - 1 bytes, stopping after a newline, NUL-terminated, NULL at the end); its stream argument is the same block."
        ),
        exports,
    }
}

/// `text` (which may contain NULs) followed by a terminator.
fn cstr_any(text: &[u8]) -> Vec<u8> {
    let mut out = text.to_vec();
    out.push(0);
    out
}

// ---------------------------------------------------------------------------
// rxi map
// ---------------------------------------------------------------------------

fn map_hash(key: &[u8]) -> u32 {
    let mut hash: u32 = 5381;
    for &c in key {
        // `*str++` is a plain char: sign-extended, then converted.
        hash = (hash << 5).wrapping_add(hash) ^ (c as i8 as i32 as u32);
    }
    hash
}

/// A map as rxi's map_set_ and map_remove_ leave it.
#[derive(Default, Clone)]
struct Map {
    keys: Vec<Vec<u8>>,
    values: Vec<i32>,
    buckets: Vec<Vec<usize>>,
    live: Vec<bool>,
}

impl Map {
    fn nnodes(&self) -> usize {
        self.live.iter().filter(|l| **l).count()
    }

    fn find(&self, key: &[u8]) -> Option<usize> {
        if self.buckets.is_empty() {
            return None;
        }
        let b = map_hash(key) as usize & (self.buckets.len() - 1);
        self.buckets[b]
            .iter()
            .copied()
            .find(|&n| self.keys[n] == key)
    }

    fn set(&mut self, key: &[u8], value: i32) {
        if let Some(n) = self.find(key) {
            self.values[n] = value;
            return;
        }
        let node = self.keys.len();
        self.keys.push(key.to_vec());
        self.values.push(value);
        self.live.push(false);
        let count = self.nnodes();
        if count >= self.buckets.len() {
            let n = if self.buckets.is_empty() {
                1
            } else {
                self.buckets.len() * 2
            };
            // map_resize: chain every node (last bucket first, each chain
            // reversed onto the list), then add them back at bucket heads.
            let mut nodes: Vec<usize> = Vec::new();
            for bucket in self.buckets.iter().rev() {
                for &n in bucket {
                    nodes.insert(0, n);
                }
            }
            self.buckets = vec![Vec::new(); n];
            for &n in &nodes {
                let b = map_hash(&self.keys[n]) as usize & (self.buckets.len() - 1);
                self.buckets[b].insert(0, n);
            }
        }
        let b = map_hash(key) as usize & (self.buckets.len() - 1);
        self.buckets[b].insert(0, node);
        self.live[node] = true;
    }

    fn remove(&mut self, key: &[u8]) {
        if let Some(n) = self.find(key) {
            for bucket in &mut self.buckets {
                bucket.retain(|&m| m != n);
            }
            self.live[n] = false;
        }
    }

    /// Blocks "map" (16-byte map_base_t), "buckets", and "nodes" (each
    /// live node: hash, value pointer, next, key, padding, 4-byte value).
    fn to_case(&self, case: Case) -> Case {
        let mut offsets = vec![0usize; self.keys.len()];
        let mut nodes = Vec::new();
        for (n, key) in self.keys.iter().enumerate() {
            if !self.live[n] {
                continue;
            }
            offsets[n] = nodes.len();
            let ksize = key.len() + 1;
            let voffset = ksize.div_ceil(8) * 8;
            nodes.extend_from_slice(&le32(map_hash(key)));
            nodes.extend_from_slice(&[0; 4 + 8 + 8]);
            nodes.extend_from_slice(key);
            nodes.push(0);
            nodes.resize(offsets[n] + 24 + voffset, 0);
            nodes.extend_from_slice(&self.values[n].to_le_bytes());
            nodes.resize(nodes.len().div_ceil(8) * 8, 0);
        }
        if nodes.is_empty() {
            nodes.resize(8, 0);
        }
        let mut map = vec![0u8; 8];
        map.extend(words32(&[self.buckets.len() as u32, self.nnodes() as u32]));
        let mut case = case.hex("map", map);
        if self.buckets.is_empty() {
            return case;
        }
        case = case
            .hex("buckets", vec![0u8; 8 * self.buckets.len()])
            .hex("nodes", nodes);
        case = case.reloc("map", 0, "buckets", 0);
        for (b, chain) in self.buckets.iter().enumerate() {
            if let Some(&head) = chain.first() {
                case = case.reloc("buckets", 8 * b, "nodes", offsets[head]);
            }
            for pair in chain.windows(2) {
                case = case.reloc("nodes", offsets[pair[0]] + 16, "nodes", offsets[pair[1]]);
            }
        }
        for (n, key) in self.keys.iter().enumerate() {
            if self.live[n] {
                let voffset = (key.len() + 1).div_ceil(8) * 8;
                case = case.reloc("nodes", offsets[n] + 8, "nodes", offsets[n] + 24 + voffset);
            }
        }
        case
    }

    /// The iterator state after `steps` map_next_ calls from map_iter_.
    fn iter_after(&self, steps: usize) -> (u32, Option<usize>) {
        let (mut bucket, mut node): (u32, Option<(usize, usize)>) = (u32::MAX, None);
        for _ in 0..steps {
            if let Some((b, i)) = node
                && i + 1 < self.buckets[b].len()
            {
                node = Some((b, i + 1));
                continue;
            }
            loop {
                bucket = bucket.wrapping_add(1);
                if bucket as usize >= self.buckets.len() {
                    return (bucket, None);
                }
                if !self.buckets[bucket as usize].is_empty() {
                    node = Some((bucket as usize, 0));
                    break;
                }
            }
        }
        (bucket, node.map(|(b, i)| self.buckets[b][i]))
    }

    fn node_offset(&self, node: usize) -> usize {
        let mut at = 0;
        for n in 0..node {
            if self.live[n] {
                let voffset = (self.keys[n].len() + 1).div_ceil(8) * 8;
                at += (24 + voffset + 4).div_ceil(8) * 8;
            }
        }
        at
    }
}

fn key_text(i: usize) -> Vec<u8> {
    let names: [&[u8]; 8] = [
        b"alpha",
        b"beta",
        b"gamma",
        b"",
        b"\xe9t\xe9",
        b"k",
        b"a longer key name",
        b"z9",
    ];
    let mut k = names[i % names.len()].to_vec();
    if i >= names.len() {
        k.extend_from_slice((i / names.len()).to_string().as_bytes());
    }
    k
}

fn build_map(n: usize, removed: &[usize]) -> Map {
    let mut map = Map::default();
    for i in 0..n {
        map.set(&key_text(i), i as i32 * 10 - 7);
    }
    for &i in removed {
        map.remove(&key_text(i));
    }
    map
}

fn probe(case: Case, key: &[u8]) -> Case {
    case.hex("key", cstr_any(key)).ptr("key", 0)
}

pub fn rxi_map() -> ProgramPlan {
    const P: &str = "ord_rxi_map";
    let mut exports = Vec::new();
    let maps: Vec<Map> = vec![
        Map::default(),
        build_map(1, &[]),
        build_map(2, &[]),
        build_map(3, &[]),
        build_map(5, &[]),
        build_map(9, &[]),
        build_map(16, &[]),
        build_map(12, &[0, 5, 7]),
        build_map(30, &[]),
    ];

    // map_deinit_: only the empty map (deinit frees nodes and buckets,
    // which are heap blocks only when the API allocated them).
    exports.push(fixed(
        P,
        "map_deinit_",
        vec![
            Map::default().to_case(Case::new()).ptr("map", 0),
            Map::default().to_case(Case::new()).ptr("map", 0),
        ],
    ));

    let mut b = Vec::new();
    for map in &maps {
        for i in [0usize, 1, 2, 4, 7, 15, 31, 40] {
            b.push(probe(map.to_case(Case::new()).ptr("map", 0), &key_text(i)));
        }
    }
    exports.push(export(P, "map_get_", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 24);
        let map = build_map(n, &[]);
        probe(
            map.to_case(Case::new()).ptr("map", 0),
            &key_text(r.usize_range(0, 30)),
        )
    }));

    // map_set_: existing keys (value replaced in place), new keys while
    // nnodes < nbuckets (node from the heap, no resize), and the empty map
    // (whose first resize reallocates a NULL bucket array).
    let value = |case: Case, v: i32| {
        case.hex("value", v.to_le_bytes().to_vec())
            .ptr("value", 0)
            .int(4)
    };
    let mut b = Vec::new();
    for map in &maps {
        for i in [0usize, 1, 2, 4, 7, 15, 31, 40] {
            let key = key_text(i);
            let present = map.find(&key).is_some();
            if !present && !map.buckets.is_empty() && map.nnodes() >= map.buckets.len() {
                continue;
            }
            b.push(value(
                probe(map.to_case(Case::new()).ptr("map", 0), &key),
                i as i32,
            ));
        }
    }
    exports.push(export(P, "map_set_", b, DETERMINISTIC, |r| {
        loop {
            let n = r.usize_range(0, 20);
            let map = build_map(n, &[]);
            let key = key_text(r.usize_range(0, 25));
            if map.find(&key).is_none()
                && !map.buckets.is_empty()
                && map.nnodes() >= map.buckets.len()
            {
                continue;
            }
            let v = r.i32_mixed();
            break value(probe(map.to_case(Case::new()).ptr("map", 0), &key), v);
        }
    }));

    // map_remove_: absent keys only (a present node would be freed).
    let mut b = Vec::new();
    for map in &maps {
        for i in [0usize, 3, 9, 33, 40, 100] {
            let key = key_text(i);
            if map.find(&key).is_none() {
                b.push(probe(map.to_case(Case::new()).ptr("map", 0), &key));
            }
        }
    }
    exports.push(export(P, "map_remove_", b, DETERMINISTIC, |r| {
        let map = build_map(r.usize_range(0, 20), &[]);
        let key = key_text(r.usize_range(25, 60));
        probe(map.to_case(Case::new()).ptr("map", 0), &key)
    }));

    exports.push(fixed(P, "map_iter_", vec![Case::new(), Case::new()]));

    let mut b = Vec::new();
    for map in &maps {
        for steps in [0usize, 1, 2, 3, 8, 40] {
            let (bucket, node) = map.iter_after(steps);
            let case = map.to_case(Case::new()).ptr("map", 0);
            let mut iter = le32(bucket).to_vec();
            iter.extend_from_slice(&[0u8; 12]);
            let case = case.hex("iter", iter).ptr("iter", 0);
            b.push(match node {
                Some(n) => case.reloc("iter", 8, "nodes", map.node_offset(n)),
                None => case,
            });
        }
    }
    exports.push(export(P, "map_next_", b, DETERMINISTIC, |r| {
        let map = build_map(r.usize_range(0, 20), &[]);
        let (bucket, node) = map.iter_after(r.usize_range(0, 22));
        let case = map.to_case(Case::new()).ptr("map", 0);
        let mut iter = le32(bucket).to_vec();
        iter.extend_from_slice(&[0u8; 12]);
        let case = case.hex("iter", iter).ptr("iter", 0);
        match node {
            Some(n) => case.reloc("iter", 8, "nodes", map.node_offset(n)),
            None => case,
        }
    }));

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE} Maps are built by an exact port of map_set_ and map_remove_ (bucket order, resizes, node layout: hash, value pointer, next, key, 8-byte aligned value), with 4-byte int values. Calls that would realloc or free a block the plan supplies are left out: map_set_ adds a new key only while nnodes < nbuckets or to the empty map, map_remove_ only gets absent keys, map_deinit_ only the empty map. map_next_ gets iterator states that map_iter_ and map_next_ produce."
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// rxi vec
// ---------------------------------------------------------------------------

/// Block "v" (vec_t: data, length, capacity) with data pointing at block
/// "data" of `capacity * memsz` bytes, or NULL when `capacity` is 0 and
/// `null_data`. The case's first three arguments point into "v".
fn vec_case(length: i32, capacity: i32, memsz: i32, null_data: bool) -> Case {
    let mut v = vec![0u8; 8];
    v.extend_from_slice(&length.to_le_bytes());
    v.extend_from_slice(&capacity.to_le_bytes());
    let mut case = Case::new().hex("v", v);
    if !null_data {
        let bytes = (capacity * memsz).max(1) as usize;
        let body: Vec<u8> = (0..bytes).map(|i| (i * 13 % 256) as u8).collect();
        case = case.hex("data", body).reloc("v", 0, "data", 0);
    }
    case.ptr("v", 0).ptr("v", 8).ptr("v", 12).int(memsz)
}

pub fn rxi_vec() -> ProgramPlan {
    const P: &str = "ord_rxi_vec";
    let mut exports = Vec::new();
    let sizes = [1, 4, 8, 12, 100];

    // vec_expand_: no realloc of plan blocks: either the empty vector
    // (realloc of NULL) or room left (length < capacity).
    let mut b = Vec::new();
    for &m in &sizes {
        b.push(vec_case(0, 0, m, true));
        b.push(vec_case(0, 1, m, false));
        b.push(vec_case(3, 4, m, false));
        b.push(vec_case(7, 16, m, false));
    }
    exports.push(export(P, "vec_expand_", b, 16, |r| {
        let m = r.pick(&sizes);
        let cap = r.range(1, 20) as i32;
        vec_case(r.range(0, i64::from(cap) - 1) as i32, cap, m, false)
    }));

    for (name, po2) in [("vec_reserve_", false), ("vec_reserve_po2_", true)] {
        let mut b = Vec::new();
        for &m in &sizes {
            for n in [-1, 0, 1, 3, 5, 17, 100] {
                let need = if po2 && n > 0 {
                    (n as u32).next_power_of_two() as i32
                } else {
                    n
                };
                b.push(vec_case(0, 0, m, true).int(n));
                if need <= 8 {
                    b.push(vec_case(2, 8, m, false).int(n));
                }
            }
        }
        b.push(vec_case(0, 0, 1, true).int(i32::MIN));
        b.push(vec_case(5, 8, 4, false).int(i32::MIN));
        exports.push(export(P, name, b, 16, |r| {
            let m = r.pick(&sizes);
            if r.chance(1, 2) {
                vec_case(0, 0, m, true).int(r.range(-4, 40) as i32)
            } else {
                let cap = r.range(1, 32) as i32;
                let limit = if po2 {
                    1 << (31 - (cap as u32).leading_zeros())
                } else {
                    cap
                };
                vec_case(r.range(0, i64::from(cap)) as i32, cap, m, false)
                    .int(r.range(-4, i64::from(limit)) as i32)
            }
        }));
    }

    // vec_compact_: only the empty vector with NULL data (anything else
    // reallocates or frees its data).
    let b = sizes.iter().map(|&m| vec_case(0, 0, m, true)).collect();
    exports.push(fixed(P, "vec_compact_", b));

    // vec_insert_(idx): 0 <= idx <= length < capacity, or the empty vector.
    let mut b = Vec::new();
    for &m in &sizes {
        b.push(vec_case(0, 0, m, true).int(0));
        for (len, cap, idx) in [
            (0, 1, 0),
            (3, 4, 0),
            (3, 4, 3),
            (3, 4, 1),
            (7, 16, 7),
            (10, 11, 5),
        ] {
            b.push(vec_case(len, cap, m, false).int(idx));
        }
    }
    exports.push(export(P, "vec_insert_", b, 16, |r| {
        let m = r.pick(&sizes);
        let cap = r.range(1, 24) as i32;
        let len = r.range(0, i64::from(cap) - 1) as i32;
        vec_case(len, cap, m, false).int(r.range(0, i64::from(len)) as i32)
    }));

    // vec_splice_ / vec_swapsplice_(start, count): start + count <= length.
    for name in ["vec_splice_", "vec_swapsplice_"] {
        let mut b = Vec::new();
        for &m in &sizes {
            for (len, start, count) in [
                (0, 0, 0),
                (1, 0, 1),
                (5, 0, 2),
                (5, 3, 2),
                (5, 2, 0),
                (8, 1, 6),
                (8, 4, 4),
                (8, 0, 8),
            ] {
                b.push(vec_case(len, 8, m, false).int(start).int(count));
            }
        }
        exports.push(export(P, name, b, 16, |r| {
            let m = r.pick(&sizes);
            let len = r.range(0, 20) as i32;
            let start = r.range(0, i64::from(len)) as i32;
            let count = r.range(0, i64::from(len - start)) as i32;
            vec_case(len, len.max(1), m, false).int(start).int(count)
        }));
    }

    // vec_swap_(idx1, idx2): both below length.
    let mut b = Vec::new();
    for &m in &sizes {
        for (len, i, j) in [
            (1, 0, 0),
            (2, 0, 1),
            (2, 1, 0),
            (8, 3, 3),
            (8, 0, 7),
            (8, 6, 2),
        ] {
            b.push(vec_case(len, 8, m, false).int(i).int(j));
        }
    }
    exports.push(export(P, "vec_swap_", b, 16, |r| {
        let m = r.pick(&sizes);
        let len = r.range(1, 20) as i32;
        let i = r.range(0, i64::from(len) - 1) as i32;
        let j = r.range(0, i64::from(len) - 1) as i32;
        vec_case(len, len, m, false).int(i).int(j)
    }));

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE} Every vector is consistent (length <= capacity, data holds capacity elements, NULL data only with capacity 0). No case makes rxi realloc or free a block the plan supplies: growth only happens from NULL data, and index arguments stay within length as each macro in vec.h guarantees."
        ),
        exports,
    }
}
