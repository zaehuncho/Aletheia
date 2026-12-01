//! Plans for the five musl 1.2.5 programs. Export names are the shim's
//! `musl_` renames (ctype keeps the upstream names). Every case follows
//! the C or POSIX contract of the upstream function: strings are
//! NUL-terminated inside their blocks, copies that the standard forbids to
//! overlap get separate blocks, buffers are as large as the length the
//! case passes, comparators define a total order, and tree, list, and
//! random-state arguments are states the upstream API itself produces.

use super::*;

const NOTE_MUSL: &str = "musl 1.2.5 plan (corpus WP7). Cases follow the C/POSIX contract of each upstream function (test-corpus/plans/README.md): NUL-terminated strings inside their blocks, no overlap where the standard forbids it, buffers as long as every length passed, valid comparators, and API-reachable data structure states.";

/// Non-NUL bytes for string bodies.
const TEXT: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCXYZ0123456789 .,-_\x7f\x80\xfe\xff";
/// Bytes for memory bodies (NUL included).
const MEMORY: &[u8] = b"\x00\x01\x7f\x80\xffabcdefghijklmnopqrstuvwxyz0123456789";

/// `len` bytes of a fixed pattern (13 distinct non-NUL bytes) starting
/// at phase `phase`.
fn pattern(len: usize, phase: usize) -> Vec<u8> {
    let base = b"ABCDEFGHIJKLM";
    (0..len).map(|i| base[(i + phase) % base.len()]).collect()
}

/// A block holding `text` NUL-terminated at offset `offset`, with filler
/// before it and seven bytes after the terminator.
fn string_block(case: Case, name: &str, text: &[u8], offset: usize) -> Case {
    assert!(!text.contains(&0), "string with a NUL");
    let mut bytes = vec![b'#'; offset];
    bytes.extend_from_slice(text);
    bytes.push(0);
    bytes.extend_from_slice(b"*******");
    case.hex(name, bytes).ptr(name, offset)
}

/// A string block that is also writable room: `text` then `room` bytes.
fn room_block(case: Case, name: &str, text: &[u8], room: usize) -> Case {
    let mut bytes = text.to_vec();
    bytes.push(0);
    bytes.extend(std::iter::repeat_n(0xa5u8, room));
    case.hex(name, bytes).ptr(name, 0)
}

fn rand_text(r: &mut Rng, max: usize) -> Vec<u8> {
    let len = if r.chance(1, 8) {
        r.usize_range(0, 300)
    } else {
        r.usize_range(0, max)
    };
    r.text(TEXT, len)
}

fn c_edges() -> Vec<i32> {
    vec![
        0,
        0x41,
        0x7f,
        0x80,
        0xff,
        0x100,
        0x141,
        -1,
        -128,
        0x1ff,
        i32::MIN,
        i32::MAX,
    ]
}

// ---------------------------------------------------------------------------
// ord_musl_string
// ---------------------------------------------------------------------------

/// Two separate blocks: `dst` (fill 0xa5) of `n + doff + 8` bytes and
/// `src` holding `n` pattern bytes at `soff`.
fn copy_case(n: usize, doff: usize, soff: usize, phase: usize) -> (Case, usize, usize) {
    let mut src = vec![b'='; soff];
    if n <= 512 {
        src.extend(pattern(n, phase));
    } else {
        src.extend(std::iter::repeat_n(0x3cu8, n));
    }
    src.extend_from_slice(b"tail0000");
    let case = Case::new()
        .fill("dst", &[0xa5], n + doff + 8)
        .hex("src", src);
    (case, doff, soff)
}

/// Lengths x alignments for a two-pointer copy: (n, doff, soff).
fn copy_shapes() -> Vec<(usize, usize, usize)> {
    let mut out = Vec::new();
    for &n in &LENGTHS {
        out.push((n, 0, 0));
    }
    for &n in &[1usize, 7, 8, 9, 16, 17, 33, 64, 65] {
        out.push((n, 1, 3));
        out.push((n, 7, 7));
        out.push((n, 4, 0));
    }
    for off in 1..=7 {
        out.push((31, off, 8 - off));
    }
    out
}

fn memcpy_like(program: &str, name: &str, order_src_first: bool) -> ExportPlan {
    let mut b = Vec::new();
    for (i, (n, doff, soff)) in copy_shapes().into_iter().enumerate() {
        let (case, doff, soff) = copy_case(n, doff, soff, i);
        let case = if order_src_first {
            case.ptr("src", soff).ptr("dst", doff)
        } else {
            case.ptr("dst", doff).ptr("src", soff)
        };
        b.push(case.int(n as u64));
    }
    export(program, name, b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 96);
        let doff = r.usize_range(0, 7);
        let soff = r.usize_range(0, 7);
        let mut src = vec![0u8; soff];
        src.extend(r.text(MEMORY, n));
        src.extend(r.bytes(4));
        let case = Case::new()
            .fill("dst", &[0xa5], n + doff + 4)
            .hex("src", src);
        let case = if order_src_first {
            case.ptr("src", soff).ptr("dst", doff)
        } else {
            case.ptr("dst", doff).ptr("src", soff)
        };
        case.int(n as u64)
    })
}

/// memmove and bcopy: overlapping moves inside one block plus separate
/// blocks.
fn memmove_like(program: &str, name: &str, order_src_first: bool) -> ExportPlan {
    let mut b = Vec::new();
    let body = pattern(200, 0);
    for (dst, src, n) in [
        (0usize, 0usize, 0usize),
        (0, 0, 10),
        (0, 1, 64),
        (1, 0, 64),
        (0, 8, 100),
        (8, 0, 100),
        (3, 5, 33),
        (5, 3, 33),
        (0, 100, 100),
        (100, 0, 100),
        (16, 17, 7),
        (17, 16, 7),
        (0, 64, 65),
        (64, 0, 65),
        (10, 10, 50),
        (2, 9, 1),
        (9, 2, 1),
    ] {
        let case = Case::new().hex("buf", body.clone());
        let case = if order_src_first {
            case.ptr("buf", src).ptr("buf", dst)
        } else {
            case.ptr("buf", dst).ptr("buf", src)
        };
        b.push(case.int(n as u64));
    }
    for (i, (n, doff, soff)) in copy_shapes().into_iter().enumerate().step_by(2) {
        let (case, doff, soff) = copy_case(n, doff, soff, i);
        let case = if order_src_first {
            case.ptr("src", soff).ptr("dst", doff)
        } else {
            case.ptr("dst", doff).ptr("src", soff)
        };
        b.push(case.int(n as u64));
    }
    export(program, name, b, DETERMINISTIC, |r| {
        let len = r.usize_range(1, 160);
        let dst = r.usize_range(0, len - 1);
        let src = r.usize_range(0, len - 1);
        let n = r.usize_range(0, len - dst.max(src));
        let case = Case::new().hex("buf", r.text(MEMORY, len));
        let case = if order_src_first {
            case.ptr("buf", src).ptr("buf", dst)
        } else {
            case.ptr("buf", dst).ptr("buf", src)
        };
        case.int(n as u64)
    })
}

/// A memory block with byte `needle` at `at` (or nowhere) among bytes
/// that never equal it.
fn needle_block(len: usize, needle: u8, at: Option<usize>, also_last: bool) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..len)
        .map(|i| {
            let b = (i * 7 % 250) as u8 + 1;
            if b == needle {
                b.wrapping_add(1).max(1)
            } else {
                b
            }
        })
        .collect();
    if let Some(at) = at {
        bytes[at] = needle;
    }
    if also_last && len > 1 {
        bytes[len - 1] = needle;
    }
    bytes
}

fn memchr_like(program: &str, name: &str) -> ExportPlan {
    let mut b = Vec::new();
    for &n in &LENGTHS {
        for (c, at) in [
            (0x41i32, None),
            (0x41, Some(0usize)),
            (0x41, Some(usize::MAX)),
        ] {
            let at = at.map(|a| {
                if a == usize::MAX {
                    n.saturating_sub(1)
                } else {
                    a
                }
            });
            let at = if n == 0 { None } else { at };
            let block = needle_block(n.max(1), 0x41, at, false);
            b.push(Case::new().hex("s", block).ptr("s", 0).int(c).int(n as u64));
        }
    }
    for c in c_edges() {
        let needle = c as u8;
        let block = needle_block(40, needle, Some(20), true);
        b.push(Case::new().hex("s", block).ptr("s", 0).int(c).int(40u64));
    }
    for off in 1..=7 {
        let block = needle_block(64, 0x80, Some(30), false);
        b.push(
            Case::new()
                .hex("s", block)
                .ptr("s", off)
                .int(0x80)
                .int((64 - off) as u64),
        );
    }
    // n beyond the needle: the scan stops at the first match.
    let block = needle_block(16, 0, Some(5), false);
    b.push(
        Case::new()
            .hex("s", block.clone())
            .ptr("s", 0)
            .int(0)
            .int(16u64),
    );
    b.push(Case::new().hex("s", block).ptr("s", 0).int(0).int(5u64));
    export(program, name, b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 100);
        let block = r.text(MEMORY, n.max(1));
        let c = if r.chance(1, 2) {
            i32::from(block[r.usize_range(0, block.len() - 1)])
        } else {
            r.i32_mixed()
        };
        Case::new().hex("s", block).ptr("s", 0).int(c).int(n as u64)
    })
}

/// A string `text` is a fixed function of `i`, mixing classes.
fn sample_text(len: usize, phase: usize) -> Vec<u8> {
    (0..len)
        .map(|i| TEXT[(i * 5 + phase) % TEXT.len()])
        .collect()
}

pub fn string() -> ProgramPlan {
    const P: &str = "ord_musl_string";
    let mut exports = Vec::new();

    exports.push(memmove_like(P, "musl_bcopy", true));

    let mut b = Vec::new();
    for &n in &LENGTHS {
        b.push(
            Case::new()
                .fill("s", &[0xa5], n + 8)
                .ptr("s", 0)
                .int(n as u64),
        );
    }
    for off in 1..=7 {
        b.push(Case::new().fill("s", &[0x5a], 40).ptr("s", off).int(31u64));
    }
    exports.push(export(P, "musl_bzero", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 100);
        let off = r.usize_range(0, 7);
        Case::new()
            .hex("s", r.bytes(n + off + 4))
            .ptr("s", off)
            .int(n as u64)
    }));

    // memccpy(dest, src, c, n): separate blocks (restrict).
    let mut b = Vec::new();
    for (len, at, c, n) in [
        (16usize, Some(0usize), 0x41i32, 16usize),
        (16, Some(15), 0x41, 16),
        (16, Some(15), 0x41, 15),
        (16, None, 0x41, 16),
        (16, Some(5), 0x41, 0),
        (64, Some(40), 0x80, 64),
        (64, Some(40), -128, 64),
        (64, Some(40), 0x180, 64),
        (64, Some(63), 0xff, 64),
        (64, Some(10), 0, 64),
        (65, None, 0x7f, 65),
        (1, Some(0), 0x41, 1),
        (1, None, 0x41, 1),
        (33, Some(32), 0x41, 33),
    ] {
        let needle = c as u8;
        let src = needle_block(len, needle, at, false);
        b.push(
            Case::new()
                .fill("dst", &[0xa5], len + 8)
                .hex("src", src)
                .ptr("dst", 0)
                .ptr("src", 0)
                .int(c)
                .int(n as u64),
        );
    }
    exports.push(export(P, "musl_memccpy", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 80);
        let src = r.text(MEMORY, n.max(1));
        let c = if r.chance(1, 2) {
            i32::from(src[r.usize_range(0, src.len() - 1)])
        } else {
            r.i32_mixed()
        };
        Case::new()
            .fill("dst", &[0xa5], n + 4)
            .hex("src", src)
            .ptr("dst", 0)
            .ptr("src", 0)
            .int(c)
            .int(n as u64)
    }));

    exports.push(memchr_like(P, "musl_memchr"));

    // memcmp(a, b, n): equal blocks with one difference at `at`.
    let mut b = Vec::new();
    for &n in &LENGTHS {
        let a = pattern(n.max(1), 3);
        b.push(
            Case::new()
                .hex("a", a.clone())
                .hex("b", a)
                .ptr("a", 0)
                .ptr("b", 0)
                .int(n as u64),
        );
    }
    for (n, at, x, y) in [
        (16usize, 0usize, 0x7fu8, 0x80u8),
        (16, 0, 0x80, 0x7f),
        (16, 15, 0x00, 0xff),
        (16, 15, 0xff, 0x00),
        (16, 8, b'a', b'b'),
        (16, 8, b'b', b'a'),
        (64, 63, 1, 2),
        (65, 64, 2, 1),
        (9, 4, 0, 0x01),
    ] {
        let mut a = pattern(n, 1);
        let mut c = a.clone();
        a[at] = x;
        c[at] = y;
        b.push(
            Case::new()
                .hex("a", a.clone())
                .hex("b", c.clone())
                .ptr("a", 0)
                .ptr("b", 0)
                .int(n as u64),
        );
        b.push(
            Case::new()
                .hex("a", a)
                .hex("b", c)
                .ptr("a", 0)
                .ptr("b", 0)
                .int(at as u64),
        );
    }
    exports.push(export(P, "musl_memcmp", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 80);
        let a = r.text(MEMORY, n.max(1));
        let mut c = a.clone();
        if r.chance(2, 3) {
            let at = r.usize_range(0, c.len() - 1);
            c[at] = r.next_u64() as u8;
        }
        Case::new()
            .hex("a", a)
            .hex("b", c)
            .ptr("a", 0)
            .ptr("b", 0)
            .int(n as u64)
    }));

    exports.push(memcpy_like(P, "musl_memcpy", false));

    // memmem(h, hl, n, nl).
    let hay = b"abaababaabaababaababaabaab-xyz-the quick brown fox jumps over the lazy dog-xyzabc";
    let mut b = Vec::new();
    for (needle, hl) in [
        (&b""[..], hay.len()),
        (b"a", hay.len()),
        (b"ab", hay.len()),
        (b"abc", hay.len()),
        (b"abaa", hay.len()),
        (b"xyzab", hay.len()),
        (b"lazy dog", hay.len()),
        (b"quick brown fox", hay.len()),
        (b"zyx", hay.len()),
        (b"q", hay.len()),
        (b"abaababaabaababaab", hay.len()),
        (b"ababaabaab-", hay.len()),
        (b"dog-xyzabc", hay.len()),
        (b"dog-xyzabcd", hay.len()),
        (b"xyzabc", hay.len() - 1),
        (b"ab", 0),
        (b"", 0),
        (b"abaababaabaababaababaabaab-xyz-the quick", hay.len()),
        (b"fox jumps over the lazy dog", 40),
        (b"\x80", hay.len()),
    ] {
        let hcase = Case::new()
            .hex("h", hay.to_vec())
            .ptr("h", 0)
            .int(hl as u64);
        let nbytes = if needle.is_empty() {
            vec![0x55]
        } else {
            needle.to_vec()
        };
        b.push(hcase.hex("n", nbytes).ptr("n", 0).int(needle.len() as u64));
    }
    let periodic = vec![b'a'; 300];
    let mut needle = vec![b'a'; 40];
    needle.push(b'b');
    b.push(
        Case::new()
            .hex("h", periodic)
            .ptr("h", 0)
            .int(300u64)
            .hex("n", needle)
            .ptr("n", 0)
            .int(41u64),
    );
    exports.push(export(P, "musl_memmem", b, DETERMINISTIC, |r| {
        let hl = r.usize_range(0, 120);
        let h = r.text(b"abcab\x00", hl.max(1));
        let nl = r.usize_range(0, 8);
        let n = if nl != 0 && hl >= nl && r.chance(1, 2) {
            let at = r.usize_range(0, hl - nl);
            h[at..at + nl].to_vec()
        } else {
            r.text(b"abc\x00", nl.max(1))
        };
        Case::new()
            .hex("h", h)
            .ptr("h", 0)
            .int(hl as u64)
            .hex("n", n)
            .ptr("n", 0)
            .int(nl as u64)
    }));

    exports.push(memmove_like(P, "musl_memmove", false));
    exports.push(memcpy_like(P, "musl_mempcpy", false));
    exports.push(memchr_like(P, "musl___memrchr"));

    let mut b = Vec::new();
    for &n in &LENGTHS {
        b.push(
            Case::new()
                .fill("s", &[0x11], n + 8)
                .ptr("s", 0)
                .int(0x5a)
                .int(n as u64),
        );
    }
    for c in c_edges() {
        b.push(
            Case::new()
                .fill("s", &[0x11], 40)
                .ptr("s", 0)
                .int(c)
                .int(33u64),
        );
    }
    for off in 1..=7 {
        b.push(
            Case::new()
                .fill("s", &[0x11], 80)
                .ptr("s", off)
                .int(0xff)
                .int(65u64),
        );
    }
    exports.push(export(P, "musl_memset", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 100);
        let off = r.usize_range(0, 7);
        Case::new()
            .hex("s", r.bytes(n + off + 4))
            .ptr("s", off)
            .int(r.i32_mixed())
            .int(n as u64)
    }));

    // stpcpy / strcpy (dst room >= strlen + 1, separate blocks).
    for name in ["musl___stpcpy", "musl_strcpy"] {
        let mut b = Vec::new();
        for (i, &n) in LENGTHS.iter().enumerate() {
            let text = sample_text(n, i);
            let case = Case::new().fill("d", &[0xa5], n + 1 + 8).ptr("d", 0);
            b.push(string_block(case, "s", &text, i % 8));
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let text = rand_text(r, 80);
            let doff = r.usize_range(0, 7);
            let case = Case::new()
                .fill("d", &[0xa5], text.len() + 1 + doff)
                .ptr("d", doff);
            let soff = r.usize_range(0, 7);
            string_block(case, "s", &text, soff)
        }));
    }

    // stpncpy / strncpy (d has n bytes; s NUL-terminated).
    for name in ["musl___stpncpy", "musl_strncpy"] {
        let mut b = Vec::new();
        for (len, n) in [
            (0usize, 0usize),
            (0, 8),
            (5, 0),
            (5, 3),
            (5, 5),
            (5, 6),
            (5, 32),
            (16, 16),
            (16, 17),
            (31, 64),
            (64, 65),
            (65, 64),
            (100, 4095),
        ] {
            let text = sample_text(len, len);
            let case = Case::new().fill("d", &[0xa5], n + 8).ptr("d", 0);
            b.push(string_block(case, "s", &text, len % 8).int(n as u64));
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let text = rand_text(r, 60);
            let n = r.usize_range(0, 90);
            let case = Case::new().fill("d", &[0xa5], n + 4).ptr("d", 0);
            string_block(case, "s", &text, r.usize_range(0, 7)).int(n as u64)
        }));
    }

    // Comparisons.
    let pairs: [(&[u8], &[u8]); 20] = [
        (b"", b""),
        (b"", b"a"),
        (b"a", b""),
        (b"abc", b"abc"),
        (b"abc", b"abd"),
        (b"abd", b"abc"),
        (b"abc", b"ABC"),
        (b"ABC", b"abd"),
        (b"abc", b"abcd"),
        (b"Hello, World", b"hello, world"),
        (b"\x7f", b"\x80"),
        (b"\x80", b"\x7f"),
        (b"\xff", b"\x01"),
        (b"a\xe9", b"A\xc9"),
        (b"[", b"{"),
        (b"Z", b"z"),
        (b"@", b"`"),
        (b"zebra", b"apple"),
        (b"same prefix long one", b"same prefix long two"),
        (
            b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv",
            b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuw",
        ),
    ];
    for (name, with_n) in [
        ("musl_strcasecmp", false),
        ("musl_strcmp", false),
        ("musl_strncasecmp", true),
        ("musl_strncmp", true),
    ] {
        let mut b = Vec::new();
        for (i, (l, r)) in pairs.iter().enumerate() {
            let case = string_block(Case::new(), "l", l, i % 4);
            let case = string_block(case, "r", r, (i + 1) % 4);
            if with_n {
                for n in [0usize, 1, 3, 100] {
                    b.push(case.clone().int(n as u64));
                }
            } else {
                b.push(case);
            }
        }
        exports.push(export(P, name, b, DETERMINISTIC, |rng| {
            let l = rand_text(rng, 24);
            let mut r = l.clone();
            if rng.chance(2, 3) && !r.is_empty() {
                let at = rng.usize_range(0, r.len() - 1);
                r[at] = rng.pick(TEXT);
            }
            if rng.chance(1, 4) {
                r.truncate(rng.usize_range(0, r.len()));
            }
            let case = string_block(Case::new(), "l", &l, rng.usize_range(0, 7));
            let case = string_block(case, "r", &r, rng.usize_range(0, 7));
            if with_n {
                case.int(rng.range(0, 30) as u64)
            } else {
                case
            }
        }));
    }

    // strcasestr / strstr (haystack, needle).
    let hays: [&[u8]; 4] = [
        b"",
        b"The Quick Brown Fox jumps over the lazy dog",
        b"abaababaabaababaababaabaababaabaab",
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
    ];
    let needles: [&[u8]; 11] = [
        b"",
        b"T",
        b"the",
        b"QUICK",
        b"dog",
        b"fox jumps",
        b"cat",
        b"abaab",
        b"aab",
        b"aaaaaaab",
        b"babaababaababaa",
    ];
    for name in ["musl_strcasestr", "musl_strstr"] {
        let mut b = Vec::new();
        for (i, hay) in hays.iter().enumerate() {
            for needle in needles {
                let case = string_block(Case::new(), "h", hay, i % 3);
                b.push(string_block(case, "n", needle, 0));
            }
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let hay = r.text_in(b"abAB", 0, 80);
            let needle = if !hay.is_empty() && r.chance(1, 2) {
                let at = r.usize_range(0, hay.len() - 1);
                let len = r.usize_range(1, (hay.len() - at).min(12));
                hay[at..at + len].to_vec()
            } else {
                r.text_in(b"abAB", 0, 6)
            };
            let case = string_block(Case::new(), "h", &hay, r.usize_range(0, 7));
            string_block(case, "n", &needle, 0)
        }));
    }

    // strcat(d, s): d holds a string followed by room for s.
    let mut b = Vec::new();
    for (dl, sl) in [
        (0usize, 0usize),
        (0, 5),
        (5, 0),
        (5, 5),
        (7, 9),
        (16, 16),
        (31, 33),
        (64, 65),
        (1, 100),
    ] {
        let case = room_block(Case::new(), "d", &sample_text(dl, 1), sl + 8);
        b.push(string_block(case, "s", &sample_text(sl, 2), sl % 8));
    }
    exports.push(export(P, "musl_strcat", b, DETERMINISTIC, |r| {
        let d = rand_text(r, 40);
        let s = rand_text(r, 40);
        let case = room_block(Case::new(), "d", &d, s.len() + 1);
        string_block(case, "s", &s, r.usize_range(0, 7))
    }));

    // strchr / strchrnul / strrchr (s, c).
    for name in ["musl_strchr", "musl___strchrnul", "musl_strrchr"] {
        let mut b = Vec::new();
        let text = b"hello, world\x80\xff!";
        for c in [
            b'h' as i32,
            b'o' as i32,
            b'!' as i32,
            b'z' as i32,
            0,
            0x80,
            -128,
            0xff,
            -1,
            0x16f,
            i32::MIN,
        ] {
            b.push(string_block(Case::new(), "s", text, 0).int(c));
        }
        for &n in &LENGTHS {
            let body = sample_text(n, 0);
            let mut body: Vec<u8> = body
                .into_iter()
                .map(|c| if c == b'Q' { b'R' } else { c })
                .collect();
            if let Some(last) = body.last_mut() {
                *last = b'Q';
            }
            b.push(string_block(Case::new(), "s", &body, n % 8).int(b'Q' as i32));
        }
        b.push(string_block(Case::new(), "s", b"", 0).int(0));
        b.push(string_block(Case::new(), "s", b"", 0).int(b'a' as i32));
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let text = rand_text(r, 60);
            let c = if !text.is_empty() && r.chance(1, 2) {
                i32::from(text[r.usize_range(0, text.len() - 1)])
            } else {
                r.i32_mixed()
            };
            string_block(Case::new(), "s", &text, r.usize_range(0, 7)).int(c)
        }));
    }

    // strspn / strcspn / strpbrk (s, set).
    let sets: [&[u8]; 8] = [
        b"",
        b"a",
        b"ab",
        b" \t",
        b"abcdefghijklmnopqrstuvwxyz",
        b"\x80\xff",
        b"0123456789",
        b",",
    ];
    let subjects: [&[u8]; 6] = [
        b"",
        b"aaaab",
        b"abcabc, xyz",
        b"   leading",
        b"\x80\xff\x80x",
        b"12345,678",
    ];
    for name in ["musl_strcspn", "musl_strpbrk", "musl_strspn"] {
        let mut b = Vec::new();
        for (i, s) in subjects.iter().enumerate() {
            for set in sets {
                let case = string_block(Case::new(), "s", s, i % 4);
                b.push(string_block(case, "c", set, 0));
            }
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let s = r.text_in(b"abc ,\x80", 0, 40);
            let set = r.text_in(b"abc ,\x80xyz", 0, 5);
            let case = string_block(Case::new(), "s", &s, r.usize_range(0, 7));
            string_block(case, "c", &set, 0)
        }));
    }

    // strdup / strlen (s).
    for name in ["musl_strdup", "musl_strlen"] {
        let mut b = Vec::new();
        for (i, &n) in LENGTHS.iter().enumerate() {
            if name == "musl_strdup" && n > 100 {
                continue;
            }
            b.push(string_block(Case::new(), "s", &sample_text(n, i), 0));
        }
        for off in 1..=7 {
            b.push(string_block(
                Case::new(),
                "s",
                &sample_text(20 + off, off),
                off,
            ));
        }
        b.push(string_block(Case::new(), "s", b"\x80\xff\x01", 0));
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            string_block(Case::new(), "s", &rand_text(r, 64), r.usize_range(0, 7))
        }));
    }

    // strlcat(d, s, n): d is n bytes and may be unterminated within them.
    let mut b = Vec::new();
    for (dl, sl, n, terminated) in [
        (0usize, 0usize, 0usize, true),
        (0, 5, 0, true),
        (0, 5, 1, true),
        (0, 5, 6, true),
        (3, 5, 4, true),
        (3, 5, 9, true),
        (3, 5, 20, true),
        (8, 8, 8, false),
        (8, 8, 9, true),
        (16, 40, 32, true),
        (31, 33, 64, true),
        (5, 0, 16, true),
    ] {
        let mut d = sample_text(dl, 3);
        if terminated {
            d.push(0);
        }
        let d = pad(&d, n.max(d.len()) + 4);
        let case = Case::new().hex("d", d).ptr("d", 0);
        b.push(string_block(case, "s", &sample_text(sl, 4), 0).int(n as u64));
    }
    exports.push(export(P, "musl_strlcat", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 48);
        let dl = r.usize_range(0, 48);
        let mut d = r.text(TEXT, dl);
        d.push(0);
        let d = pad(&d, n.max(d.len()));
        let case = Case::new().hex("d", d).ptr("d", 0);
        string_block(case, "s", &rand_text(r, 40), 0).int(n as u64)
    }));

    // strlcpy(d, s, n): d is n bytes.
    let mut b = Vec::new();
    for (sl, n) in [
        (0usize, 0usize),
        (0, 1),
        (5, 0),
        (5, 1),
        (5, 5),
        (5, 6),
        (5, 40),
        (16, 8),
        (64, 65),
        (65, 64),
        (100, 4095),
    ] {
        let case = Case::new().fill("d", &[0xa5], n + 4).ptr("d", 0);
        b.push(string_block(case, "s", &sample_text(sl, 5), sl % 8).int(n as u64));
    }
    exports.push(export(P, "musl_strlcpy", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 60);
        let case = Case::new().fill("d", &[0xa5], n + 1).ptr("d", 0);
        string_block(case, "s", &rand_text(r, 60), r.usize_range(0, 7)).int(n as u64)
    }));

    // strncat(d, s, n): d room >= strlen(d) + min(n, strlen(s)) + 1.
    let mut b = Vec::new();
    for (dl, sl, n) in [
        (0usize, 0usize, 0usize),
        (0, 5, 3),
        (4, 5, 5),
        (4, 5, 9),
        (4, 5, 0),
        (16, 16, 8),
        (31, 33, 100),
        (1, 64, 64),
    ] {
        let case = room_block(Case::new(), "d", &sample_text(dl, 6), sl.min(n) + 4);
        b.push(string_block(case, "s", &sample_text(sl, 7), 0).int(n as u64));
    }
    // s need not be terminated within n bytes: an exact n-byte array.
    let case = room_block(Case::new(), "d", b"abc", 10);
    b.push(case.hex("s", b"0123456789".to_vec()).ptr("s", 0).int(10u64));
    exports.push(export(P, "musl_strncat", b, DETERMINISTIC, |r| {
        let d = rand_text(r, 30);
        let s = rand_text(r, 30);
        let n = r.usize_range(0, 40);
        let case = room_block(Case::new(), "d", &d, s.len().min(n) + 1);
        string_block(case, "s", &s, r.usize_range(0, 7)).int(n as u64)
    }));

    // strndup(s, n) / strnlen(s, n): s terminated, or an array of >= n bytes.
    for name in ["musl_strndup", "musl_strnlen"] {
        let mut b = Vec::new();
        for (sl, n) in [
            (0usize, 0usize),
            (0, 5),
            (5, 0),
            (5, 3),
            (5, 5),
            (5, 6),
            (5, 100),
            (16, 16),
            (64, 63),
            (65, 200),
        ] {
            b.push(string_block(Case::new(), "s", &sample_text(sl, 8), sl % 8).int(n as u64));
        }
        for n in [1usize, 8, 33] {
            b.push(
                Case::new()
                    .hex("s", pattern(n, 2))
                    .ptr("s", 0)
                    .int(n as u64),
            );
        }
        if name == "musl_strnlen" {
            b.push(string_block(Case::new(), "s", b"short", 0).int(u64::MAX));
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let text = rand_text(r, 60);
            let n = r.usize_range(0, 80);
            string_block(Case::new(), "s", &text, r.usize_range(0, 7)).int(n as u64)
        }));
    }

    // strsep(&str, sep): "p" holds the string pointer (or NULL).
    let mut b = Vec::new();
    for (text, sep, start) in [
        (&b"a,b,c"[..], &b","[..], Some(0usize)),
        (b"a,b,c", b",", Some(2)),
        (b"a,b,c", b",", Some(4)),
        (b"a,b,c", b",", Some(5)),
        (b"a,b,c", b";", Some(0)),
        (b",,", b",", Some(0)),
        (b"", b",", Some(0)),
        (b"k=v; x=y", b"=; ", Some(0)),
        (b"abc", b"", Some(0)),
        (b"abc", b",", None),
    ] {
        let case = string_block(Case::new().hex("p", vec![0u8; 8]), "str", text, 0);
        let mut case = Case {
            args: vec![Arg::Ptr("p".to_owned(), 0)],
            ..case
        };
        if let Some(start) = start {
            case = case.reloc("p", 0, "str", start);
        }
        b.push(string_block(case, "sep", sep, 0));
    }
    exports.push(export(P, "musl_strsep", b, DETERMINISTIC, |r| {
        let text = r.text_in(b"ab,;c ", 0, 30);
        let start = r.usize_range(0, text.len());
        let case = string_block(Case::new().hex("p", vec![0u8; 8]), "str", &text, 0);
        let case = Case {
            args: vec![Arg::Ptr("p".to_owned(), 0)],
            ..case
        }
        .reloc("p", 0, "str", start);
        string_block(case, "sep", &r.text_in(b",; ", 0, 3), 0)
    }));

    // strtok(s, sep): s is never NULL (its saved pointer would refer to an
    // earlier case's block).
    let tok_cases: [(&[u8], &[u8]); 12] = [
        (b"a,b,c", b","),
        (b",,a,,b", b","),
        (b",,,", b","),
        (b"", b","),
        (b"no separators", b","),
        (b"  lead and trail  ", b" "),
        (b"k=v;x=y", b"=;"),
        (b"abc", b""),
        (b"\x80a\x80b", b"\x80"),
        (b"one two\tthree", b" \t"),
        (b"x", b"x"),
        (b"xy", b"x"),
    ];
    let mut b = Vec::new();
    for (i, (text, sep)) in tok_cases.iter().enumerate() {
        let case = string_block(Case::new(), "s", text, i % 3);
        b.push(string_block(case, "sep", sep, 0));
    }
    exports.push(export(P, "musl_strtok", b, DETERMINISTIC, |r| {
        let case = string_block(Case::new(), "s", &r.text_in(b"ab, ", 0, 30), 0);
        string_block(case, "sep", &r.text_in(b", ", 0, 2), 0)
    }));

    // strtok_r(s, sep, p): s NULL continues from *p, which points into this
    // case's string or is NULL.
    let mut b = Vec::new();
    for (i, (text, sep)) in tok_cases.iter().enumerate() {
        let case = string_block(Case::new(), "s", text, i % 3);
        let case = string_block(case, "sep", sep, 0);
        b.push(out(case, "p"));
    }
    for (text, sep, at) in [
        (&b"a,b,c"[..], &b","[..], Some(2usize)),
        (b"a,b,c", b",", Some(5)),
        (b",,x", b",", Some(1)),
        (b"abc", b",", None),
    ] {
        let case = Case::new().hex("s", cstr(text, text.len() + 4)).null();
        let case = string_block(case, "sep", sep, 0)
            .hex("p", vec![0u8; 8])
            .ptr("p", 0);
        let case = match at {
            Some(at) => case.reloc("p", 0, "s", at),
            None => case,
        };
        b.push(case);
    }
    exports.push(export(P, "musl_strtok_r", b, DETERMINISTIC, |r| {
        let text = r.text_in(b"ab, ", 0, 30);
        let sep = r.text_in(b", ", 0, 2);
        if r.chance(1, 3) {
            let at = r.usize_range(0, text.len());
            let case = Case::new().hex("s", cstr(&text, text.len() + 1)).null();
            string_block(case, "sep", &sep, 0)
                .hex("p", vec![0u8; 8])
                .ptr("p", 0)
                .reloc("p", 0, "s", at)
        } else {
            let case = string_block(Case::new(), "s", &text, 0);
            out(string_block(case, "sep", &sep, 0), "p")
        }
    }));

    let vers: [(&[u8], &[u8]); 16] = [
        (b"", b""),
        (b"a", b"a"),
        (b"file9", b"file10"),
        (b"file10", b"file9"),
        (b"1.2.10", b"1.2.9"),
        (b"000", b"00"),
        (b"00", b"000"),
        (b"0a", b"00"),
        (b"a01", b"a1"),
        (b"a1", b"a01"),
        (b"jan2", b"jan02"),
        (b"x99y", b"x100y"),
        (b"alpha", b"beta"),
        (b"9", b"10"),
        (b"0010", b"009"),
        (b"v1.0-rc1", b"v1.0"),
    ];
    let mut b = Vec::new();
    for (l, r) in vers {
        let case = string_block(Case::new(), "l", l, 0);
        b.push(string_block(case, "r", r, 1));
    }
    exports.push(export(P, "musl_strverscmp", b, DETERMINISTIC, |r| {
        let l = r.text_in(b"a0123456789.", 0, 12);
        let mut rr = l.clone();
        if !rr.is_empty() && r.chance(3, 4) {
            let at = r.usize_range(0, rr.len() - 1);
            rr[at] = r.pick(b"0123456789a.");
        }
        let case = string_block(Case::new(), "l", &l, 0);
        string_block(case, "r", &rr, 1)
    }));

    // swab(src, dest, n): separate blocks; n odd or negative is allowed.
    let mut b = Vec::new();
    for n in [-1i64, 0, 1, 2, 3, 7, 8, 9, 16, 17, 64, 65, i64::MIN] {
        let len = n.clamp(0, 100) as usize;
        b.push(
            Case::new()
                .hex("src", pattern(len.max(1), 1))
                .fill("dst", &[0xa5], len + 2)
                .ptr("src", 0)
                .ptr("dst", 0)
                .int(n),
        );
    }
    exports.push(export(P, "musl_swab", b, DETERMINISTIC, |r| {
        let n = r.range(-4, 80);
        let len = n.max(0) as usize;
        Case::new()
            .hex("src", r.bytes(len.max(1)))
            .fill("dst", &[0xa5], len + 1)
            .ptr("src", 0)
            .ptr("dst", 0)
            .int(n)
    }));

    // program.json order (the upstream file order of selection.json).
    let order = [
        "musl_bcopy",
        "musl_bzero",
        "musl_memccpy",
        "musl_memchr",
        "musl_memcmp",
        "musl_memcpy",
        "musl_memmem",
        "musl_memmove",
        "musl_mempcpy",
        "musl___memrchr",
        "musl_memset",
        "musl___stpcpy",
        "musl___stpncpy",
        "musl_strcasecmp",
        "musl_strcasestr",
        "musl_strcat",
        "musl_strchr",
        "musl___strchrnul",
        "musl_strcmp",
        "musl_strcpy",
        "musl_strcspn",
        "musl_strdup",
        "musl_strlcat",
        "musl_strlcpy",
        "musl_strlen",
        "musl_strncasecmp",
        "musl_strncat",
        "musl_strncmp",
        "musl_strncpy",
        "musl_strndup",
        "musl_strnlen",
        "musl_strpbrk",
        "musl_strrchr",
        "musl_strsep",
        "musl_strspn",
        "musl_strstr",
        "musl_strtok",
        "musl_strtok_r",
        "musl_strverscmp",
        "musl_swab",
    ];
    assert_eq!(exports.len(), order.len());
    exports.sort_by_key(|e| {
        order
            .iter()
            .position(|n| *n == e.name)
            .expect("ordered export")
    });

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE_MUSL} strtok never gets NULL (its static pointer would refer to an earlier case's block); strtok_r and strsep continue only through pointers into the same case. strdup and strndup allocate through the interposed heap."
        ),
        exports,
    }
}

/// An 8-byte out-pointer block, filled 0xa5, passed at offset 0.
fn out(case: Case, name: &str) -> Case {
    case.fill(name, &[0xa5], 8).ptr(name, 0)
}

// ---------------------------------------------------------------------------
// ord_musl_ctype
// ---------------------------------------------------------------------------

pub fn ctype() -> ProgramPlan {
    const P: &str = "ord_musl_ctype";
    let names = [
        "isalnum", "isalpha", "isascii", "isblank", "iscntrl", "isdigit", "isgraph", "islower",
        "isprint", "ispunct", "isspace", "isupper", "isxdigit", "toascii", "tolower", "toupper",
    ];
    let mut exports = Vec::new();
    for name in names {
        if name == "isascii" || name == "toascii" {
            // Defined for every int (POSIX).
            let mut values: Vec<i32> = (-2..=130).collect();
            values.extend(i32_edges());
            values.extend(NARROW_EDGES.iter().map(|&v| v as i32));
            values.extend([0xff, 0x100, 0x17f, -129, -255, -256]);
            values.sort_unstable();
            values.dedup();
            let b = values.into_iter().map(|v| Case::new().int(v)).collect();
            exports.push(export(P, name, b, DETERMINISTIC, |r| {
                Case::new().int(r.i32_mixed())
            }));
        } else {
            // EOF or an unsigned char value (C17 7.4p1): EOF and every byte
            // value except 0xfe, which behaves as the rest of 0x80..0xff.
            let mut values = vec![-1];
            values.extend((0..=255).filter(|&v| v != 0xfe));
            let b = values.into_iter().map(|v| Case::new().int(v)).collect();
            exports.push(fixed(P, name, b));
        }
    }
    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE_MUSL} is* and to* get EOF or an unsigned char value (C17 7.4p1); isascii and toascii are defined for every int (POSIX)."
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// ord_musl_stdlib
// ---------------------------------------------------------------------------

pub fn stdlib() -> ProgramPlan {
    const P: &str = "ord_musl_stdlib";
    let mut exports = Vec::new();

    // abs family: the most negative value has no representable result.
    for name in ["musl_abs", "musl_labs"] {
        let b = i32_edges()
            .into_iter()
            .filter(|&v| v != i32::MIN)
            .chain([-1, -2, -0x7fff_ffff, 100, -100])
            .map(|v| Case::new().int(v))
            .collect();
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let mut v = r.i32_mixed();
            if v == i32::MIN {
                v += 1;
            }
            Case::new().int(v)
        }));
    }
    for name in ["musl_llabs", "musl_imaxabs"] {
        let b = WIDE_EDGES
            .iter()
            .map(|&v| v as i64)
            .filter(|&v| v != i64::MIN)
            .chain([-1, i64::MIN + 1, -(1 << 32), i64::from(i32::MIN)])
            .map(|v| Case::new().int(v))
            .collect();
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let mut v = r.u64_mixed() as i64;
            if v == i64::MIN {
                v += 1;
            }
            Case::new().int(v)
        }));
    }

    // div family: a non-zero divisor and a representable quotient.
    for name in ["musl_div", "musl_ldiv"] {
        let mut b = Vec::new();
        let nums = [0, 1, -1, 7, -7, 100, i32::MAX, i32::MIN, i32::MIN + 1];
        let dens = [1, -1, 2, -2, 3, -3, 7, i32::MAX, i32::MIN];
        for &n in &nums {
            for &d in &dens {
                if !(n == i32::MIN && d == -1) {
                    b.push(Case::new().int(n).int(d));
                }
            }
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let n = r.i32_mixed();
            let mut d = r.i32_mixed();
            if d == 0 || (n == i32::MIN && d == -1) {
                d = 3;
            }
            Case::new().int(n).int(d)
        }));
    }
    for name in ["musl_lldiv", "musl_imaxdiv"] {
        let mut b = Vec::new();
        let nums = [
            0i64,
            1,
            -1,
            7,
            -7,
            i64::MAX,
            i64::MIN,
            i64::MIN + 1,
            1 << 40,
            -(1 << 40),
        ];
        let dens = [1i64, -1, 2, -3, 1 << 32, i64::MAX, i64::MIN];
        for &n in &nums {
            for &d in &dens {
                if !(n == i64::MIN && d == -1) {
                    b.push(Case::new().int(n).int(d));
                }
            }
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let n = r.u64_mixed() as i64;
            let mut d = r.u64_mixed() as i64;
            if d == 0 || (n == i64::MIN && d == -1) {
                d = -7;
            }
            Case::new().int(n).int(d)
        }));
    }

    // atoi / atol (32-bit long on Windows) / atoll: the converted value is
    // representable (C17 7.22.1.2: otherwise undefined).
    let common: [&[u8]; 22] = [
        b"",
        b"0",
        b"7",
        b"-7",
        b"+7",
        b"  42",
        b"\t\n\x0b\x0c\r 9",
        b"-0",
        b"007",
        b"12abc",
        b"abc",
        b"- 5",
        b"+-5",
        b"--5",
        b"++5",
        b"3.9",
        b"1e5",
        b" +0x1f",
        b"\x7f5",
        b"999",
        b"-999",
        b"2147483647",
    ];
    let int32: [&[u8]; 4] = [
        b"-2147483648",
        b"-2147483647",
        b"+2147483647",
        b"0002147483647",
    ];
    let int64: [&[u8]; 4] = [
        b"9223372036854775807",
        b"-9223372036854775808",
        b"-4294967296",
        b"4294967296",
    ];
    for (name, wide) in [
        ("musl_atoi", false),
        ("musl_atol", false),
        ("musl_atoll", true),
    ] {
        let mut b = Vec::new();
        for (i, s) in common.iter().chain(int32.iter()).enumerate() {
            b.push(string_block(Case::new(), "s", s, i % 4));
        }
        if wide {
            for s in int64 {
                b.push(string_block(Case::new(), "s", s, 0));
            }
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let value: i64 = if wide {
                r.u64_mixed() as i64
            } else {
                i64::from(r.i32_mixed())
            };
            let mut text = Vec::new();
            for _ in 0..r.below(3) {
                text.push(r.pick(b" \t\n"));
            }
            if value >= 0 && r.chance(1, 4) {
                text.push(b'+');
            }
            text.extend_from_slice(value.to_string().as_bytes());
            if r.chance(1, 3) {
                text.push(r.pick(b"x .-"));
            }
            string_block(Case::new(), "s", &text, 0)
        }));
    }

    // bsearch(key, base, nel, width, cmp): base sorted by cmp.
    let mut b = Vec::new();
    let sorted: Vec<u32> = (0..200).map(|i| i * 5 + 3).collect();
    for (nel, key) in [
        (0u64, 3u32),
        (1, 3),
        (1, 2),
        (1, 4),
        (2, 8),
        (200, 3),
        (200, 998),
        (200, 0),
        (200, 1000),
        (200, 500),
        (200, 503),
        (199, 998),
        (64, 318),
    ] {
        b.push(
            Case::new()
                .hex("key", le32(key).to_vec())
                .hex("base", words32(&sorted))
                .ptr("key", 0)
                .ptr("base", 0)
                .int(nel)
                .int(4u64)
                .callback("cmp", Callback::CompareU32)
                .cb("cmp"),
        );
    }
    let mut edges = I32_EDGES.to_vec();
    edges.sort_unstable();
    for &key in &[0u32, 0x8000_0000, u32::MAX, 2] {
        b.push(
            Case::new()
                .hex("key", le32(key).to_vec())
                .hex("base", words32(&edges))
                .ptr("key", 0)
                .ptr("base", 0)
                .int(16u64)
                .int(4u64)
                .callback("cmp", Callback::CompareU32)
                .cb("cmp"),
        );
    }
    for width in [1usize, 3, 8, 16] {
        let mut items: Vec<Vec<u8>> = (0..40)
            .map(|i| {
                pattern(width, i * 3)
                    .iter()
                    .map(|&c| c ^ (i as u8))
                    .collect()
            })
            .collect();
        items.sort();
        items.dedup();
        let base: Vec<u8> = items.concat();
        for (k, present) in [
            (0usize, true),
            (items.len() / 2, true),
            (items.len() - 1, true),
            (0, false),
        ] {
            let key = if present {
                items[k].clone()
            } else {
                vec![0u8; width]
            };
            b.push(
                Case::new()
                    .hex("key", key)
                    .hex("base", base.clone())
                    .ptr("key", 0)
                    .ptr("base", 0)
                    .int(items.len() as u64)
                    .int(width as u64)
                    .callback("cmp", Callback::CompareBytes(width as u32))
                    .cb("cmp"),
            );
        }
    }
    exports.push(export(P, "musl_bsearch", b, DETERMINISTIC, |r| {
        let nel = r.usize_range(0, 120);
        let mut values: Vec<u32> = (0..nel).map(|_| r.u32_mixed()).collect();
        values.sort_unstable();
        let key = if nel != 0 && r.chance(1, 2) {
            values[r.usize_range(0, nel - 1)]
        } else {
            r.u32_mixed()
        };
        let base = if values.is_empty() {
            vec![0u8; 4]
        } else {
            words32(&values)
        };
        Case::new()
            .hex("key", le32(key).to_vec())
            .hex("base", base)
            .ptr("key", 0)
            .ptr("base", 0)
            .int(nel as u64)
            .int(4u64)
            .callback("cmp", Callback::CompareU32)
            .cb("cmp")
    }));

    // qsort / __qsort_r: any element bytes, a total-order comparator.
    for (name, with_arg) in [("musl___qsort_r", true), ("musl_qsort", false)] {
        let mut b = Vec::new();
        let ramp: Vec<u32> = (0..128).collect();
        let down: Vec<u32> = (0..128).rev().collect();
        let same = vec![5u32; 128];
        let edges: Vec<u32> = (0..128).map(|i| I32_EDGES[(i * 7) % 16]).collect();
        let organ: Vec<u32> = (0..128)
            .map(|i: u32| if i < 64 { i } else { 127 - i })
            .collect();
        for (values, nel) in [
            (&ramp, 0usize),
            (&ramp, 1),
            (&down, 2),
            (&down, 3),
            (&ramp, 128),
            (&down, 128),
            (&same, 128),
            (&edges, 128),
            (&organ, 128),
            (&down, 7),
            (&down, 8),
            (&down, 9),
            (&edges, 31),
            (&down, 65),
        ] {
            let case = Case::new()
                .hex("base", words32(values))
                .ptr("base", 0)
                .int(nel as u64)
                .int(4u64)
                .callback("cmp", Callback::CompareU32)
                .cb("cmp");
            b.push(if with_arg {
                case.hex("arg", vec![0u8; 8]).ptr("arg", 0)
            } else {
                case
            });
        }
        for width in [1usize, 3, 12, 16] {
            let base: Vec<u8> = (0..60 * width).map(|i| (i * 37 % 256) as u8).collect();
            let case = Case::new()
                .hex("base", base)
                .ptr("base", 0)
                .int(60u64)
                .int(width as u64)
                .callback("cmp", Callback::CompareBytes(width as u32))
                .cb("cmp");
            b.push(if with_arg { case.null() } else { case });
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let nel = r.usize_range(0, 100);
            let small = r.chance(1, 2);
            let values: Vec<u32> = (0..nel.max(1))
                .map(|_| {
                    if small {
                        r.below(10) as u32
                    } else {
                        r.u32_mixed()
                    }
                })
                .collect();
            let case = Case::new()
                .hex("base", words32(&values))
                .ptr("base", 0)
                .int(nel as u64)
                .int(4u64)
                .callback("cmp", Callback::CompareU32)
                .cb("cmp");
            if with_arg { case.null() } else { case }
        }));
    }

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE_MUSL} abs and div families never get a most-negative value with no representable result, or a zero divisor; ato* strings convert to representable values (long is 32 bits on Windows). qsort, __qsort_r, and bsearch get the harness comparators compare_u32 (4-byte elements) or compare_bytes (width = element size), both total orders; __qsort_r's comparator is called with a third argument, which the harness comparator ignores."
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// ord_musl_search
// ---------------------------------------------------------------------------

/// An AVL tree as musl's tsearch builds it (`tsearch.c`, ported here
/// exactly so the shapes and heights are ones the API produces).
#[derive(Clone, Default)]
pub struct Avl {
    keys: Vec<u32>,
    child: Vec<[Option<usize>; 2]>,
    height: Vec<i32>,
    root: Option<usize>,
}

#[derive(Clone, Copy)]
enum Link {
    Root,
    Child(usize, usize),
}

impl Avl {
    fn get(&self, link: Link) -> Option<usize> {
        match link {
            Link::Root => self.root,
            Link::Child(node, dir) => self.child[node][dir],
        }
    }

    fn set(&mut self, link: Link, value: Option<usize>) {
        match link {
            Link::Root => self.root = value,
            Link::Child(node, dir) => self.child[node][dir] = value,
        }
    }

    fn h(&self, node: Option<usize>) -> i32 {
        node.map_or(0, |n| self.height[n])
    }

    fn rot(&mut self, p: Link, x: usize, dir: usize) -> i32 {
        let y = self.child[x][dir].expect("rot: y");
        let z = self.child[y][1 - dir];
        let hx = self.height[x];
        let hz = self.h(z);
        let top = if hz > self.h(self.child[y][dir]) {
            let z = z.expect("rot: z");
            self.child[x][dir] = self.child[z][1 - dir];
            self.child[y][1 - dir] = self.child[z][dir];
            self.child[z][1 - dir] = Some(x);
            self.child[z][dir] = Some(y);
            self.height[x] = hz;
            self.height[y] = hz;
            self.height[z] = hz + 1;
            z
        } else {
            self.child[x][dir] = z;
            self.child[y][1 - dir] = Some(x);
            self.height[x] = hz + 1;
            self.height[y] = hz + 2;
            y
        };
        self.set(p, Some(top));
        self.height[top] - hx
    }

    fn balance(&mut self, p: Link) -> i32 {
        let n = self.get(p).expect("balance: node");
        let h0 = self.h(self.child[n][0]);
        let h1 = self.h(self.child[n][1]);
        if ((h0 - h1 + 1) as u32) < 3 {
            let old = self.height[n];
            self.height[n] = if h0 < h1 { h1 + 1 } else { h0 + 1 };
            return self.height[n] - old;
        }
        self.rot(p, n, usize::from(h0 < h1))
    }

    /// musl `tsearch` with an unsigned comparator.
    pub fn insert(&mut self, key: u32) {
        let mut path = vec![Link::Root];
        let mut n = self.root;
        while let Some(node) = n {
            let c = key.cmp(&self.keys[node]);
            if c == std::cmp::Ordering::Equal {
                return;
            }
            let dir = usize::from(c == std::cmp::Ordering::Greater);
            path.push(Link::Child(node, dir));
            n = self.child[node][dir];
        }
        let r = self.keys.len();
        self.keys.push(key);
        self.child.push([None, None]);
        self.height.push(1);
        let mut i = path.len() - 1;
        self.set(path[i], Some(r));
        while i > 0 {
            i -= 1;
            if self.balance(path[i]) == 0 {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Blocks: "keys" (one u32 per node), "nodes" (32-byte musl `struct
    /// node`: key, a[0], a[1], h), and "root" (8 bytes) holding the root.
    pub fn to_case(&self, case: Case) -> Case {
        let n = self.len().max(1);
        let mut nodes = vec![0u8; 32 * n];
        for (i, &h) in self.height.iter().enumerate() {
            put(&mut nodes, 32 * i + 24, &h.to_le_bytes());
        }
        let keys = if self.keys.is_empty() {
            vec![0u8; 4]
        } else {
            words32(&self.keys)
        };
        let mut case = case
            .hex("keys", keys)
            .hex("nodes", nodes)
            .hex("root", vec![0u8; 8]);
        if let Some(root) = self.root {
            case = case.reloc("root", 0, "nodes", 32 * root);
        }
        for i in 0..self.len() {
            case = case.reloc("nodes", 32 * i, "keys", 4 * i);
            for dir in 0..2 {
                if let Some(c) = self.child[i][dir] {
                    case = case.reloc("nodes", 32 * i + 8 + 8 * dir, "nodes", 32 * c);
                }
            }
        }
        case
    }

    pub fn contains(&self, key: u32) -> bool {
        self.keys.contains(&key)
    }
}

fn avl_from(keys: &[u32]) -> Avl {
    let mut tree = Avl::default();
    for &k in keys {
        tree.insert(k);
    }
    tree
}

fn random_avl(r: &mut Rng) -> Avl {
    let n = r.usize_range(0, 40);
    let keys: Vec<u32> = (0..n).map(|_| r.below(100) as u32).collect();
    avl_from(&keys)
}

/// A doubly linked list of `n` 16-byte `{next, prev}` elements in block
/// "elems", linear or circular.
fn queue_case(n: usize, circular: bool) -> Case {
    let mut case = Case::new().hex("elems", vec![0u8; 16 * n.max(1)]);
    for i in 0..n {
        if i + 1 < n {
            case = case.reloc("elems", 16 * i, "elems", 16 * (i + 1));
        } else if circular {
            case = case.reloc("elems", 16 * i, "elems", 0);
        }
        if i > 0 {
            case = case.reloc("elems", 16 * i + 8, "elems", 16 * (i - 1));
        } else if circular {
            case = case.reloc("elems", 8, "elems", 16 * (n - 1));
        }
    }
    case
}

/// musl `ACTION` values (`typedef enum { FIND, ENTER } ACTION`).
const FIND: i32 = 0;
const ENTER: i32 = 1;

/// The key pool every `hsearch` case passes as its first block: the same
/// bytes at the same arena offset in every case, so the key pointers the
/// table keeps from earlier cases still point at the same strings. Each
/// entry is a NUL-terminated key and its offset in the pool; "bc" and "c"
/// are interior pointers into "abc".
struct KeyPool {
    bytes: Vec<u8>,
    entries: Vec<(Vec<u8>, usize)>,
}

impl KeyPool {
    fn new() -> Self {
        let mut keys: Vec<Vec<u8>> = [
            &b""[..],
            b"a",
            b"b",
            b"z",
            b"A",
            // 31*'A'+'a' == 31*'B'+'B': keyhash collisions, two and four long.
            b"Aa",
            b"BB",
            b"AaAa",
            b"AaBB",
            b"BBAa",
            b"BBBB",
            // keyhash reads unsigned char.
            b"\x7f",
            b"\x80",
            b"\xff",
            b"\x80\xff\x7f",
            b"abc",
            b"hsearch",
            b"hsearcH",
        ]
        .iter()
        .map(|key| key.to_vec())
        .collect();
        keys.push(pattern(255, 0));
        for i in 0..40 {
            keys.push(format!("key{i}").into_bytes());
        }
        for i in 0..16 {
            keys.push(format!("rand{i}").into_bytes());
        }
        let mut bytes = Vec::new();
        let mut entries = Vec::new();
        for key in keys {
            assert!(!key.contains(&0), "pool key with a NUL");
            entries.push((key.clone(), bytes.len()));
            bytes.extend_from_slice(&key);
            bytes.push(0);
        }
        let abc = entries
            .iter()
            .find(|(key, _)| key == b"abc")
            .map(|&(_, at)| at)
            .expect("abc");
        entries.push((b"bc".to_vec(), abc + 1));
        entries.push((b"c".to_vec(), abc + 2));
        Self { bytes, entries }
    }

    fn offset(&self, key: &[u8]) -> usize {
        self.entries
            .iter()
            .find(|(entry, _)| entry == key)
            .map(|&(_, at)| at)
            .unwrap_or_else(|| panic!("no pool key {key:?}"))
    }
}

/// Where an `hsearch` case's key string is: a pool entry (its offset), or
/// a copy in the case's own "probe" block, a different address with the
/// same bytes.
#[derive(Clone)]
enum KeySrc {
    Pool(usize),
    Probe(Vec<u8>),
}

/// musl's hsearch table as the plan drives it: the keys it holds, and its
/// `mask` and `used` (starting from `hcreate`'s last case).
struct HTable {
    keys: Vec<Vec<u8>>,
    mask: u64,
    used: u64,
    resizes: usize,
}

impl HTable {
    /// The table `hcreate(nel)` leaves: the smallest power of two from 8
    /// up that is at least `nel`.
    fn new(nel: u64) -> Self {
        let mut size = 8u64;
        while size < nel {
            size *= 2;
        }
        Self {
            keys: Vec::new(),
            mask: size - 1,
            used: 0,
            resizes: 0,
        }
    }

    /// One `hsearch` call on `key`: ENTER of an absent key stores the
    /// pointer, so the key must come from the pool; the table grows as
    /// musl's `resize(2 * used)` does.
    fn call(&mut self, key: &[u8], from_pool: bool, action: i32) {
        assert!(action == FIND || action == ENTER, "action {action}");
        if action == FIND || self.keys.iter().any(|k| k == key) {
            return;
        }
        assert!(from_pool, "ENTER of an absent key from a probe copy");
        self.keys.push(key.to_vec());
        self.used += 1;
        if self.used > self.mask - self.mask / 4 {
            let mut size = 8u64;
            while size < 2 * self.used {
                size *= 2;
            }
            self.mask = size - 1;
            self.resizes += 1;
        }
    }
}

/// One `hsearch(item, action)` case: the pool block, the probe block when
/// the key is a copy, and the 16-byte `ENTRY { char *key; void *data; }`
/// record whose key pointer (and data pointer, NULL when `data` is None)
/// are record relocations.
fn hsearch_case(pool: &KeyPool, key: &KeySrc, data: Option<usize>, action: i32) -> Case {
    let mut case = Case::new().hex("keys", pool.bytes.clone());
    let mut relocs = Vec::new();
    match key {
        KeySrc::Pool(at) => relocs.push((0, "keys", *at)),
        KeySrc::Probe(text) => {
            assert!(!text.contains(&0), "probe key with a NUL");
            let mut bytes = text.clone();
            bytes.push(0);
            bytes.extend_from_slice(b"*******");
            case = case.hex("probe", bytes);
            relocs.push((0, "probe", 0));
        }
    }
    if let Some(at) = data {
        relocs.push((8, "keys", at));
    }
    case.rec_relocs(&[0u8; 16], &relocs).int(action)
}

/// The key bytes of a source.
fn key_bytes(pool: &KeyPool, key: &KeySrc) -> Vec<u8> {
    match key {
        KeySrc::Pool(at) => {
            let end = pool.bytes[*at..]
                .iter()
                .position(|&b| b == 0)
                .expect("NUL-terminated pool key");
            pool.bytes[*at..*at + end].to_vec()
        }
        KeySrc::Probe(text) => text.clone(),
    }
}

/// `hsearch`: runs after `hcreate`'s last case (a live table for `nel`
/// entries) and before `hdestroy`. Boundary cases look up an empty table,
/// enter and find the empty key, colliding keys, high bytes, a 255-byte key,
/// interior pointers, and enough keys to grow the table twice; deterministic
/// cases mix ENTER and FIND over the pool and absent probe strings.
fn hsearch_plan(program: &str, nel: u64) -> ExportPlan {
    let pool = KeyPool::new();
    let mut table = HTable::new(nel);
    let p = |key: &[u8]| KeySrc::Pool(pool.offset(key));
    let q = |key: &[u8]| KeySrc::Probe(key.to_vec());
    let long = pattern(255, 0);

    let mut ops: Vec<(KeySrc, Option<usize>, i32)> = vec![
        (p(b"a"), None, FIND),
        (p(b""), None, FIND),
        (q(b"a"), None, FIND),
        (p(b"a"), None, ENTER),
        (p(b"a"), Some(pool.offset(b"z")), ENTER),
        (q(b"a"), None, FIND),
        (q(b"a"), Some(0), ENTER),
        (p(b""), Some(pool.offset(b"b")), ENTER),
        (q(b""), None, FIND),
        (p(b"b"), None, FIND),
        (p(b"Aa"), None, ENTER),
        (p(b"BB"), Some(pool.bytes.len()), ENTER),
        (q(b"BB"), None, FIND),
        (q(b"Aa"), None, FIND),
        (q(b"AaAa"), None, FIND),
    ];
    for key in [&b"AaAa"[..], b"AaBB", b"BBAa", b"BBBB"] {
        ops.push((p(key), None, ENTER));
    }
    for key in [
        &b"BBBB"[..],
        b"AaBB",
        b"BBAa",
        b"AaAa",
        b"BBB",
        b"Ab",
        b"aa",
    ] {
        ops.push((q(key), None, FIND));
    }
    for key in [&b"\x7f"[..], b"\x80", b"\xff", b"\x80\xff\x7f"] {
        ops.push((p(key), Some(pool.offset(key)), ENTER));
    }
    for key in [&b"\x80\xff"[..], b"\xff", b"\x80\xff\x7f", b"\x7f\x7f"] {
        ops.push((q(key), None, FIND));
    }
    ops.push((p(&long), None, ENTER));
    ops.push((q(&long), None, FIND));
    ops.push((q(&long[..254]), None, FIND));
    ops.push((p(b"abc"), None, ENTER));
    ops.push((p(b"bc"), None, ENTER));
    ops.push((q(b"bc"), None, FIND));
    ops.push((q(b"c"), None, FIND));
    ops.push((p(b"c"), None, ENTER));
    ops.push((p(b"c"), None, FIND));
    ops.push((p(b"hsearch"), None, ENTER));
    ops.push((q(b"hsearcH"), None, FIND));
    ops.push((p(b"hsearcH"), None, ENTER));
    for i in 0..40 {
        let key = format!("key{i}").into_bytes();
        let data = (i % 2 == 0).then(|| pool.offset(&key));
        ops.push((p(&key), data, ENTER));
        // Look up old and new keys right after the insertions that grow
        // the table, and at the end.
        if matches!(i, 6 | 7 | 30 | 31 | 39) {
            for probe in [&b"a"[..], b"", b"BB", b"bc"] {
                ops.push((q(probe), None, FIND));
            }
            ops.push((q(&key), None, FIND));
        }
    }
    for i in (0..40).step_by(3) {
        ops.push((q(format!("key{i}").as_bytes()), None, FIND));
    }
    for key in [&b"key40"[..], b"nokey", b"key", b"rand0"] {
        ops.push((q(key), None, FIND));
    }
    ops.push((p(b"key5"), Some(0), ENTER));

    let mut boundary = Vec::new();
    for (key, data, action) in &ops {
        let text = key_bytes(&pool, key);
        table.call(&text, matches!(key, KeySrc::Pool(_)), *action);
        boundary.push(hsearch_case(&pool, key, *data, *action));
    }
    assert!(
        table.resizes >= 2,
        "the boundary cases grow the table {} times",
        table.resizes
    );

    let absent: Vec<Vec<u8>> = [&b"key40"[..], b"nokey", b"Ab", b"BBB", b"rand", b"\x80\x80"]
        .iter()
        .map(|key| key.to_vec())
        .collect();
    export(program, "musl_hsearch", boundary, DETERMINISTIC, |r| {
        let data = r.chance(1, 2).then(|| r.usize_range(0, pool.bytes.len()));
        let mut action = if r.chance(1, 2) { ENTER } else { FIND };
        let key = if r.chance(3, 4) {
            let (text, at) = pool.entries[r.usize_range(0, pool.entries.len() - 1)].clone();
            let present = table.keys.contains(&text);
            if r.chance(1, 4) && (action == FIND || present) {
                KeySrc::Probe(text)
            } else {
                KeySrc::Pool(at)
            }
        } else {
            action = FIND;
            KeySrc::Probe(absent[r.usize_range(0, absent.len() - 1)].clone())
        };
        let text = key_bytes(&pool, &key);
        table.call(&text, matches!(key, KeySrc::Pool(_)), action);
        hsearch_case(&pool, &key, data, action)
    })
}

pub fn search() -> ProgramPlan {
    const P: &str = "ord_musl_search";
    let mut exports = Vec::new();

    // hcreate: each call replaces the table (the previous one stays
    // allocated); the sizes whose table cannot be allocated fail cleanly.
    let mut b: Vec<Case> = [
        0u64,
        1,
        7,
        8,
        9,
        16,
        100,
        1000,
        1 << 20,
        1 << 40,
        1 << 62,
        1 << 63,
        (1 << 63) + 1,
        u64::MAX,
        8,
    ]
    .iter()
    .map(|&n| Case::new().int(n))
    .collect();
    let live = 32u64;
    b.push(Case::new().int(live));
    exports.push(fixed(P, "musl_hcreate", b));
    // hsearch runs on the table hcreate's last case leaves, before
    // hdestroy frees it.
    exports.push(hsearch_plan(P, live));
    exports.push(fixed(P, "musl_hdestroy", vec![Case::new(), Case::new()]));

    // insque(element, pred): pred NULL, or an element of a linear or
    // circular list; the inserted element is a separate block.
    let mut b = Vec::new();
    b.push(Case::new().fill("e", &[0xa5], 16).ptr("e", 0).null());
    for (n, circular, at) in [
        (1usize, false, 0usize),
        (3, false, 0),
        (3, false, 1),
        (3, false, 2),
        (1, true, 0),
        (4, true, 3),
        (8, false, 7),
    ] {
        let case = queue_case(n, circular).fill("e", &[0xa5], 16);
        b.push(case.ptr("e", 0).ptr("elems", 16 * at));
    }
    exports.push(fixed(P, "musl_insque", b));

    let mut b = Vec::new();
    b.push(Case::new().hex("e", vec![0u8; 16]).ptr("e", 0));
    for (n, circular, at) in [
        (2usize, false, 0usize),
        (2, false, 1),
        (3, false, 1),
        (5, false, 4),
        (5, false, 0),
        (3, true, 0),
        (3, true, 2),
        (1, true, 0),
        (8, false, 3),
    ] {
        b.push(queue_case(n, circular).ptr("elems", 16 * at));
    }
    exports.push(fixed(P, "musl_remque", b));

    let mut shapes = Rng::new(derived_seed(P, "trees/boundary"));
    let fixed_trees: Vec<Avl> = vec![
        Avl::default(),
        avl_from(&[5]),
        avl_from(&[1, 2, 3]),
        avl_from(&[3, 2, 1]),
        avl_from(&[1, 3, 2]),
        avl_from(&(0..31).collect::<Vec<u32>>()),
        avl_from(&(0..40).rev().collect::<Vec<u32>>()),
        avl_from(&[50, 25, 75, 10, 30, 60, 90, 5, 15, 27, 35]),
        random_avl(&mut shapes),
        random_avl(&mut shapes),
    ];

    let probe = |case: Case, key: u32| case.hex("probe", le32(key).to_vec()).ptr("probe", 0);
    let cmp = |case: Case| case.callback("cmp", Callback::CompareU32).cb("cmp");

    // tdelete(key, rootp, cmp): only keys that are not in the tree (deleting
    // a present key frees a node, and these nodes are not heap blocks).
    let mut b = vec![cmp(probe(Case::new(), 1).null())];
    for tree in &fixed_trees {
        for key in [0u32, 100, 13, 1000, u32::MAX] {
            if tree.contains(key) {
                continue;
            }
            b.push(cmp(tree.to_case(probe(Case::new(), key)).ptr("root", 0)));
        }
    }
    exports.push(export(P, "musl_tdelete", b, DETERMINISTIC, |r| {
        let tree = random_avl(r);
        let mut key = r.below(120) as u32;
        while tree.contains(key) {
            key += 100;
        }
        cmp(tree.to_case(probe(Case::new(), key)).ptr("root", 0))
    }));

    // tdestroy(root, freekey): only the empty tree (a non-empty one frees
    // its nodes, which are not heap blocks).
    let freekey = Case::new()
        .null()
        .callback("freekey", Callback::Record(None))
        .cb("freekey");
    exports.push(fixed(
        P,
        "musl_tdestroy",
        vec![Case::new().null().null(), freekey],
    ));

    let mut b = vec![cmp(probe(Case::new(), 1).null())];
    for tree in &fixed_trees {
        let mut keys: Vec<u32> = tree.keys.iter().copied().take(4).collect();
        keys.extend([0u32, 100, u32::MAX, 26]);
        for key in keys {
            b.push(cmp(tree.to_case(probe(Case::new(), key)).ptr("root", 0)));
        }
    }
    exports.push(export(P, "musl_tfind", b, DETERMINISTIC, |r| {
        let tree = random_avl(r);
        let key = if !tree.is_empty() && r.chance(1, 2) {
            tree.keys[r.usize_range(0, tree.len() - 1)]
        } else {
            r.below(120) as u32
        };
        cmp(tree.to_case(probe(Case::new(), key)).ptr("root", 0))
    }));

    // tsearch: present keys return the node; absent keys allocate a node
    // through the interposed heap and rebalance the tree in place.
    let mut b = vec![cmp(probe(Case::new(), 1).null())];
    for tree in &fixed_trees {
        let mut keys: Vec<u32> = tree.keys.iter().copied().take(3).collect();
        keys.extend([0u32, 100, u32::MAX, 26, 41]);
        for key in keys {
            b.push(cmp(tree.to_case(probe(Case::new(), key)).ptr("root", 0)));
        }
    }
    exports.push(export(P, "musl_tsearch", b, DETERMINISTIC, |r| {
        let tree = random_avl(r);
        let key = if !tree.is_empty() && r.chance(1, 3) {
            tree.keys[r.usize_range(0, tree.len() - 1)]
        } else {
            r.below(120) as u32
        };
        cmp(tree.to_case(probe(Case::new(), key)).ptr("root", 0))
    }));

    // twalk(root, action): root is the root node itself.
    let action = |case: Case| case.callback("action", Callback::Record(None)).cb("action");
    let mut b = vec![action(Case::new().null())];
    for tree in fixed_trees.iter().skip(1) {
        let root = tree.root.expect("non-empty");
        b.push(action(tree.to_case(Case::new()).ptr("nodes", 32 * root)));
    }
    exports.push(export(P, "musl_twalk", b, DETERMINISTIC, |r| {
        let mut tree = random_avl(r);
        if tree.is_empty() {
            tree.insert(7);
        }
        let root = tree.root.expect("non-empty");
        action(tree.to_case(Case::new()).ptr("nodes", 32 * root))
    }));

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE_MUSL} Exports run in this order: hcreate's last case leaves a live table for 32 entries, hsearch runs on it, and hdestroy frees it. hsearch's ENTRY argument is a 16-byte record whose key and data pointers are record relocations, and its action is FIND (0) or ENTER (1). Every hsearch case's first block is the same key pool (NUL-terminated keys) at the same arena offset, so the key pointers the table keeps stay valid in later cases; a key copied into a case's probe block is only looked up, or entered while already present, so it is never stored. The keys grow the table twice (used above mask - mask/4). Trees are built by an exact port of musl's tsearch insertion (keys compared as uint32_t by compare_u32), so shapes and heights are API-reachable. tdelete only gets absent keys and tdestroy only the empty tree, since their nodes would otherwise be freed and plan nodes are not heap blocks. musl___tsearch_balance has no plan (UNPLANNED in tools/generate.rs)."
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// ord_musl_prng
// ---------------------------------------------------------------------------

/// musl random.c state: `n` words after a header word (n, i, j).
fn random_state(seed: u32, n: usize, steps: usize) -> Vec<u8> {
    let mut x = vec![0u32; n.max(1)];
    let (mut i, mut j) = (0usize, 0usize);
    if n == 0 {
        x[0] = seed;
        let mut v = seed;
        for _ in 0..steps {
            v = (1_103_515_245u32.wrapping_mul(v).wrapping_add(12345)) & 0x7fff_ffff;
        }
        x[0] = v;
    } else {
        i = if n == 31 || n == 7 { 3 } else { 1 };
        let mut s = u64::from(seed);
        for word in x.iter_mut() {
            s = 6_364_136_223_846_793_005u64.wrapping_mul(s).wrapping_add(1);
            *word = (s >> 32) as u32;
        }
        x[0] |= 1;
        for _ in 0..steps {
            x[i] = x[i].wrapping_add(x[j]);
            i = (i + 1) % n;
            j = (j + 1) % n;
        }
    }
    let header = ((n as u32) << 16) | ((i as u32) << 8) | j as u32;
    let mut out = le32(header).to_vec();
    out.extend(words32(&x[..n.max(1)]));
    out
}

const SLOT: usize = 288;

pub fn prng() -> ProgramPlan {
    const P: &str = "ord_musl_prng";
    let mut exports = Vec::new();
    let shorts = |v: &[u16]| -> Vec<u8> { v.iter().flat_map(|w| w.to_le_bytes()).collect() };

    let mut b = Vec::new();
    for (xi, lc) in [
        ([0u16, 0, 0], [0xe66d, 0xdeec, 0x5, 0xb]),
        ([0x330e, 0x1234, 0xabcd], [0xe66d, 0xdeec, 0x5, 0xb]),
        ([0xffff, 0xffff, 0xffff], [0xffff, 0xffff, 0xffff, 0xffff]),
        ([1, 0, 0], [1, 0, 0, 0]),
        ([0, 0, 0x8000], [0, 0, 0, 0xffff]),
        ([0x1234, 0x5678, 0x9abc], [0, 0, 0, 0]),
    ] {
        b.push(
            Case::new()
                .hex("xi", shorts(&xi))
                .hex("lc", shorts(&lc))
                .ptr("xi", 0)
                .ptr("lc", 0),
        );
    }
    exports.push(export(P, "musl___rand48_step", b, DETERMINISTIC, |r| {
        let xi: Vec<u16> = (0..3).map(|_| r.next_u64() as u16).collect();
        let lc: Vec<u16> = (0..4).map(|_| r.next_u64() as u16).collect();
        Case::new()
            .hex("xi", shorts(&xi))
            .hex("lc", shorts(&lc))
            .ptr("xi", 0)
            .ptr("lc", 0)
    }));

    // lcong48 sets all seven words; the last case restores the standard
    // multiplier and addend for the calls that follow.
    let mut b = Vec::new();
    for p in [
        [0u16, 0, 0, 0, 0, 0, 0],
        [0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff],
        [1, 2, 3, 5, 0, 0, 1],
        [0x330e, 0xabcd, 0x1234, 0xe66d, 0xdeec, 0x5, 0xb],
    ] {
        b.push(Case::new().hex("p", shorts(&p)).ptr("p", 0));
    }
    exports.push(fixed(P, "musl_lcong48", b));

    for name in ["musl_nrand48", "musl_jrand48"] {
        let mut b = Vec::new();
        for s in [
            [0u16, 0, 0],
            [0xffff, 0xffff, 0xffff],
            [0x330e, 0, 0],
            [0x1234, 0x5678, 0x9abc],
            [0, 0x8000, 0x7fff],
        ] {
            b.push(Case::new().hex("s", shorts(&s)).ptr("s", 0));
        }
        exports.push(export(P, name, b, DETERMINISTIC, |r| {
            let s: Vec<u16> = (0..3).map(|_| r.next_u64() as u16).collect();
            Case::new().hex("s", shorts(&s)).ptr("s", 0)
        }));
    }
    for name in ["musl_lrand48", "musl_mrand48"] {
        exports.push(fixed(P, name, (0..40).map(|_| Case::new()).collect()));
    }

    let mut b = Vec::new();
    for s in [
        [0u16, 0, 0],
        [0xffff, 0xffff, 0xffff],
        [0x330e, 0x1234, 0xabcd],
    ] {
        b.push(Case::new().hex("s", shorts(&s)).ptr("s", 0));
    }
    exports.push(fixed(P, "musl_seed48", b));
    let b = i32_edges()
        .into_iter()
        .chain([-1, 0x10000, -0x10000])
        .map(|v| Case::new().int(v))
        .collect();
    exports.push(fixed(P, "musl_srand48", b));

    // srand then rand: rand's sequence follows the last srand.
    let b = I32_EDGES
        .iter()
        .chain(&[12345u32])
        .map(|&v| Case::new().int(v))
        .collect();
    exports.push(fixed(P, "musl_srand", b));
    exports.push(fixed(
        P,
        "musl_rand",
        (0..64).map(|_| Case::new()).collect(),
    ));

    let mut b: Vec<Case> = I32_EDGES
        .iter()
        .map(|&s| Case::new().hex("seed", le32(s).to_vec()).ptr("seed", 0))
        .collect();
    b.push(Case::new().hex("seed", le32(12345).to_vec()).ptr("seed", 0));
    exports.push(export(P, "musl_rand_r", b, DETERMINISTIC, |r| {
        Case::new()
            .hex("seed", le32(r.next_u32()).to_vec())
            .ptr("seed", 0)
    }));

    // srandom then random, over musl's static state.
    let b = I32_EDGES
        .iter()
        .chain(&[1u32])
        .map(|&v| Case::new().int(v))
        .collect();
    exports.push(fixed(P, "musl_srandom", b));
    exports.push(fixed(
        P,
        "musl_random",
        (0..64).map(|_| Case::new()).collect(),
    ));

    // initstate and setstate leave musl's state pointer in the state the
    // case passed. Every such case has two 288-byte slots at the same arena
    // offsets; the state argument is always the slot the pointer does not
    // refer to, so the old state's header that both calls write lands in
    // the other slot, which is memory of the current case.
    let mut current: Option<usize> = None;
    let slots = ["slot_a", "slot_b"];
    let slot_case = |current: Option<usize>, state: Option<Vec<u8>>| -> (Case, usize) {
        let use_slot = usize::from(current == Some(0));
        let mut case = Case::new();
        for (k, name) in slots.iter().enumerate() {
            match (&state, k == use_slot) {
                (Some(bytes), true) => case = case.hex(name, pad(bytes, SLOT)),
                _ => case = case.fill(name, &[0xa5], SLOT),
            }
        }
        (case, use_slot)
    };
    let mut b = Vec::new();
    for (seed, size) in [
        (1u32, 0u64),
        (1, 7),
        (1, 8),
        (2, 31),
        (3, 32),
        (4, 63),
        (5, 64),
        (6, 127),
        (7, 128),
        (8, 255),
        (9, 256),
        (u32::MAX, 288),
        (0, 100),
        (0x8000_0000, 40),
    ] {
        let (case, slot) = slot_case(current, None);
        b.push(case.int(seed).ptr(slots[slot], 0).int(size));
        if size >= 8 {
            current = Some(slot);
        }
    }
    let initstate = fixed(P, "musl_initstate", b);

    let mut b = Vec::new();
    for (seed, n, steps) in [
        (1u32, 31usize, 0usize),
        (1, 31, 5),
        (2, 7, 0),
        (2, 7, 13),
        (3, 15, 2),
        (4, 63, 100),
        (5, 0, 0),
        (6, 0, 3),
        (u32::MAX, 31, 31),
        (0, 63, 0),
    ] {
        let (case, slot) = slot_case(current, Some(random_state(seed, n, steps)));
        b.push(case.ptr(slots[slot], 0));
        current = Some(slot);
    }
    let setstate = fixed(P, "musl_setstate", b);
    exports.push(initstate);
    exports.push(setstate);

    ProgramPlan {
        id: P,
        notes: format!(
            "{NOTE_MUSL} Exports run in this order and share musl's static generator state, so each sequence (lcong48 then nrand48 and lrand48, srand then rand, srandom then random) continues from the cases before it. initstate and setstate cases keep musl's state pointer on a slot at a fixed arena offset of the current case (two 288-byte slots, alternating); setstate only gets states musl's own initstate and random produce. Nothing runs random after them."
        ),
        exports,
    }
}
