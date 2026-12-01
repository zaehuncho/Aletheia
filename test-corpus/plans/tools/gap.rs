//! Plans for the seven in-repo gap programs (`test-corpus/programs/
//! ord_gap_*`). Every case keeps the routine's "Input domain" comment: a
//! parameter that sizes a buffer never exceeds the memory the case
//! supplies, lists are acyclic and NULL-terminated, trees are trees, and
//! `find_sorted_u32` gets sorted input. Pointer parameters are declared as
//! fixed-size buffers in program.json, so every block is at least that
//! size.

use super::*;

const NOTES_GAP: &str = "Gap routine plan (corpus WP7). Every case respects the routine's Input domain comment in its source file and is defined behaviour in C (test-corpus/plans/README.md). Buffer parameters get blocks of at least the size program.json declares; size and index parameters stay within the blocks they describe.";

fn notes(extra: &str) -> String {
    format!("{NOTES_GAP} {extra}")
}

/// A pointer case helper: `block` of exactly `size` bytes holding `bytes`
/// (zero padded), passed at offset 0.
fn buf(case: Case, name: &str, bytes: &[u8], size: usize) -> Case {
    case.hex(name, pad(bytes, size)).ptr(name, 0)
}

/// An out-buffer of `size` bytes filled with 0xa5, passed at offset 0.
fn out(case: Case, name: &str, size: usize) -> Case {
    case.fill(name, &[0xa5], size).ptr(name, 0)
}

// ---------------------------------------------------------------------------
// ord_gap_switch
// ---------------------------------------------------------------------------

pub fn switch() -> ProgramPlan {
    const P: &str = "ord_gap_switch";
    let mut exports = Vec::new();

    let mut b: Vec<Case> = (0..=12u32).map(|v| Case::new().int(v)).collect();
    b.extend(
        I32_EDGES
            .iter()
            .filter(|&&v| v > 12)
            .map(|&v| Case::new().int(v)),
    );
    exports.push(export(P, "opcode_cost", b, DETERMINISTIC, |r| {
        let v = if r.chance(1, 2) {
            r.below(16) as u32
        } else {
            r.next_u32()
        };
        Case::new().int(v)
    }));

    let labels = [
        100, 101, 200, 201, 202, 204, 301, 302, 304, 307, 308, 400, 401, 403, 404, 409, 429, 500,
        502, 503, 504,
    ];
    let near = [
        -1, 0, 99, 102, 199, 203, 205, 300, 303, 305, 306, 309, 399, 402, 405, 408, 410, 428, 430,
        499, 501, 505, 600,
    ];
    let mut b: Vec<Case> = labels
        .iter()
        .chain(near.iter())
        .map(|&v| Case::new().int(v))
        .collect();
    b.extend(
        i32_edges()
            .into_iter()
            .filter(|v| !(0..=10).contains(v))
            .map(|v| Case::new().int(v)),
    );
    exports.push(export(P, "http_status_class", b, DETERMINISTIC, |r| {
        let v = if r.chance(3, 4) {
            r.range(0, 700) as i32
        } else {
            r.i32_mixed()
        };
        Case::new().int(v)
    }));

    let mut b = Vec::new();
    for month in -1..=14 {
        for leap in [0, 1] {
            b.push(Case::new().int(month).int(leap));
        }
    }
    for (month, leap) in [
        (i32::MIN, 0),
        (i32::MAX, 1),
        (3, -1),
        (3, 2),
        (12, i32::MIN),
        (2, i32::MAX),
    ] {
        b.push(Case::new().int(month).int(leap));
    }
    exports.push(export(P, "days_before_month", b, DETERMINISTIC, |r| {
        let month = if r.chance(3, 4) {
            r.range(-2, 15) as i32
        } else {
            r.i32_mixed()
        };
        let leap = if r.chance(1, 2) {
            r.range(0, 1) as i32
        } else {
            r.i32_mixed()
        };
        Case::new().int(month).int(leap)
    }));

    // count_char_classes: text (256-byte buffer), length <= the bytes after
    // the pointer, counts (16 bytes).
    let classes = b" \t\r\n0123456789+-*/%=<>()[]{}azAZ_.,;\x7f\x80\xff\x00";
    let mut b = Vec::new();
    for &len in &[
        0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256,
    ] {
        let text: Vec<u8> = (0..len).map(|i| classes[i % classes.len()]).collect();
        b.push(out(
            buf(Case::new(), "text", &text, 256).int(len as u64),
            "counts",
            16,
        ));
    }
    let all: Vec<u8> = (0..=255u8).collect();
    b.push(out(
        buf(Case::new(), "text", &all, 256).int(256u64),
        "counts",
        16,
    ));
    for offset in 1..=7usize {
        let text: Vec<u8> = (0..256 + offset)
            .map(|i| classes[(i * 7) % classes.len()])
            .collect();
        b.push(out(
            Case::new()
                .hex("text", text)
                .ptr("text", offset)
                .int(256u64),
            "counts",
            16,
        ));
    }
    exports.push(export(P, "count_char_classes", b, DETERMINISTIC, |r| {
        let len = r.usize_range(0, 256);
        let text = if r.chance(1, 4) {
            r.bytes(256)
        } else {
            r.text(classes, 256)
        };
        out(
            buf(Case::new(), "text", &text, 256).int(len as u64),
            "counts",
            16,
        )
    }));

    let groups = [0u32, 1, 2, 3, 6, 7, 8, u32::MAX];
    let codes = [
        0u32,
        1,
        2,
        3,
        4,
        9,
        0x10,
        0x20,
        0x40,
        0x80,
        0xff,
        0x100,
        u32::MAX,
    ];
    let mut b = Vec::new();
    for &g in &groups {
        for &c in &codes {
            b.push(Case::new().int(g).int(c));
        }
    }
    exports.push(export(P, "command_weight", b, DETERMINISTIC, |r| {
        let g = if r.chance(3, 4) {
            r.below(9) as u32
        } else {
            r.next_u32()
        };
        let c = if r.chance(1, 2) {
            r.pick(&codes)
        } else {
            r.u32_mixed()
        };
        Case::new().int(g).int(c)
    }));

    let samples: [&[u8]; 18] = [
        b"", b"r", b"rwx", b"r,w x", b"-rwx", b"rw-x", b"!", b"r#w", b"r\0w", b"q", b"rwx!-r",
        b" , ", b"R", b"x,x,x,x", b"--", b"#", b"\0", b"w!r!x!",
    ];
    let mut b = Vec::new();
    for s in samples {
        b.push(buf(Case::new(), "text", s, 256).int(s.len() as u64));
    }
    let long: Vec<u8> = b"rwx,".iter().copied().cycle().take(256).collect();
    b.push(buf(Case::new(), "text", &long, 256).int(256u64));
    b.push(buf(Case::new(), "text", b"rwx", 256).int(0u64));
    b.push(buf(Case::new(), "text", b"rwxq", 256).int(3u64));
    exports.push(export(P, "parse_mode_flags", b, DETERMINISTIC, |r| {
        let alphabet = b"rwx-!, rwxrwx#q\0";
        let len = r.usize_range(0, 48);
        let text = r.text(alphabet, len);
        buf(Case::new(), "text", &text, 256).int(len as u64)
    }));

    // run_stack_machine: code (256 bytes), length <= 256, stack (256 bytes =
    // 64 words), capacity <= 64.
    let programs: [(&[u8], u32); 22] = [
        (b"", 8),
        (&[0], 8),
        (&[1, 5, 0], 8),
        (&[1, 2, 1, 3, 2, 0], 8),
        (&[1, 7, 1, 3, 3, 0], 8),
        (&[1, 0xff, 1, 0x80, 4, 0], 8),
        (&[1, 9, 5, 4, 5, 4, 0], 8),
        (&[1, 1, 1, 2, 6, 3, 0], 8),
        (&[1, 0, 7, 2, 1, 9, 1, 4, 0], 8),
        (&[1, 1, 7, 2, 1, 9, 1, 4, 0], 8),
        (&[1, 0, 7, 200, 0], 8),
        (&[1, 1, 1, 2], 1),
        (&[1, 1, 5], 1),
        (&[2], 8),
        (&[5], 8),
        (&[8], 8),
        (&[7], 8),
        (&[1, 0, 7], 8),
        (&[1], 8),
        (&[9], 8),
        (&[1, 3, 8, 0], 0),
        (&[1, 1, 1, 2, 1, 3, 1, 4, 2, 2, 2, 0], 64),
    ];
    let mut b = Vec::new();
    for (code, capacity) in programs {
        let case = buf(Case::new(), "code", code, 256).int(code.len() as u64);
        b.push(out(case, "stack", 256).int(capacity));
    }
    // Pushes until the stack is full, then one more.
    let mut fill = Vec::new();
    for i in 0..65u8 {
        fill.extend_from_slice(&[1, i]);
    }
    fill.push(0);
    let case = buf(Case::new(), "code", &fill, 256).int(fill.len() as u64);
    b.push(out(case, "stack", 256).int(64u32));
    // A length shorter than the code.
    let case = buf(Case::new(), "code", &[1, 5, 1, 6, 2, 0], 256).int(3u64);
    b.push(out(case, "stack", 256).int(8u32));
    exports.push(export(P, "run_stack_machine", b, DETERMINISTIC, |r| {
        let mut code = Vec::new();
        let ops = r.usize_range(1, 40);
        for _ in 0..ops {
            let op = r.below(10) as u8;
            code.push(op);
            if op == 1 || op == 7 {
                code.push(if op == 7 {
                    r.below(8) as u8
                } else {
                    r.next_u64() as u8
                });
            }
        }
        if r.chance(3, 4) {
            code.push(0);
        }
        let capacity = r.range(0, 64) as u32;
        let case = buf(Case::new(), "code", &code, 256).int(code.len() as u64);
        out(case, "stack", 256).int(capacity)
    }));

    let names: [&[u8]; 34] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec", b"Jux", b"Ju", b"J", b"", b"Ma", b"Max", b"Mbr", b"Ap", b"Apx", b"Aux", b"Au",
        b"Axg", b"jan", b"Fe", b"Fex", b"Sex", b"Ocx", b"Nox", b"Dex", b"X", b"Ja", b"Janu",
    ];
    let mut b = Vec::new();
    for name in names {
        // NUL-terminated; "Janu" needs a fifth byte for its terminator.
        let size = (name.len() + 1).max(4);
        b.push(Case::new().hex("name", cstr(name, size)).ptr("name", 0));
    }
    exports.push(export(P, "month_from_abbrev", b, DETERMINISTIC, |r| {
        let letters = b"JFMASONDaeuprnlygbtcovx";
        let len = r.usize_range(0, 3);
        let name = r.text(letters, len);
        Case::new().hex("name", cstr(&name, 4)).ptr("name", 0)
    }));

    ProgramPlan {
        id: P,
        notes: notes(
            "month_from_abbrev gets NUL-terminated names; texts and code are lengths within their 256-byte blocks; run_stack_machine capacity is at most the 64 words of its stack block.",
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// ord_gap_loops
// ---------------------------------------------------------------------------

pub fn loops() -> ProgramPlan {
    const P: &str = "ord_gap_loops";
    let mut exports = Vec::new();

    let texts: [&[u8]; 16] = [
        b"0",
        b"7",
        b"42",
        b"4294967295",
        b"4294967296",
        b"4294967300",
        b"429496729",
        b"0004294967295",
        b"99999999999999999999999999999999",
        b"",
        b"abc",
        b"12a",
        b"007",
        b"-5",
        b" 5",
        b"9:",
    ];
    let mut b = Vec::new();
    for text in texts {
        b.push(out(
            buf(Case::new(), "text", text, 32).int(text.len() as u64),
            "out",
            4,
        ));
    }
    b.push(out(
        buf(Case::new(), "text", b"123456", 32).int(3u64),
        "out",
        4,
    ));
    b.push(out(
        buf(Case::new(), "text", b"123456", 32).int(0u64),
        "out",
        4,
    ));
    exports.push(export(P, "parse_decimal_u32", b, DETERMINISTIC, |r| {
        let len = r.usize_range(0, 32);
        let text = r.text(b"0123456789012345678901234567x ", len);
        out(
            buf(Case::new(), "text", &text, 32).int(len as u64),
            "out",
            4,
        )
    }));

    let mut b = Vec::new();
    for &len in &[
        0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256,
    ] {
        let data: Vec<u8> = (0..256).map(|i| (i * 37 % 255 + 1) as u8).collect();
        b.push(buf(Case::new(), "data", &data, 256).int(len as u64));
    }
    for zero_at in [0usize, 1, 100, 255] {
        let mut data: Vec<u8> = (0..256).map(|i| (i % 250 + 3) as u8).collect();
        data[zero_at] = 0;
        b.push(buf(Case::new(), "data", &data, 256).int(256u64));
    }
    b.push(buf(Case::new(), "data", &[0xff; 256], 256).int(256u64));
    exports.push(export(P, "checksum_until_zero", b, DETERMINISTIC, |r| {
        let mut data = r.bytes(256);
        if r.chance(1, 2) {
            for byte in &mut data {
                if *byte == 0 {
                    *byte = 1;
                }
            }
        }
        buf(Case::new(), "data", &data, 256).int(r.usize_range(0, 256) as u64)
    }));

    // find_pair_with_sum: values (64 words), count <= 64, pair (8 bytes).
    let mut b = Vec::new();
    let shapes: [(&[i32], i32); 10] = [
        (&[], 0),
        (&[5], 10),
        (&[5, 5], 10),
        (&[1, 2, 3, 4], 7),
        (&[1, 2, 3, 4], 8),
        (&[i32::MAX, i32::MAX], -2),
        (&[i32::MIN, i32::MIN], 0),
        (&[i32::MIN, i32::MAX], -1),
        (&[-1, 0, 1], 0),
        (&[3, 9, 27, 81], 108),
    ];
    for (values, target) in shapes {
        let case = buf(Case::new(), "values", &words_i32(values), 256).int(values.len() as u64);
        b.push(out(case.int(target), "pair", 8));
    }
    let ramp: Vec<i32> = (0..64).collect();
    for target in [125, 1, 0, 200] {
        let case = buf(Case::new(), "values", &words_i32(&ramp), 256).int(64u64);
        b.push(out(case.int(target), "pair", 8));
    }
    exports.push(export(P, "find_pair_with_sum", b, DETERMINISTIC, |r| {
        let count = r.usize_range(0, 64);
        let small = r.chance(1, 2);
        let values: Vec<i32> = (0..64)
            .map(|_| {
                if small {
                    r.range(-20, 20) as i32
                } else {
                    r.i32_mixed()
                }
            })
            .collect();
        let target = if count >= 2 && r.chance(1, 2) {
            let i = r.usize_range(0, count - 1);
            let j = r.usize_range(0, count - 1);
            (i64::from(values[i]) + i64::from(values[j])) as i32
        } else {
            r.i32_mixed()
        };
        let case = buf(Case::new(), "values", &words_i32(&values), 256).int(count as u64);
        out(case.int(target), "pair", 8)
    }));

    // matrix_find: cells (256 words), rows * cols <= 256.
    let mut b = Vec::new();
    let cells: Vec<i32> = (0..256).map(|i| i * 3 - 100).collect();
    for (rows, cols, wanted) in [
        (0u32, 0u32, 0i32),
        (0, 256, -100),
        (256, 0, -100),
        (1, 1, -100),
        (1, 1, 5),
        (16, 16, 665),
        (16, 16, 666),
        (16, 16, -100),
        (8, 32, 200),
        (32, 8, 200),
        (2, 128, 664),
        (256, 1, 662),
        (3, 5, 0),
        (5, 3, 41),
    ] {
        let case = buf(Case::new(), "cells", &words_i32(&cells), 1024)
            .int(rows)
            .int(cols)
            .int(wanted);
        b.push(out(out(case, "row", 4), "col", 4));
    }
    exports.push(export(P, "matrix_find", b, DETERMINISTIC, |r| {
        let rows = r.range(0, 16) as u32;
        let cols = r.range(0, 16) as u32;
        let cells: Vec<i32> = (0..256).map(|_| r.range(-8, 8) as i32).collect();
        let wanted = r.range(-9, 9) as i32;
        let case = buf(Case::new(), "cells", &words_i32(&cells), 1024)
            .int(rows)
            .int(cols)
            .int(wanted);
        out(out(case, "row", 4), "col", 4)
    }));

    // scan_frame: buffer (256 bytes), length <= 256, payload_length (4).
    let frames: [&[u8]; 16] = [
        b"",
        &[0x7e],
        &[0x7e, 1, 2],
        &[0x7e, 1, 2, 0],
        &[0x7e, 1, 2, 0, 0xaa, 0xbb],
        &[0x7e, 1, 0, 0],
        &[0x7e, 1, 0, 0, 0x7e, 1, 1, 0, 9],
        &[0x7e, 0x7e, 0x7e, 1, 1, 0, 5],
        &[1, 2, 3, 0x7e, 9, 3, 0, 1, 2, 3],
        &[0x7e, 9, 0xff, 0xff, 1],
        &[0x7e, 9, 4, 0, 1, 2, 3],
        &[0x7e, 9, 4, 0, 1, 2, 3, 4],
        &[5, 5, 5, 5],
        &[0x7e, 0x7e],
        &[0x7e, 0x7e, 0x7e],
        &[0, 0x7e, 0x7d, 1, 0, 0xee],
    ];
    let mut b = Vec::new();
    for frame in frames {
        let case = buf(Case::new(), "buffer", frame, 256).int(frame.len() as u64);
        b.push(out(case, "payload", 4));
    }
    let mut big = vec![0x11u8; 256];
    put(&mut big, 0, &[0x7e, 0, 0xfc, 0]);
    let case = buf(Case::new(), "buffer", &big, 256).int(256u64);
    b.push(out(case, "payload", 4));
    exports.push(export(P, "scan_frame", b, DETERMINISTIC, |r| {
        let mut data = r.text(&[0x7e, 0x7e, 0, 1, 2, 3, 0x55], 64);
        if r.chance(1, 2) {
            let at = r.usize_range(0, 56);
            let size = r.range(0, 8) as u8;
            put(&mut data, at, &[0x7e, 0x33, size, 0]);
        }
        let len = r.usize_range(0, 64);
        let case = buf(Case::new(), "buffer", &data, 256).int(len as u64);
        out(case, "payload", 4)
    }));

    // decode_hex: text (256), length <= 256, out (128), capacity <= 128.
    let texts: [(&[u8], u64); 14] = [
        (b"", 0),
        (b"", 128),
        (b"0", 128),
        (b"00", 128),
        (b"ff", 128),
        (b"FF", 128),
        (b"aBcD09", 128),
        (b"0g", 128),
        (b"g0", 128),
        (b"12345", 128),
        (b"0102030405", 2),
        (b"0102030405", 5),
        (b"0102030405", 4),
        (b"01 2", 128),
    ];
    let mut b = Vec::new();
    for (text, capacity) in texts {
        let case = buf(Case::new(), "text", text, 256).int(text.len() as u64);
        b.push(out(case, "out", 128).int(capacity));
    }
    let long: Vec<u8> = b"0123456789abcdef"
        .iter()
        .copied()
        .cycle()
        .take(256)
        .collect();
    for (len, capacity) in [(256u64, 128u64), (256, 127), (254, 128), (256, 0)] {
        let case = buf(Case::new(), "text", &long, 256).int(len);
        b.push(out(case, "out", 128).int(capacity));
    }
    let mut bad = long.clone();
    bad[200] = b'x';
    let case = buf(Case::new(), "text", &bad, 256).int(256u64);
    b.push(out(case, "out", 128).int(128u64));
    exports.push(export(P, "decode_hex", b, DETERMINISTIC, |r| {
        let len = r.usize_range(0, 64);
        let text = r.text(b"0123456789abcdefABCDEF0123456789z", len);
        let capacity = r.range(0, 128) as u64;
        let case = buf(Case::new(), "text", &text, 256).int(len as u64);
        out(case, "out", 128).int(capacity)
    }));

    let mut b = Vec::new();
    for &count in &[
        0u64, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256,
    ] {
        b.push(
            Case::new()
                .fill("words", &[0x5a, 0xa5, 0xc3, 0x3c], 1024)
                .ptr("words", 0)
                .int(count),
        );
    }
    for offset in 1..=3usize {
        b.push(
            Case::new()
                .fill("words", &[0x77], 1024 + 4 * offset)
                .ptr("words", 4 * offset)
                .int(255u64),
        );
    }
    exports.push(export(P, "clear_words", b, DETERMINISTIC, |r| {
        let pattern = r.bytes_in(1, 16);
        Case::new()
            .fill("words", &pattern, 1024)
            .ptr("words", 0)
            .int(r.range(0, 256) as u64)
    }));

    // copy_block: dst and src are separate 4096-byte blocks (restrict).
    let mut b = Vec::new();
    for &count in &LENGTHS {
        b.push(
            Case::new()
                .fill("dst", &[0xa5], 4096)
                .fill("src", b"0123456789abc", 4096)
                .ptr("dst", 0)
                .ptr("src", 0)
                .int(count as u64),
        );
    }
    b.push(
        Case::new()
            .fill("dst", &[0xa5], 4096)
            .fill("src", b"0123456789abc", 4096)
            .ptr("dst", 0)
            .ptr("src", 0)
            .int(4096u64),
    );
    for offset in 1..=7usize {
        b.push(
            Case::new()
                .fill("dst", &[0xa5], 4096 + 8)
                .fill("src", b"ABCDEFGHIJKLM", 4096 + 8)
                .ptr("dst", 8 - offset)
                .ptr("src", offset)
                .int(4096u64),
        );
    }
    exports.push(export(P, "copy_block", b, DETERMINISTIC, |r| {
        let count = if r.chance(1, 2) {
            r.range(0, 128)
        } else {
            r.range(0, 4096)
        } as u64;
        let pattern = r.bytes_in(1, 16);
        let doff = r.usize_range(0, 7);
        let soff = r.usize_range(0, 7);
        Case::new()
            .fill("dst", &[0xa5], 4096 + doff)
            .fill("src", &pattern, 4096 + soff)
            .ptr("dst", doff)
            .ptr("src", soff)
            .int(count)
    }));

    ProgramPlan {
        id: P,
        notes: notes(
            "copy_block's dst and src are always separate blocks, as restrict requires; matrix_find keeps rows * cols within its 256 words.",
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// ord_gap_recursion
// ---------------------------------------------------------------------------

/// A tree in the 12-byte node layout of recursion.c: `nodes` used nodes
/// whose links form a tree rooted at the returned index (every other node
/// is unlinked), values drawn by `value`.
fn random_tree(r: &mut Rng, nodes: usize, chain: bool) -> (Vec<u8>, i32) {
    // Node order is a permutation, so links point both ways in the array.
    let mut order: Vec<usize> = (0..nodes).collect();
    for i in (1..order.len()).rev() {
        let j = r.usize_range(0, i);
        order.swap(i, j);
    }
    let mut left = vec![-1i32; 64];
    let mut right = vec![-1i32; 64];
    // Insert each node under a random free child slot of an earlier node:
    // every node gets exactly one parent, so the links form a tree.
    for k in 1..order.len() {
        loop {
            let parent = if chain {
                order[k - 1]
            } else {
                order[r.usize_range(0, k - 1)]
            };
            let go_left = r.chance(1, 2);
            let slot = if go_left {
                &mut left[parent]
            } else {
                &mut right[parent]
            };
            if *slot == -1 {
                *slot = order[k] as i32;
                break;
            }
            if chain {
                let other = if go_left {
                    &mut right[parent]
                } else {
                    &mut left[parent]
                };
                *other = order[k] as i32;
                break;
            }
        }
    }
    let mut bytes = Vec::with_capacity(768);
    for i in 0..64 {
        let value = if i < nodes { r.i32_mixed() } else { 0 };
        bytes.extend_from_slice(&value.to_le_bytes());
        bytes.extend_from_slice(&left[i].to_le_bytes());
        bytes.extend_from_slice(&right[i].to_le_bytes());
    }
    let root = order.first().map_or(-1, |&n| n as i32);
    (bytes, root)
}

fn tree_cases(r: &mut Rng) -> Vec<Case> {
    let mut b = Vec::new();
    for (nodes, chain, count, index_kind, limit) in [
        (0usize, false, 0u32, 0u8, 256u32),
        (1, false, 1, 0, 256),
        (1, false, 1, 0, 0),
        (3, false, 3, 0, 1),
        (7, false, 7, 0, 2),
        (16, false, 16, 0, 256),
        (16, false, 8, 0, 256),
        (16, false, 16, 1, 256),
        (64, false, 64, 0, 256),
        (64, false, 64, 0, u32::MAX),
        (64, true, 64, 0, 256),
        (64, true, 64, 0, 63),
        (64, true, 64, 0, 64),
        (64, true, 32, 0, 257),
        (64, true, 64, 0, 10),
        (20, false, 20, 2, 256),
        (20, false, 20, 3, 256),
        (20, false, 20, 4, 256),
        (20, false, 20, 5, 256),
        (20, false, 20, 6, 256),
        (20, false, 0, 0, 256),
    ] {
        let (bytes, root) = random_tree(r, nodes, chain);
        let index = match index_kind {
            0 => root,
            1 => ((root + 1) % 16).max(0),
            2 => -1,
            3 => 64,
            4 => i32::MAX,
            5 => i32::MIN,
            _ => 20,
        };
        b.push(
            Case::new()
                .hex("nodes", bytes)
                .ptr("nodes", 0)
                .int(count)
                .int(index)
                .int(limit),
        );
    }
    b
}

fn random_tree_case(r: &mut Rng) -> Case {
    let nodes = r.usize_range(0, 64);
    let chain = r.chance(1, 4);
    let (bytes, root) = random_tree(r, nodes, chain);
    let count = if r.chance(3, 4) {
        nodes as u32
    } else {
        r.range(0, 64) as u32
    };
    let index = if r.chance(3, 4) {
        root
    } else {
        r.range(-2, 70) as i32
    };
    let limit = match r.below(4) {
        0 => r.below(8) as u32,
        1 => r.next_u32(),
        _ => 256,
    };
    Case::new()
        .hex("nodes", bytes)
        .ptr("nodes", 0)
        .int(count)
        .int(index)
        .int(limit)
}

pub fn recursion() -> ProgramPlan {
    const P: &str = "ord_gap_recursion";
    let mut exports = Vec::new();

    let mut b: Vec<Case> = (0..=22u32).map(|n| Case::new().int(n)).collect();
    b.extend(
        I32_EDGES
            .iter()
            .filter(|&&v| v > 22)
            .map(|&v| Case::new().int(v)),
    );
    exports.push(fixed(P, "factorial_u64", b));

    let mut b: Vec<Case> = (0..=26u32).map(|n| Case::new().int(n)).collect();
    b.extend(
        I32_EDGES
            .iter()
            .filter(|&&v| v > 26)
            .map(|&v| Case::new().int(v)),
    );
    exports.push(fixed(P, "fibonacci_u32", b));

    let mut b = Vec::new();
    for &a in &WIDE_EDGES {
        for &c in &[0u64, 1, 0xffff_ffff, u64::MAX, 0x8000_0000_0000_0000] {
            b.push(Case::new().int(a).int(c));
        }
    }
    // Consecutive Fibonacci numbers take the most steps.
    let (mut f0, mut f1) = (0u64, 1u64);
    for _ in 0..92 {
        let next = f0 + f1;
        f0 = f1;
        f1 = next;
    }
    b.push(Case::new().int(f1).int(f0));
    b.push(Case::new().int(f0).int(f1));
    b.push(Case::new().int(48u64).int(18u64));
    b.push(Case::new().int(1u64 << 40).int(3u64 << 20));
    exports.push(export(P, "gcd_u64", b, DETERMINISTIC, |r| {
        let k = r.below(1000) + 1;
        if r.chance(1, 2) {
            Case::new()
                .int(k * r.below(1 << 20))
                .int(k * r.below(1 << 20))
        } else {
            Case::new().int(r.u64_mixed()).int(r.u64_mixed())
        }
    }));

    // ackermann_bounded: budget is caller memory; values are kept small
    // enough that the shared budget, not time, ends every deep call.
    let mut b = Vec::new();
    for (m, n, depth, budget) in [
        (0u32, 0u32, 0u32, 10u32),
        (0, u32::MAX, 0, 10),
        (1, 0, 0, 10),
        (1, 5, 0, 100),
        (2, 3, 0, 1000),
        (3, 3, 0, 100_000),
        (3, 4, 0, 100_000),
        (3, 6, 0, 100_000),
        (4, 1, 0, 100_000),
        (2, 3, 2040, 1000),
        (2, 3, 2048, 1000),
        (2, 3, 2049, 1000),
        (2, 3, u32::MAX, 1000),
        (2, 3, 0, 0),
        (2, 3, 0, 1),
        (u32::MAX, 0, 0, 100_000),
        (u32::MAX, u32::MAX, 0, 50),
        (1, u32::MAX, 0, 5),
    ] {
        let case = Case::new().int(m).int(n).int(depth);
        b.push(buf(case, "budget", &le32(budget), 4));
    }
    exports.push(export(P, "ackermann_bounded", b, DETERMINISTIC, |r| {
        let m = if r.chance(3, 4) {
            r.below(4) as u32
        } else {
            r.next_u32()
        };
        let n = if r.chance(3, 4) {
            r.below(8) as u32
        } else {
            r.next_u32()
        };
        let depth = if r.chance(3, 4) {
            r.below(64) as u32
        } else {
            r.next_u32()
        };
        let budget = r.below(20_000) as u32;
        buf(
            Case::new().int(m).int(n).int(depth),
            "budget",
            &le32(budget),
            4,
        )
    }));

    let mut tree_rng = Rng::new(derived_seed(P, "tree_depth/boundary"));
    exports.push(export(
        P,
        "tree_depth",
        tree_cases(&mut tree_rng),
        DETERMINISTIC,
        random_tree_case,
    ));
    let mut tree_rng = Rng::new(derived_seed(P, "tree_sum/boundary"));
    exports.push(export(
        P,
        "tree_sum",
        tree_cases(&mut tree_rng),
        DETERMINISTIC,
        random_tree_case,
    ));

    // quicksort_i32: values hold index high (<= 255); low >= 0 when low < high.
    let mut b = Vec::new();
    let ramp: Vec<i32> = (0..256).collect();
    let down: Vec<i32> = (0..256).rev().collect();
    let same = vec![7i32; 256];
    let edges: Vec<i32> = (0..256).map(|i| i32_edges()[i % 16]).collect();
    let saw: Vec<i32> = (0..256).map(|i| (i % 5) - 2).collect();
    for (values, low, high) in [
        (&ramp, 0, 255),
        (&down, 0, 255),
        (&same, 0, 255),
        (&edges, 0, 255),
        (&saw, 0, 255),
        (&down, 0, 1),
        (&down, 10, 20),
        (&down, 254, 255),
        (&edges, 3, 200),
        (&down, 5, 5),
        (&down, 9, 3),
        (&down, i32::MAX, i32::MIN),
        (&down, i32::MIN, i32::MIN),
        (&down, 0, -1),
        (&down, 0, 0),
    ] {
        b.push(
            Case::new()
                .hex("values", words_i32(values))
                .ptr("values", 0)
                .int(low)
                .int(high),
        );
    }
    exports.push(export(P, "quicksort_i32", b, DETERMINISTIC, |r| {
        let small = r.chance(1, 2);
        let values: Vec<i32> = (0..256)
            .map(|_| {
                if small {
                    r.range(-5, 5) as i32
                } else {
                    r.i32_mixed()
                }
            })
            .collect();
        let high = r.range(0, 255) as i32;
        let low = r.range(0, i64::from(high)) as i32;
        Case::new()
            .hex("values", words_i32(&values))
            .ptr("values", 0)
            .int(low)
            .int(high)
    }));

    for name in ["hofstadter_female", "hofstadter_male"] {
        let mut b: Vec<Case> = (0..=42u32).map(|n| Case::new().int(n)).collect();
        b.extend(
            I32_EDGES
                .iter()
                .filter(|&&v| v > 42)
                .map(|&v| Case::new().int(v)),
        );
        exports.push(fixed(P, name, b));
    }

    // eval_expression: text (256 bytes), length <= 256, result (4 bytes).
    let exprs: [&[u8]; 30] = [
        b"",
        b"1",
        b"1+2",
        b"2*3+4",
        b"2+3*4",
        b"(2+3)*4",
        b" 7 - 10 ",
        b"-5",
        b"--5",
        b"-(3*3)",
        b"100/7",
        b"100%7",
        b"-100/7",
        b"-100%7",
        b"1/0",
        b"1%0",
        b"-2147483648/-1",
        b"0-2147483647-1",
        b"4294967296",
        b"2147483647+1",
        b"65536*65536",
        b"(1",
        b"1)",
        b"1+",
        b"+1",
        b"1 2",
        b"((((((((((1))))))))))",
        b"3\t*\t3",
        b"7*",
        b"x",
    ];
    let mut b = Vec::new();
    for e in exprs {
        let case = buf(Case::new(), "text", e, 256).int(e.len() as u64);
        b.push(out(case, "result", 4));
    }
    for depth in [63usize, 64, 65, 120] {
        let mut e = vec![b'('; depth];
        e.push(b'1');
        e.extend(std::iter::repeat_n(b')', depth));
        let case = buf(Case::new(), "text", &e, 256).int(e.len() as u64);
        b.push(out(case, "result", 4));
    }
    let minus: Vec<u8> = std::iter::repeat_n(b'-', 70).chain(*b"1").collect();
    let case = buf(Case::new(), "text", &minus, 256).int(minus.len() as u64);
    b.push(out(case, "result", 4));
    let sum: Vec<u8> = b"1+".iter().copied().cycle().take(255).collect();
    let case = buf(Case::new(), "text", &sum, 256).int(255u64);
    b.push(out(case, "result", 4));
    let case = buf(Case::new(), "text", b"12+34", 256).int(3u64);
    b.push(out(case, "result", 4));
    exports.push(export(P, "eval_expression", b, DETERMINISTIC, |r| {
        let mut text = Vec::new();
        random_expr(r, &mut text, 0);
        text.truncate(256);
        let case = buf(Case::new(), "text", &text, 256).int(text.len() as u64);
        out(case, "result", 4)
    }));

    ProgramPlan {
        id: P,
        notes: notes(
            "Tree cases use index-linked nodes whose links form a tree (each node has at most one parent, none is its own descendant); quicksort_i32 keeps high <= 255 and low >= 0 whenever low < high; ackermann budgets stay at most 100000 calls.",
        ),
        exports,
    }
}

/// A random expression of the evaluator's grammar (sometimes malformed).
fn random_expr(r: &mut Rng, out: &mut Vec<u8>, depth: u32) {
    let terms = r.usize_range(1, 3);
    for t in 0..terms {
        if t != 0 {
            out.push(r.pick(b"+-*/%"));
        }
        if r.chance(1, 8) {
            out.push(b' ');
        }
        match r.below(6) {
            0 if depth < 4 => {
                out.push(b'(');
                random_expr(r, out, depth + 1);
                if r.chance(15, 16) {
                    out.push(b')');
                }
            }
            1 => {
                out.push(b'-');
                out.extend_from_slice(r.below(100).to_string().as_bytes());
            }
            2 => out.extend_from_slice(r.next_u32().to_string().as_bytes()),
            _ => out.extend_from_slice(r.below(10).to_string().as_bytes()),
        }
    }
    if r.chance(1, 32) {
        out.push(b'?');
    }
}

// ---------------------------------------------------------------------------
// ord_gap_records
// ---------------------------------------------------------------------------

/// A NULL-terminated, acyclic list of `keys.len()` 16-byte `struct item`
/// nodes in block "nodes", in array order `order` (an index permutation),
/// with "head" (8 bytes) pointing at the first node when `with_head`.
fn list_case(keys: &[i32], order: &[usize], with_head: bool) -> Case {
    let mut nodes = Vec::with_capacity(16 * keys.len().max(1));
    for (i, key) in keys.iter().enumerate() {
        nodes.extend_from_slice(&[0u8; 8]);
        nodes.extend_from_slice(&key.to_le_bytes());
        nodes.extend_from_slice(&(1000 + i as i32).to_le_bytes());
    }
    if nodes.is_empty() {
        nodes.resize(16, 0);
    }
    let mut case = Case::new();
    if with_head {
        case = case.hex("head", vec![0u8; 8]);
    }
    case = case.hex("nodes", nodes);
    if with_head && let Some(&first) = order.first() {
        case = case.reloc("head", 0, "nodes", 16 * first);
    }
    for pair in order.windows(2) {
        case = case.reloc("nodes", 16 * pair[0], "nodes", 16 * pair[1]);
    }
    case
}

fn shuffled(r: &mut Rng, n: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let j = r.usize_range(0, i);
        order.swap(i, j);
    }
    order
}

/// A list's keys in list order are `keys[order[0]], keys[order[1]], ...`;
/// sorted lists assign sorted keys along `order`.
fn sorted_along(keys: &[i32], order: &[usize]) -> Vec<i32> {
    let mut sorted = keys.to_vec();
    sorted.sort_unstable();
    let mut out = vec![0; keys.len()];
    for (k, &index) in order.iter().enumerate() {
        out[index] = sorted[k];
    }
    out
}

fn rect(x: i32, y: i32, w: i32, h: i32) -> Vec<u8> {
    words_i32(&[x, y, w, h])
}

pub fn records() -> ProgramPlan {
    const P: &str = "ord_gap_records";
    let mut exports = Vec::new();
    let mut shapes = Rng::new(derived_seed(P, "lists/boundary"));

    // list_insert_sorted(head, node): the node is a separate block, not in
    // the list.
    let mut b = Vec::new();
    for (keys, new_key) in [
        (vec![], 5),
        (vec![1], 0),
        (vec![1], 1),
        (vec![1], 2),
        (vec![1, 3, 5, 7], 4),
        (vec![1, 3, 5, 7], 0),
        (vec![1, 3, 5, 7], 9),
        (vec![1, 3, 5, 7], 5),
        (vec![i32::MIN, 0, i32::MAX], i32::MIN),
        (vec![i32::MIN, 0, i32::MAX], i32::MAX),
        (vec![2, 2, 2], 2),
        ((0..20).collect(), 10),
    ] {
        let order = shuffled(&mut shapes, keys.len());
        let keys = sorted_along(&keys, &order);
        let mut node = vec![0xeeu8; 8];
        node.extend_from_slice(&new_key.to_le_bytes());
        node.extend_from_slice(&77i32.to_le_bytes());
        b.push(
            list_case(&keys, &order, true)
                .hex("node", node)
                .ptr("head", 0)
                .ptr("node", 0),
        );
    }
    exports.push(export(P, "list_insert_sorted", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 24);
        let keys: Vec<i32> = (0..n).map(|_| r.range(-50, 50) as i32).collect();
        let order = shuffled(r, n);
        let keys = if r.chance(3, 4) {
            sorted_along(&keys, &order)
        } else {
            keys
        };
        let mut node = vec![0xeeu8; 8];
        node.extend_from_slice(&(r.range(-60, 60) as i32).to_le_bytes());
        node.extend_from_slice(&5i32.to_le_bytes());
        list_case(&keys, &order, true)
            .hex("node", node)
            .ptr("head", 0)
            .ptr("node", 0)
    }));

    let mut b = Vec::new();
    for (keys, key) in [
        (vec![], 1),
        (vec![4], 4),
        (vec![4], 5),
        (vec![1, 2, 3], 1),
        (vec![1, 2, 3], 2),
        (vec![1, 2, 3], 3),
        (vec![1, 2, 3], 9),
        (vec![7, 7, 7], 7),
        (vec![i32::MIN, i32::MAX], i32::MAX),
        ((0..32).collect(), 31),
    ] {
        let order = shuffled(&mut shapes, keys.len());
        b.push(list_case(&keys, &order, true).ptr("head", 0).int(key));
    }
    exports.push(export(P, "list_remove_key", b, DETERMINISTIC, |r| {
        let n = r.usize_range(0, 24);
        let keys: Vec<i32> = (0..n).map(|_| r.range(-10, 10) as i32).collect();
        let order = shuffled(r, n);
        let key = r.range(-12, 12) as i32;
        list_case(&keys, &order, true).ptr("head", 0).int(key)
    }));

    // list_reverse(head): head is the first node (a 16-byte buffer).
    let mut b = Vec::new();
    for n in [1usize, 2, 3, 8, 32] {
        let keys: Vec<i32> = (0..n as i32).collect();
        let order = shuffled(&mut shapes, n);
        b.push(list_case(&keys, &order, false).ptr("nodes", 16 * order[0]));
    }
    exports.push(export(P, "list_reverse", b, DETERMINISTIC, |r| {
        let n = r.usize_range(1, 40);
        let keys: Vec<i32> = (0..n).map(|_| r.i32_mixed()).collect();
        let order = shuffled(r, n);
        list_case(&keys, &order, false).ptr("nodes", 16 * order[0])
    }));

    exports.push(grid_plan(P));

    let mut b = Vec::new();
    let values = [
        0u32,
        1,
        4,
        5,
        0xf,
        0x10,
        0x3f,
        0x40,
        0xffff,
        0x1_0000,
        u32::MAX,
        0x9876_5432,
    ];
    for (i, &v) in values.iter().enumerate() {
        let w = values[(i + 3) % values.len()];
        b.push(out(Case::new(), "h", 8).int(v).int(w).int(v ^ w).int(!v));
    }
    exports.push(export(P, "header_bits_encode", b, DETERMINISTIC, |r| {
        out(Case::new(), "h", 8)
            .int(r.u32_mixed())
            .int(r.u32_mixed())
            .int(r.u32_mixed())
            .int(r.u32_mixed())
    }));

    // header_bits_check: the 8-byte header as MSVC lays out the bit-fields
    // (LSB first in each 32-bit unit).
    let header =
        |version: u32, words: u32, service: u32, total: u32, ident: u32, flags: u32, frag: u32| {
            let w0 = version | (words << 4) | (service << 8) | (total << 16);
            let w1 = ident | (flags << 16) | (frag << 19);
            words32(&[w0, w1])
        };
    let mut b = Vec::new();
    for h in [
        header(4, 5, 0, 20, 0, 2, 0),
        header(4, 5, 0, 19, 0, 2, 0),
        header(4, 4, 0, 100, 0, 0, 0),
        header(6, 5, 0, 100, 0, 0, 0),
        header(4, 5, 0, 20, 1, 1, 0),
        header(4, 5, 0, 20, 1, 1, 1),
        header(4, 5, 0, 21, 1, 1, 0),
        header(4, 15, 63, 0xffff, 0xffff, 7, 0x1fff),
        header(4, 15, 0, 60, 0, 1, 0),
        header(4, 6, 1, 24, 2, 3, 0),
        vec![0; 8],
        vec![0xff; 8],
    ] {
        b.push(buf(Case::new(), "h", &h, 8));
    }
    exports.push(export(P, "header_bits_check", b, DETERMINISTIC, |r| {
        let h = if r.chance(1, 2) {
            header(
                4,
                r.below(16) as u32,
                r.below(64) as u32,
                r.below(80) as u32,
                r.below(4) as u32,
                r.below(8) as u32,
                r.below(3) as u32,
            )
        } else {
            r.bytes(8)
        };
        buf(Case::new(), "h", &h, 8)
    }));

    // tagged_value_widen: 16-byte struct (tag, length, 8-byte union).
    let mut b = Vec::new();
    for tag in [0u32, 1, 2, 3, 4, 8, 16, 32, u32::MAX] {
        for payload in [
            0x8000_0000_0000_0080u64,
            0x7f7f_7f7f_7f7f_7f7f,
            u64::MAX,
            0x0102_0304_0506_0708,
        ] {
            let length = if tag == 16 { (payload & 15) as u32 } else { 3 };
            let mut bytes = words32(&[tag, length]);
            bytes.extend_from_slice(&le64(payload));
            b.push(buf(Case::new(), "v", &bytes, 16));
        }
    }
    for length in [0u32, 1, 7, 8, 9, u32::MAX] {
        let mut bytes = words32(&[16, length]);
        bytes.extend_from_slice(&le64(0xf1e2_d3c4_b5a6_9788));
        b.push(buf(Case::new(), "v", &bytes, 16));
    }
    exports.push(export(P, "tagged_value_widen", b, DETERMINISTIC, |r| {
        let tag = r.pick(&[1u32, 2, 4, 8, 16, 16, 5]);
        let mut bytes = words32(&[tag, r.below(12) as u32]);
        bytes.extend_from_slice(&r.bytes(8));
        buf(Case::new(), "v", &bytes, 16)
    }));

    // wire_records_checksum: 64 packed 15-byte records, count <= 64.
    let record = |kind: u8, id: u32, length: u16, stamp: u64| {
        let mut out = vec![kind];
        out.extend_from_slice(&le32(id));
        out.extend_from_slice(&le16(length));
        out.extend_from_slice(&le64(stamp));
        out
    };
    let mut b = Vec::new();
    let mut all = Vec::new();
    for i in 0..64u32 {
        all.extend(record(
            1 + (i % 3) as u8,
            i * 0x0101_0101,
            (i * 77) as u16,
            u64::from(i) << 40 | 0xff,
        ));
    }
    for &count in &[0u64, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64] {
        b.push(buf(Case::new(), "records", &all, 960).int(count));
    }
    let mut stop = all.clone();
    stop[15 * 5] = 0;
    b.push(buf(Case::new(), "records", &stop, 960).int(64u64));
    let mut maxed = Vec::new();
    for _ in 0..64 {
        maxed.extend(record(0xff, u32::MAX, u16::MAX, u64::MAX));
    }
    b.push(buf(Case::new(), "records", &maxed, 960).int(64u64));
    exports.push(export(P, "wire_records_checksum", b, DETERMINISTIC, |r| {
        let mut bytes = Vec::new();
        for _ in 0..64 {
            let kind = if r.chance(1, 20) {
                0
            } else {
                r.next_u64() as u8 | 1
            };
            bytes.extend(record(
                kind,
                r.next_u32(),
                r.next_u64() as u16,
                r.u64_mixed(),
            ));
        }
        buf(Case::new(), "records", &bytes, 960).int(r.range(0, 64) as u64)
    }));

    // rect_intersect(out, a, b): the hidden result pointer and the two
    // caller copies are three separate 16-byte blocks.
    let rects = [
        (0, 0, 10, 10),
        (5, 5, 10, 10),
        (10, 10, 5, 5),
        (20, 20, 1, 1),
        (0, 0, 0, 0),
        (-5, -5, 3, 3),
        (0, 0, -4, 4),
        (i32::MIN, i32::MIN, i32::MAX, i32::MAX),
        (i32::MAX, i32::MAX, i32::MAX, i32::MAX),
        (i32::MIN, 0, -1, 1),
        (-1, -1, i32::MAX, i32::MAX),
    ];
    let mut b = Vec::new();
    for (i, a) in rects.iter().enumerate() {
        for c in rects.iter().skip(i) {
            b.push(
                out(Case::new(), "out", 16)
                    .hex("a", rect(a.0, a.1, a.2, a.3))
                    .ptr("a", 0)
                    .hex("b", rect(c.0, c.1, c.2, c.3))
                    .ptr("b", 0),
            );
        }
    }
    exports.push(export(P, "rect_intersect", b, DETERMINISTIC, |r| {
        let mut one = || {
            if r.chance(3, 4) {
                rect(
                    r.range(-50, 50) as i32,
                    r.range(-50, 50) as i32,
                    r.range(-10, 60) as i32,
                    r.range(-10, 60) as i32,
                )
            } else {
                rect(r.i32_mixed(), r.i32_mixed(), r.i32_mixed(), r.i32_mixed())
            }
        };
        let a = one();
        let c = one();
        out(Case::new(), "out", 16)
            .hex("a", a)
            .ptr("a", 0)
            .hex("b", c)
            .ptr("b", 0)
    }));

    let mut b = Vec::new();
    let edges: Vec<i32> = (0..256).map(|i| i32_edges()[(i * 5) % 16]).collect();
    for &count in &[
        0u64, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256,
    ] {
        b.push(buf(Case::new(), "values", &words_i32(&edges), 1024).int(count));
    }
    b.push(buf(Case::new(), "values", &words_i32(&[i32::MAX; 256]), 1024).int(256u64));
    b.push(buf(Case::new(), "values", &words_i32(&[i32::MIN; 256]), 1024).int(256u64));
    exports.push(export(P, "array_min_max", b, DETERMINISTIC, |r| {
        let values: Vec<i32> = (0..256).map(|_| r.i32_mixed()).collect();
        buf(Case::new(), "values", &words_i32(&values), 1024).int(r.range(0, 256) as u64)
    }));

    ProgramPlan {
        id: P,
        notes: notes(
            "Lists are built with relocations and are acyclic and NULL-terminated; an inserted node is never already in its list. grid_cell_value's height and width fields equal the lengths of the row and cell arrays they describe; a NULL rows or cells pointer only appears with a zero count. rect_intersect's three pointers are the hidden result buffer and the two caller copies.",
        ),
        exports,
    }
}

/// grid_cell_value: grid (16 bytes) -> row pointer array -> rows (16 bytes
/// each) -> cell pointer arrays -> cells (8 bytes each).
fn grid_case(r: &mut Rng, height: usize, max_width: usize) -> (Case, Vec<usize>) {
    let mut widths = Vec::new();
    let mut grid = Vec::new();
    grid.extend_from_slice(&le32(height as u32));
    grid.extend_from_slice(&le32(0xdead_0000 | r.below(0x100) as u32));
    grid.extend_from_slice(&[0u8; 8]);
    let mut case = Case::new().hex("grid", grid);
    if height == 0 {
        return (case, widths);
    }
    let rows_tab = vec![0u8; 8 * height];
    let mut row_recs = vec![0u8; 16 * height];
    let mut cell_ptrs = Vec::new();
    let mut cells = Vec::new();
    let mut relocs: Vec<(&'static str, usize, &'static str, usize)> =
        vec![("grid", 8, "rows_tab", 0)];
    for y in 0..height {
        let present = r.chance(7, 8);
        let width = if present {
            r.usize_range(0, max_width)
        } else {
            0
        };
        widths.push(width);
        if !present {
            continue;
        }
        relocs.push(("rows_tab", 8 * y, "row_recs", 16 * y));
        put(&mut row_recs, 16 * y, &le32(width as u32));
        put(&mut row_recs, 16 * y + 4, &le32(r.next_u32()));
        if width == 0 {
            continue;
        }
        let base = cell_ptrs.len();
        cell_ptrs.resize(base + 8 * width, 0);
        relocs.push(("row_recs", 16 * y + 8, "cell_ptrs", base));
        for x in 0..width {
            if r.chance(1, 6) {
                continue;
            }
            let at = cells.len();
            cells.extend_from_slice(&r.i32_mixed().to_le_bytes());
            cells.extend_from_slice(&le32(r.next_u32()));
            relocs.push(("cell_ptrs", base + 8 * x, "cells", at));
        }
    }
    if cell_ptrs.is_empty() {
        cell_ptrs.resize(8, 0);
    }
    if cells.is_empty() {
        cells.resize(8, 0);
    }
    case = case
        .hex("rows_tab", rows_tab)
        .hex("row_recs", row_recs)
        .hex("cell_ptrs", cell_ptrs)
        .hex("cells", cells);
    for (block, at, target, offset) in relocs {
        case = case.reloc(block, at, target, offset);
    }
    (case, widths)
}

fn grid_plan(program: &str) -> ExportPlan {
    let mut shapes = Rng::new(derived_seed(program, "grid_cell_value/boundary"));
    let mut b = Vec::new();
    let (grid, _) = grid_case(&mut shapes, 0, 0);
    for (y, x) in [(0u32, 0u32), (u32::MAX, 0)] {
        b.push(grid.clone().ptr("grid", 0).int(y).int(x));
    }
    for (height, width) in [(1usize, 1usize), (3, 4), (8, 8), (16, 3)] {
        let (grid, widths) = grid_case(&mut shapes, height, width);
        let mut points = vec![(0u32, 0u32), (height as u32, 0), (u32::MAX, u32::MAX)];
        for (y, &w) in widths.iter().enumerate() {
            points.push((y as u32, 0));
            points.push((y as u32, w as u32));
            if w > 1 {
                points.push((y as u32, w as u32 - 1));
            }
        }
        points.truncate(24);
        for (y, x) in points {
            b.push(grid.clone().ptr("grid", 0).int(y).int(x));
        }
    }
    export(program, "grid_cell_value", b, DETERMINISTIC, |r| {
        let height = r.usize_range(0, 10);
        let (grid, widths) = grid_case(r, height, 10);
        let y = if r.chance(7, 8) {
            r.range(0, height as i64) as u32
        } else {
            r.next_u32()
        };
        let w = widths.get(y as usize).copied().unwrap_or(0);
        let x = if r.chance(7, 8) {
            r.range(0, w as i64) as u32
        } else {
            r.next_u32()
        };
        grid.ptr("grid", 0).int(y).int(x)
    })
}

// ---------------------------------------------------------------------------
// ord_gap_calls
// ---------------------------------------------------------------------------

pub fn calls() -> ProgramPlan {
    const P: &str = "ord_gap_calls";
    let mut exports = Vec::new();
    let edges = i32_edges();
    let few = [i32::MIN, -100_001, -1, 0, 1, 99_999, 100_000, i32::MAX];

    let mut b = Vec::new();
    for (i, &a) in edges.iter().enumerate() {
        for &c in &[0, -1, 1, i32::MIN, i32::MAX] {
            let low = few[i % few.len()];
            let high = few[(i + 3) % few.len()];
            b.push(Case::new().int(a).int(c).int(low).int(high));
        }
    }
    b.push(Case::new().int(5).int(5).int(10).int(-10));
    b.push(Case::new().int(0).int(0).int(0).int(0));
    exports.push(export(P, "clamp_add", b, DETERMINISTIC, |r| {
        Case::new()
            .int(r.i32_mixed())
            .int(r.i32_mixed())
            .int(r.i32_mixed())
            .int(r.i32_mixed())
    }));

    let mut b = Vec::new();
    for &v in &[0, 1, -1, 1000, -1000, i32::MAX, i32::MIN] {
        for (n, d) in [
            (1, 1),
            (3, 2),
            (-3, 2),
            (i32::MAX, 1),
            (i32::MIN, 1),
            (1, 0),
            (i32::MIN, -1),
            (7, i32::MIN),
        ] {
            b.push(Case::new().int(v).int(n).int(d));
        }
    }
    exports.push(export(P, "scale_then_clamp", b, DETERMINISTIC, |r| {
        Case::new()
            .int(r.i32_mixed())
            .int(r.i32_mixed())
            .int(r.i32_mixed())
    }));

    let mut b: Vec<Case> = [
        -1,
        0,
        1,
        2047,
        2048,
        2049,
        4094,
        4095,
        4096,
        i32::MIN,
        i32::MAX,
        1024,
        3072,
    ]
    .iter()
    .map(|&v| Case::new().int(v))
    .collect();
    b.extend(edges.iter().map(|&v| Case::new().int(v)));
    exports.push(export(P, "normalize_sample", b, DETERMINISTIC, |r| {
        Case::new().int(if r.chance(3, 4) {
            r.range(-10, 4110) as i32
        } else {
            r.i32_mixed()
        })
    }));

    let mut b = Vec::new();
    for i in 0..16 {
        b.push((0..6).fold(Case::new(), |c, k| c.int(edges[(i + 5 * k) % 16])));
    }
    b.push((0..6).fold(Case::new(), |c, _| c.int(i32::MAX)));
    b.push((0..6).fold(Case::new(), |c, _| c.int(i32::MIN)));
    exports.push(export(P, "weighted_sum6", b, DETERMINISTIC, |r| {
        (0..6).fold(Case::new(), |c, _| c.int(r.i32_mixed()))
    }));

    let mut b = Vec::new();
    for i in 0..16 {
        b.push((0..8).fold(Case::new(), |c, k| c.int(edges[(i + 3 * k) % 16])));
    }
    b.push((0..8).fold(Case::new(), |c, k| c.int(k)));
    exports.push(export(P, "blend8", b, DETERMINISTIC, |r| {
        (0..8).fold(Case::new(), |c, _| c.int(r.i32_mixed()))
    }));

    let mut b = Vec::new();
    let mixed: Vec<i32> = (0..256).map(|i| edges[(i * 7) % 16]).collect();
    for &count in &[0u64, 1, 2, 7, 8, 9, 16, 33, 64, 255, 256] {
        b.push(buf(Case::new(), "values", &words_i32(&mixed), 1024).int(count));
    }
    let ramp: Vec<i32> = (0..256).map(|i| i * 1000 - 100_000).collect();
    b.push(buf(Case::new(), "values", &words_i32(&ramp), 1024).int(256u64));
    exports.push(export(P, "mix_with_calls", b, DETERMINISTIC, |r| {
        let values: Vec<i32> = (0..256).map(|_| r.i32_mixed()).collect();
        buf(Case::new(), "values", &words_i32(&values), 1024).int(r.range(0, 256) as u64)
    }));

    let mut b = Vec::new();
    for op in [0u32, 1, 2, 3, 4, 5, u32::MAX] {
        for (a, c) in [
            (0, 0),
            (1, -1),
            (i32::MAX, 1),
            (i32::MIN, -1),
            (-7, 3),
            (65536, 65536),
            (i32::MIN, i32::MAX),
        ] {
            b.push(Case::new().int(op).int(a).int(c));
        }
    }
    exports.push(export(P, "apply_binary_op", b, DETERMINISTIC, |r| {
        let op = if r.chance(3, 4) {
            r.below(5) as u32
        } else {
            r.next_u32()
        };
        Case::new().int(op).int(r.i32_mixed()).int(r.i32_mixed())
    }));

    let mut b = Vec::new();
    for &count in &[0u64, 1, 2, 7, 8, 9, 16, 64, 255, 256] {
        b.push(buf(Case::new(), "values", &words_i32(&mixed), 1024).int(count));
    }
    b.push(buf(Case::new(), "values", &words_i32(&[65536; 256]), 1024).int(256u64));
    exports.push(export(P, "sum_of_squares", b, DETERMINISTIC, |r| {
        let values: Vec<i32> = (0..256).map(|_| r.i32_mixed()).collect();
        buf(Case::new(), "values", &words_i32(&values), 1024).int(r.range(0, 256) as u64)
    }));

    let mut b = Vec::new();
    for kind in [0u32, 1, 2, 3, u32::MAX] {
        for &v in &[
            0,
            1,
            -1,
            500,
            -500,
            1000,
            2048,
            4095,
            4096,
            i32::MAX,
            i32::MIN,
        ] {
            b.push(Case::new().int(kind).int(v));
        }
    }
    exports.push(export(P, "dispatch_sample", b, DETERMINISTIC, |r| {
        let kind = if r.chance(3, 4) {
            r.below(4) as u32
        } else {
            r.next_u32()
        };
        Case::new().int(kind).int(r.i32_mixed())
    }));

    ProgramPlan {
        id: P,
        notes: notes(
            "Every integer parameter here is in domain over its whole range; array counts stay within the 256 words of the values block. fold_i32 has no plan: program.json marks it oracle false.",
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// ord_gap_crt
// ---------------------------------------------------------------------------

/// A table of `count` NUL-terminated records of `stride` bytes (each
/// record's string is shorter than the stride), padded to `size`.
fn records_table(names: &[&[u8]], stride: usize, size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for name in names {
        assert!(name.len() < stride, "record longer than its stride");
        out.extend(cstr(name, stride));
    }
    pad(&out, size)
}

pub fn crt() -> ProgramPlan {
    const P: &str = "ord_gap_crt";
    let mut exports = Vec::new();

    // rotate_buffer_left: buffer (4096 bytes), length <= 4096, shift any.
    let mut b = Vec::new();
    for &length in &[0u64, 1, 2, 7, 8, 9, 15, 16, 17, 64, 65, 4095, 4096] {
        for &shift in &[0u64, 1, 3, 13, 4095, u64::MAX] {
            if b.len() < 64 {
                b.push(
                    Case::new()
                        .fill("buffer", b"ABCDEFGHIJKLM", 4096)
                        .ptr("buffer", 0)
                        .int(length)
                        .int(shift),
                );
            }
        }
    }
    let ramp: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    for shift in [1u64, 2048, 4095, 4097] {
        b.push(
            Case::new()
                .hex("buffer", ramp.clone())
                .ptr("buffer", 0)
                .int(4096u64)
                .int(shift),
        );
    }
    exports.push(export(P, "rotate_buffer_left", b, DETERMINISTIC, |r| {
        let length = if r.chance(3, 4) {
            r.range(0, 64)
        } else {
            r.range(0, 4096)
        } as u64;
        let shift = if r.chance(3, 4) {
            r.below(80)
        } else {
            r.next_u64()
        };
        let pattern = r.bytes_in(1, 16);
        Case::new()
            .fill("buffer", &pattern, 4096)
            .ptr("buffer", 0)
            .int(length)
            .int(shift)
    }));

    // field_span: line NUL-terminated within 256 bytes.
    let mut b = Vec::new();
    for (line, sep, index) in [
        (&b"a,b,c"[..], b',' as i8, 0u32),
        (b"a,b,c", b',' as i8, 1),
        (b"a,b,c", b',' as i8, 2),
        (b"a,b,c", b',' as i8, 3),
        (b"a,b,c", b',' as i8, u32::MAX),
        (b"", b',' as i8, 0),
        (b"", b',' as i8, 1),
        (b",,", b',' as i8, 1),
        (b",,", b',' as i8, 2),
        (b"abc", 0, 0),
        (b"abc", 0, 1),
        (b"k:v:w", b':' as i8, 1),
        (b"x\x80y\x80z", -128, 2),
        (b"x\x7fy", 127, 1),
        (b"no separator here", b';' as i8, 0),
        (b"tab\tsep", b'\t' as i8, 1),
    ] {
        let case = buf(Case::new(), "line", &cstr(line, 0), 256)
            .int(sep)
            .int(index);
        b.push(out(case, "length", 8));
    }
    let long: Vec<u8> = b"field,".iter().copied().cycle().take(255).collect();
    let case = buf(Case::new(), "line", &cstr(&long, 0), 256)
        .int(b',' as i8)
        .int(42u32);
    b.push(out(case, "length", 8));
    exports.push(export(P, "field_span", b, DETERMINISTIC, |r| {
        let len = r.usize_range(0, 60);
        let line = r.text(b"ab,c;d,,e:f ", len);
        let sep = r.pick(&[b',' as i8, b';' as i8, b':' as i8, 0, b' ' as i8]);
        let index = if r.chance(7, 8) {
            r.below(8) as u32
        } else {
            r.next_u32()
        };
        let case = buf(Case::new(), "line", &cstr(&line, 0), 256)
            .int(sep)
            .int(index);
        out(case, "length", 8)
    }));

    // sort_unique_u32: values (256 words), count <= 256.
    let mut b = Vec::new();
    let down: Vec<u32> = (0..256).rev().collect();
    let dups: Vec<u32> = (0..256).map(|i| i % 7).collect();
    let edges: Vec<u32> = (0..256).map(|i| I32_EDGES[(i * 3) % 16]).collect();
    for (values, count) in [
        (&down, 0u64),
        (&down, 1),
        (&down, 2),
        (&down, 256),
        (&dups, 256),
        (&dups, 7),
        (&edges, 256),
        (&edges, 17),
        (&vec![9u32; 256], 256),
    ] {
        b.push(buf(Case::new(), "values", &words32(values), 1024).int(count));
    }
    exports.push(export(P, "sort_unique_u32", b, DETERMINISTIC, |r| {
        let small = r.chance(1, 2);
        let values: Vec<u32> = (0..256)
            .map(|_| {
                if small {
                    r.below(16) as u32
                } else {
                    r.u32_mixed()
                }
            })
            .collect();
        buf(Case::new(), "values", &words32(&values), 1024).int(r.range(0, 256) as u64)
    }));

    // find_sorted_u32: values[0..count) sorted ascending (unsigned).
    let mut b = Vec::new();
    let mut sorted: Vec<u32> = (0..256).map(|i| i * 3 + 1).collect();
    sorted.sort_unstable();
    for (count, key) in [
        (0u64, 1u32),
        (1, 1),
        (1, 0),
        (1, 2),
        (2, 4),
        (256, 1),
        (256, 766),
        (256, 0),
        (256, 767),
        (256, 400),
        (256, 401),
        (255, 766),
        (128, 382),
        (128, 385),
    ] {
        b.push(
            buf(Case::new(), "values", &words32(&sorted), 1024)
                .int(count)
                .int(key),
        );
    }
    let mut edge_sorted: Vec<u32> = I32_EDGES.to_vec();
    edge_sorted.sort_unstable();
    for &key in &I32_EDGES {
        b.push(
            buf(Case::new(), "values", &words32(&edge_sorted), 1024)
                .int(16u64)
                .int(key),
        );
    }
    b.push(
        buf(Case::new(), "values", &words32(&[5; 256]), 1024)
            .int(256u64)
            .int(5u32),
    );
    exports.push(export(P, "find_sorted_u32", b, DETERMINISTIC, |r| {
        let count = r.usize_range(0, 256);
        let mut values: Vec<u32> = (0..count).map(|_| r.u32_mixed()).collect();
        values.sort_unstable();
        let key = if count != 0 && r.chance(1, 2) {
            values[r.usize_range(0, count - 1)]
        } else {
            r.u32_mixed()
        };
        buf(Case::new(), "values", &words32(&values), 1024)
            .int(count as u64)
            .int(key)
    }));

    // count_name_matches: stride * count <= 1024, each record a string
    // shorter than its stride; name NUL-terminated within 64 bytes.
    let mut b = Vec::new();
    let names: [&[u8]; 6] = [b"alpha", b"beta", b"alpha", b"", b"alphabet", b"alpha"];
    for (stride, count, name) in [
        (16usize, 0u64, &b"alpha"[..]),
        (16, 6, b"alpha"),
        (16, 6, b"beta"),
        (16, 6, b""),
        (16, 6, b"gamma"),
        (16, 6, b"alph"),
        (16, 3, b"alpha"),
        (9, 6, b"alpha"),
        (170, 6, b"alpha"),
    ] {
        let table = records_table(&names, stride, 1024);
        let case = buf(Case::new(), "table", &table, 1024)
            .int(stride as u64)
            .int(count);
        b.push(buf(case, "name", &cstr(name, 0), 64));
    }
    let one: Vec<&[u8]> = vec![b"x"; 512];
    let table = records_table(&one, 2, 1024);
    let case = buf(Case::new(), "table", &table, 1024)
        .int(2u64)
        .int(512u64);
    b.push(buf(case, "name", b"x\0", 64));
    let full: Vec<u8> = vec![b'n'; 63];
    let case = buf(
        Case::new(),
        "table",
        &records_table(&[&full], 64, 1024),
        1024,
    )
    .int(64u64)
    .int(1u64);
    b.push(buf(case, "name", &cstr(&full, 0), 64));
    exports.push(export(P, "count_name_matches", b, DETERMINISTIC, |r| {
        let stride = r.usize_range(2, 32);
        let count = r.usize_range(0, 1024 / stride);
        let pool: [&[u8]; 5] = [b"a", b"ab", b"b", b"", b"abc"];
        let mut table = Vec::new();
        for _ in 0..count {
            let mut name = r.pick(&pool).to_vec();
            name.truncate(stride - 1);
            table.extend(cstr(&name, stride));
        }
        let name = r.pick(&pool);
        let case = buf(Case::new(), "table", &table, 1024)
            .int(stride as u64)
            .int(count as u64);
        buf(case, "name", &cstr(name, 0), 64)
    }));

    // upper_pad_copy: dst (256), capacity <= 256, src NUL-terminated (256).
    let mut b = Vec::new();
    for (capacity, src) in [
        (0u64, &b"abc"[..]),
        (1, b"abc"),
        (2, b"abc"),
        (3, b"abc"),
        (4, b"abc"),
        (256, b"abc"),
        (256, b""),
        (256, b"MiXeD 123 \xe9\xff\x80"),
        (8, b"exactly8"),
        (9, b"exactly8"),
    ] {
        let case = out(Case::new(), "dst", 256).int(capacity);
        b.push(buf(case, "src", &cstr(src, 0), 256));
    }
    let long: Vec<u8> = (0..255)
        .map(|i| b"abcdefghijklmnopqrstuvwxyz"[i % 26])
        .collect();
    for capacity in [255u64, 256] {
        let case = out(Case::new(), "dst", 256).int(capacity);
        b.push(buf(case, "src", &cstr(&long, 0), 256));
    }
    exports.push(export(P, "upper_pad_copy", b, DETERMINISTIC, |r| {
        let len = r.usize_range(0, 80);
        let src: Vec<u8> = (0..len).map(|_| (r.below(255) + 1) as u8).collect();
        let case = out(Case::new(), "dst", 256).int(r.range(0, 256) as u64);
        buf(case, "src", &cstr(&src, 0), 256)
    }));

    // abs_histogram: values (256 words), count <= 256, bins (64 words),
    // bin_count <= 64, bin_width any.
    let mut b = Vec::new();
    let vals: Vec<i32> = (0..256)
        .map(|i| i32_edges()[i % 16].wrapping_add(i as i32 - 128))
        .collect();
    let near: Vec<i32> = (0..256).map(|i| i - 128).collect();
    for (values, count, bins, width) in [
        (&near, 256u64, 64u32, 1u32),
        (&near, 256, 64, 2),
        (&near, 256, 1, 1000),
        (&near, 0, 4, 1),
        (&near, 256, 0, 1),
        (&near, 256, 4, 0),
        (&vals, 256, 64, 0x0200_0000),
        (&vals, 256, 64, u32::MAX),
        (&vals, 16, 64, 1),
        (&near, 256, 64, 3),
    ] {
        let case = buf(Case::new(), "values", &words_i32(values), 1024).int(count);
        b.push(out(case, "bins", 256).int(bins).int(width));
    }
    let mins = vec![i32::MIN; 256];
    let case = buf(Case::new(), "values", &words_i32(&mins), 1024).int(256u64);
    b.push(out(case, "bins", 256).int(64u32).int(1u32));
    exports.push(export(P, "abs_histogram", b, DETERMINISTIC, |r| {
        let values: Vec<i32> = (0..256)
            .map(|_| {
                if r.chance(3, 4) {
                    r.range(-300, 300) as i32
                } else {
                    r.i32_mixed()
                }
            })
            .collect();
        let case =
            buf(Case::new(), "values", &words_i32(&values), 1024).int(r.range(0, 256) as u64);
        let width = if r.chance(3, 4) {
            r.range(0, 20) as u32
        } else {
            r.next_u32()
        };
        out(case, "bins", 256).int(r.range(0, 64) as u32).int(width)
    }));

    // join_fields: out (256), capacity <= 256, fields stride * count <= 1024.
    let mut b = Vec::new();
    let words: [&[u8]; 5] = [b"one", b"two", b"", b"three", b"four"];
    for (capacity, stride, count, sep) in [
        (256u64, 8usize, 0u64, b',' as i8),
        (0, 8, 0, b',' as i8),
        (256, 8, 1, b',' as i8),
        (256, 8, 5, b',' as i8),
        (256, 8, 5, 0),
        (256, 8, 5, -1),
        (19, 8, 5, b'|' as i8),
        (18, 8, 5, b'|' as i8),
        (1, 8, 3, b' ' as i8),
        (256, 6, 5, b';' as i8),
    ] {
        let table = records_table(&words, stride, 1024);
        let case = out(Case::new(), "out", 256).int(capacity);
        b.push(
            buf(case, "fields", &table, 1024)
                .int(stride as u64)
                .int(count)
                .int(sep),
        );
    }
    let long: Vec<u8> = vec![b'z'; 100];
    let table = records_table(&[&long, &long, &long], 128, 1024);
    let case = out(Case::new(), "out", 256).int(256u64);
    b.push(
        buf(case, "fields", &table, 1024)
            .int(128u64)
            .int(3u64)
            .int(b'+' as i8),
    );
    let table = records_table(&[&long, &long], 128, 1024);
    let case = out(Case::new(), "out", 256).int(256u64);
    b.push(
        buf(case, "fields", &table, 1024)
            .int(128u64)
            .int(2u64)
            .int(b'+' as i8),
    );
    exports.push(export(P, "join_fields", b, DETERMINISTIC, |r| {
        let stride = r.usize_range(1, 48);
        let count = r.usize_range(0, (1024 / stride).min(40));
        let mut table = Vec::new();
        for _ in 0..count {
            let len = r.usize_range(0, (stride - 1).min(12));
            table.extend(cstr(&r.text(b"abcxyz", len), stride));
        }
        let case = out(Case::new(), "out", 256).int(r.range(0, 256) as u64);
        let sep = r.pick(&[b',' as i8, b' ' as i8, 0, -3]);
        buf(case, "fields", &table, 1024)
            .int(stride as u64)
            .int(count as u64)
            .int(sep)
    }));

    // count_equal_blocks: left and right (4096 each), length <= 4096,
    // block any.
    let mut b = Vec::new();
    for (length, block) in [
        (0u64, 1u64),
        (4096, 0),
        (4096, 1),
        (4096, 13),
        (4096, 16),
        (4096, 4096),
        (4096, 4097),
        (4095, 4096),
        (64, 8),
        (4096, u64::MAX),
    ] {
        b.push(
            Case::new()
                .fill("left", b"0123456789abcdef", 4096)
                .fill("right", b"0123456789abcdeX", 4096)
                .ptr("left", 0)
                .ptr("right", 0)
                .int(length)
                .int(block),
        );
    }
    for block in [1u64, 8, 16, 100] {
        b.push(
            Case::new()
                .fill("left", b"same", 4096)
                .fill("right", b"same", 4096)
                .ptr("left", 0)
                .ptr("right", 0)
                .int(4096u64)
                .int(block),
        );
    }
    exports.push(export(P, "count_equal_blocks", b, DETERMINISTIC, |r| {
        let base = r.bytes(512);
        let mut other = base.clone();
        for _ in 0..r.below(6) {
            let at = r.usize_range(0, 511);
            other[at] ^= 1;
        }
        let length = r.range(0, 512) as u64;
        let block = if r.chance(7, 8) {
            r.range(0, 64) as u64
        } else {
            r.next_u64()
        };
        Case::new()
            .hex("left", pad(&base, 4096))
            .hex("right", pad(&other, 4096))
            .ptr("left", 0)
            .ptr("right", 0)
            .int(length)
            .int(block)
    }));

    ProgramPlan {
        id: P,
        notes: notes(
            "Strings and table or field records are NUL-terminated within their blocks (each record within its stride); find_sorted_u32 always gets values sorted ascending as uint32_t; counts and capacities stay within the blocks they describe.",
        ),
        exports,
    }
}

// ---------------------------------------------------------------------------
// ord_gap_integer
// ---------------------------------------------------------------------------

pub fn integer() -> ProgramPlan {
    const P: &str = "ord_gap_integer";
    let mut exports = Vec::new();

    let mut b = Vec::new();
    for &a in &WIDE_EDGES {
        for &c in &WIDE_EDGES {
            if b.len() < 120 && (a <= c || a == u64::MAX) {
                b.push(Case::new().int(a).int(c));
            }
        }
    }
    exports.push(export(P, "mul_high_u64", b, DETERMINISTIC, |r| {
        Case::new().int(r.u64_mixed()).int(r.u64_mixed())
    }));

    let mut b = Vec::new();
    for &s in I32_EDGES.iter().chain(&[
        59u32, 60, 3599, 3600, 86_399, 86_400, 86_401, 999, 1000, 6, 7,
    ]) {
        b.push(out(Case::new().int(s), "parts", 16));
    }
    exports.push(export(P, "split_seconds", b, DETERMINISTIC, |r| {
        out(Case::new().int(r.u32_mixed()), "parts", 16)
    }));

    let one_arg_i32 = |name: &str, extra: &[i32]| {
        let mut b: Vec<Case> = i32_edges()
            .into_iter()
            .map(|v| Case::new().int(v))
            .collect();
        b.extend(extra.iter().map(|&v| Case::new().int(v)));
        export(P, name, b, DETERMINISTIC, |r| {
            Case::new().int(r.i32_mixed())
        })
    };
    exports.push(one_arg_i32(
        "signed_div_mix",
        &[
            -1, -2, -3, -7, -8, -15, -16, -17, 15, 16, 17, 5, -5, 21, -21,
        ],
    ));

    let mut b: Vec<Case> = WIDE_EDGES.iter().map(|&v| Case::new().int(v)).collect();
    for v in [
        1_000_000_006u64,
        1_000_000_007,
        1_000_000_008,
        2_000_000_014,
        999_999_999,
        10,
        99,
    ] {
        b.push(Case::new().int(v));
    }
    exports.push(export(P, "mod_prime_digits", b, DETERMINISTIC, |r| {
        Case::new().int(r.u64_mixed())
    }));

    let mut b = Vec::new();
    for &x in &[0u32, 1, 0x8000_0000, 0x9876_5432, u32::MAX] {
        for &c in &[0u32, 1, 4, 31, 32, 33, 63, u32::MAX, 0x8000_0001] {
            b.push(Case::new().int(x).int(c));
        }
    }
    exports.push(export(P, "rotate_left_u32", b, DETERMINISTIC, |r| {
        Case::new().int(r.u32_mixed()).int(r.u32_mixed())
    }));

    let mut b: Vec<Case> = WIDE_EDGES.iter().map(|&v| Case::new().int(v)).collect();
    b.push(Case::new().int(0x0123_4567_89ab_cdefu64));
    exports.push(export(P, "mix64", b, DETERMINISTIC, |r| {
        Case::new().int(r.u64_mixed())
    }));

    let mut b: Vec<Case> = I32_EDGES
        .iter()
        .chain(&NARROW_EDGES)
        .map(|&v| Case::new().int(v))
        .collect();
    b.push(Case::new().int(0x1234_5678u32));
    exports.push(export(P, "byte_swap_u32", b, DETERMINISTIC, |r| {
        Case::new().int(r.u32_mixed())
    }));

    let mut b: Vec<Case> = WIDE_EDGES.iter().map(|&v| Case::new().int(v)).collect();
    b.push(Case::new().int(0x5555_5555_5555_5555u64));
    b.push(Case::new().int(0xaaaa_aaaa_aaaa_aaaau64));
    exports.push(export(P, "popcount_u64", b, DETERMINISTIC, |r| {
        Case::new().int(r.u64_mixed())
    }));

    let mut b = Vec::new();
    let e = i32_edges();
    for i in 0..16 {
        for k in [1usize, 4, 9] {
            b.push(
                Case::new()
                    .int(e[i])
                    .int(e[(i + k) % 16])
                    .int(e[(i + 2 * k) % 16]),
            );
        }
    }
    b.push(Case::new().int(5).int(10).int(10));
    b.push(Case::new().int(5).int(1).int(1));
    exports.push(export(P, "clamp3_i32", b, DETERMINISTIC, |r| {
        Case::new()
            .int(r.i32_mixed())
            .int(r.i32_mixed())
            .int(r.i32_mixed())
    }));

    let mut b = Vec::new();
    for &a in &e {
        for &c in &[0, 1, -1, i32::MAX, i32::MIN] {
            b.push(Case::new().int(a).int(c));
        }
    }
    exports.push(export(P, "saturating_add_i32", b, DETERMINISTIC, |r| {
        Case::new().int(r.i32_mixed()).int(r.i32_mixed())
    }));

    let mut b = Vec::new();
    for &a in &[0u32, 1, 2, 0xffff, 0x10000, 0x1_0001, u32::MAX] {
        for &c in &[0u32, 1, 2, 0xffff, 0x10000, 0xfffe_ffff, u32::MAX] {
            b.push(out(Case::new().int(a).int(c), "product", 4));
        }
    }
    exports.push(export(P, "checked_mul_u32", b, DETERMINISTIC, |r| {
        out(
            Case::new().int(r.u32_mixed()).int(r.u32_mixed()),
            "product",
            4,
        )
    }));

    ProgramPlan {
        id: P,
        notes: notes(
            "Every integer parameter is in domain over its whole range; split_seconds and checked_mul_u32 get out-buffers of the declared size.",
        ),
        exports,
    }
}
