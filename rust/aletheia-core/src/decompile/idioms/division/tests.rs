use super::*;
use crate::cancellation::Cancellation;
use crate::disasm;
use crate::ir::{self, Gpr, RegisterPart};

fn unsigned_recipe(width: Width, d: u64) -> (u128, u32, bool) {
    let bits = width.bits();
    let word = 1u128 << bits;
    for shift in 0..=bits {
        let Some(scale) = 1u128.checked_shl(bits + shift) else {
            continue;
        };
        let m = scale.div_ceil(u128::from(d));
        if m < word && prove_unsigned(width, m, shift, false) == Some(d) {
            return (m, shift, false);
        }
        if shift > 0
            && (word..2 * word).contains(&m)
            && prove_unsigned(width, m - word, shift - 1, true) == Some(d)
        {
            return (m - word, shift - 1, true);
        }
    }
    panic!("no {width:?} unsigned recipe for {d}");
}

fn signed_recipe(width: Width, d: i64) -> (i128, u32) {
    let bits = width.bits();
    let abs_d = u128::from(d.unsigned_abs());
    for shift in 0..bits {
        let scale = 1u128 << (bits + shift);
        let magnitude = scale / abs_d + 1;
        if let Ok(magnitude) = i128::try_from(magnitude) {
            let m = if d < 0 { -magnitude } else { magnitude };
            if prove_signed(width, m, shift) == Some(d) {
                return (m, shift);
            }
        }
    }
    panic!("no {width:?} signed recipe for {d}");
}

fn simulate_unsigned(width: Width, n: u64, magic: u128, shift: u32, add: bool) -> u64 {
    let high = ((u128::from(n) * magic) >> width.bits()) as u64;
    let biased = if add { high + ((n - high) >> 1) } else { high };
    biased >> shift
}

fn simulate_signed(width: Width, n: i64, effective: i128, shift: u32) -> i64 {
    let bits = width.bits();
    let word = 1i128 << bits;
    let half = word / 2;
    // Evaluate the word-sized signed multiply and correction separately.
    let (magic, correction) = if effective >= half {
        (effective - word, i128::from(n))
    } else if effective < -half {
        (effective + word, -i128::from(n))
    } else {
        (effective, 0)
    };
    let high = (i128::from(n) * magic) >> bits;
    let q = (high + correction) >> shift;
    (q + i128::from(q < 0)) as i64
}

#[test]
fn every_accepted_eight_bit_recipe_agrees_for_every_dividend() {
    let width = Width::W8;
    let mut unsigned_divisors = std::collections::BTreeSet::new();
    let mut signed_divisors = std::collections::BTreeSet::new();
    for shift in 0..8 {
        for m in 1..=255 {
            for add_fixup in [false, true] {
                if let Some(d) = prove_unsigned(width, m, shift, add_fixup) {
                    unsigned_divisors.insert(d);
                    for n in 0..=255 {
                        assert_eq!(simulate_unsigned(width, n, m, shift, add_fixup), n / d);
                    }
                }
            }
        }
        for m in -255..=255 {
            if let Some(d) = prove_signed(width, m, shift) {
                signed_divisors.insert(d);
                for n in -128..=127 {
                    assert_eq!(simulate_signed(width, n, m, shift), n / d);
                }
            }
        }
    }
    assert!(unsigned_divisors.into_iter().eq(2..=255));
    assert!(signed_divisors.into_iter().eq((-128..=-2).chain(2..=127)));
}

#[test]
fn sixteen_bit_dividends_are_exhaustive_for_small_divisors_and_selected_primes() {
    let width = Width::W16;
    for d in (2..=257).chain([263, 509, 1021, 4093, 8191, 32749, 65521]) {
        let (m, shift, add) = unsigned_recipe(width, d);
        for n in 0..=u64::from(u16::MAX) {
            assert_eq!(simulate_unsigned(width, n, m, shift, add), n / d);
        }
        if let Ok(d) = i16::try_from(d) {
            for signed_d in [i64::from(d), -i64::from(d)] {
                let (m, shift) = signed_recipe(width, signed_d);
                for n in i64::from(i16::MIN)..=i64::from(i16::MAX) {
                    assert_eq!(simulate_signed(width, n, m, shift), n / signed_d);
                }
            }
        }
    }
}

#[test]
fn thirty_two_and_sixty_four_bit_boundaries_and_seeded_inputs() {
    let mut seed = 0x37cd_e4b6_da22_58d7u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for width in [Width::W32, Width::W64] {
        let max = width.mask();
        let half = 1u64 << (width.bits() - 1);
        let high = (half - 1) as i64;
        let low = -high - 1;
        for d in [2, 3, 5, 7, 10, 31, 257, 65521, half - 1, half, max - 1, max] {
            if width == Width::W64 && d == max - 1 {
                // This recipe requires a 2^128 scale, outside the proof kernel.
                assert_eq!(prove_unsigned(width, 3, 63, true), None);
                for n in [0, 1, d - 1, d, max] {
                    assert_eq!(simulate_unsigned(width, n, 3, 63, true), n / d);
                }
                continue;
            }
            let (m, shift, add) = unsigned_recipe(width, d);
            for n in [0, 1, d - 1, d, d.saturating_add(1).min(max), max - 1, max] {
                assert_eq!(simulate_unsigned(width, n, m, shift, add), n / d);
            }
            for _ in 0..10_000 {
                let n = next() & max;
                assert_eq!(simulate_unsigned(width, n, m, shift, add), n / d);
            }
            if d <= high as u64 {
                for d in [d as i64, -(d as i64)] {
                    let (m, shift) = signed_recipe(width, d);
                    for n in [low, low + 1, -d.abs(), -1, 0, 1, d.abs(), high - 1, high] {
                        assert_eq!(simulate_signed(width, n, m, shift), n / d);
                    }
                    for _ in 0..10_000 {
                        let n = signed_literal(width, next() & max) as i64;
                        assert_eq!(simulate_signed(width, n, m, shift), n / d);
                    }
                }
            }
        }
        let (m, shift) = signed_recipe(width, low);
        for n in [low, low + 1, -1, 0, high] {
            assert_eq!(simulate_signed(width, n, m, shift), n / low);
        }
    }
}

#[test]
fn rejects_invalid_multipliers_shifts_and_the_signed_rounding_boundary() {
    assert_eq!(
        prove_unsigned(Width::W64, 0xcccc_cccc_cccc_cccc, 3, false),
        None
    );
    assert_eq!(prove_unsigned(Width::W64, 0, 4, false), None);
    assert_eq!(prove_unsigned(Width::W64, u128::MAX, 4, false), None);
    assert_eq!(prove_unsigned(Width::W64, 1, 63, true), None);
    assert_eq!(prove_unsigned(Width::W64, 1, u32::MAX, true), None);
    assert_eq!(prove_signed(Width::W64, i128::MIN, 2), None);
    assert_eq!(prove_signed(Width::W64, 1, u32::MAX), None);
    assert_eq!(prove_signed(Width::W8, 64, 0), None);
    assert_eq!(prove_signed(Width::W8, 86, 0), Some(3));
    assert_eq!(prove_signed(Width::W8, -86, 0), None);
    assert_eq!(simulate_signed(Width::W8, -128, -86, 0), 43);
}

const UNSIGNED_TEN: &[u8] = &[
    0x48, 0xb8, 0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // mov rax, magic
    0x48, 0xf7, 0xe1, // mul rcx
    0x48, 0x89, 0xd0, // mov rax, rdx
    0x48, 0xc1, 0xe8, 3,    // shr rax, 3
    0xc3, // ret
];

const SIGNED_TEN: &[u8] = &[
    0x48, 0xb8, 0x67, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, // mov rax, magic
    0x48, 0xf7, 0xe9, // imul rcx
    0x48, 0x89, 0xd0, // mov rax, rdx
    0x48, 0xc1, 0xf8, 2, // sar rax, 2
    0x48, 0x89, 0xc1, // mov rcx, rax
    0x48, 0xc1, 0xe9, 63, // shr rcx, 63
    0x48, 0x01, 0xc8, // add rax, rcx
    0xc3, // ret
];

fn matches(code: &[u8]) -> Vec<DivisionIdiom> {
    const BASE: u64 = 0x140001000;
    let decoded = disasm::disassemble_recursive(code, BASE, &[BASE], 64);
    let function =
        ir::lift_function(None, BASE, &decoded, Vec::new(), Cancellation::NEVER).unwrap();
    let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
    let ssa = Ssa::build_with_opaque_calls(&layout, Cancellation::NEVER).unwrap();
    (0..function.instructions.len())
        .filter_map(|i| match_division(&layout, &ssa, i))
        .collect()
}

fn expect_match(
    code: &[u8],
    divisor: i128,
    signed: bool,
    part: RegisterPart,
    parent: Gpr,
    end: usize,
) {
    let matches = matches(code);
    let idiom = matches
        .iter()
        .find(|m| m.divisor == divisor)
        .expect("expected proved quotient");
    assert_eq!(idiom.signed, signed);
    assert!(!idiom.remainder);
    assert_eq!(
        idiom.dividend.register,
        Register {
            part,
            parent: Gpr::Rcx
        }
    );
    assert_eq!(idiom.dividend.definition, Definition::Entry);
    assert_eq!(
        idiom.result,
        RegisterValue {
            register: Register { part, parent },
            definition: Definition::Write(end)
        }
    );
    assert!(idiom.sources.iter().copied().eq(0..=end));
}

#[test]
fn matches_specified_x64_and_thirty_two_bit_operand_forms() {
    expect_match(UNSIGNED_TEN, 10, false, RegisterPart::Full64, Gpr::Rax, 3);
    expect_match(SIGNED_TEN, 10, true, RegisterPart::Full64, Gpr::Rax, 6);
    expect_match(
        &[
            0xb8, 0xcd, 0xcc, 0xcc, 0xcc, 0xf7, 0xe1, 0xc1, 0xea, 3, 0xc3,
        ],
        10,
        false,
        RegisterPart::Low32,
        Gpr::Rdx,
        2,
    );
}

#[test]
fn matches_msvc_x64_output_and_unsigned_add_fixup() {
    let unsigned_msvc = [
        &UNSIGNED_TEN[..13],
        &[0x48, 0xc1, 0xea, 3, 0x48, 0x8b, 0xc2, 0xc3],
    ]
    .concat();
    let signed_msvc = [
        &SIGNED_TEN[..13],
        &[
            0x48, 0xc1, 0xfa, 2, 0x48, 0x8b, 0xc2, 0x48, 0xc1, 0xe8, 63, 0x48, 0x03, 0xc2, 0xc3,
        ],
    ]
    .concat();
    expect_match(&unsigned_msvc, 10, false, RegisterPart::Full64, Gpr::Rdx, 2);
    expect_match(&signed_msvc, 10, true, RegisterPart::Full64, Gpr::Rax, 5);

    let seven = [
        0xb8, 0x25, 0x49, 0x92, 0x24, // mov eax, 0x24924925
        0xf7, 0xe1, // mul ecx
        0x29, 0xd1, // sub ecx, edx
        0xd1, 0xe9, // shr ecx, 1
        0x01, 0xd1, // add ecx, edx
        0xc1, 0xe9, 2, // shr ecx, 2
        0xc3,
    ];
    expect_match(&seven, 7, false, RegisterPart::Low32, Gpr::Rcx, 5);
}

#[test]
fn matches_signed_multiplier_correction_and_negated_divisor() {
    let plus_seven = [
        0xb8, 0x93, 0x24, 0x49, 0x92, // mov eax, 0x92492493
        0xf7, 0xe9, // imul ecx
        0x01, 0xca, // add edx, ecx
        0xc1, 0xfa, 2, // sar edx, 2
        0xc1, 0xe9, 31, // shr ecx, 31
        0x01, 0xca, // add edx, ecx
        0xc3,
    ];
    expect_match(&plus_seven, 7, true, RegisterPart::Low32, Gpr::Rdx, 5);
    let minus_three = [
        0xb8, 0x55, 0x55, 0x55, 0x55, // mov eax, 0x55555555
        0xf7, 0xe9, // imul ecx
        0x29, 0xca, // sub edx, ecx
        0xd1, 0xfa, // sar edx, 1
        0x89, 0xd0, // mov eax, edx
        0xc1, 0xe8, 31, // shr eax, 31
        0x01, 0xc2, // add edx, eax
        0xc3,
    ];
    expect_match(&minus_three, -3, true, RegisterPart::Low32, Gpr::Rdx, 6);
}

#[test]
fn matcher_refuses_nonconstant_magic_partial_registers_and_bypassing_edges() {
    let nonconstant = [0x48, 0xf7, 0xe1, 0x48, 0xc1, 0xea, 3, 0xc3];
    assert!(matches(&nonconstant).is_empty());

    let partial = [&UNSIGNED_TEN[..16], &[0xb0, 0x01], &UNSIGNED_TEN[16..]].concat();
    assert!(matches(&partial).is_empty());

    // A second branch enters the final shift without executing the product.
    let bypass = [&[0x74, 16], UNSIGNED_TEN].concat();
    assert!(matches(&bypass).iter().all(|m| m.divisor != 10));

    let mut wrong_shift = SIGNED_TEN.to_vec();
    wrong_shift[26] = 62;
    assert!(matches(&wrong_shift).is_empty());

    let opaque = [
        &UNSIGNED_TEN[..13],
        &[0x48, 0x0f, 0xc9],
        &UNSIGNED_TEN[13..],
    ]
    .concat();
    assert!(matches(&opaque).iter().all(|m| m.divisor != 10));
}

fn terminal_remainder(bytes: &[u8]) -> Option<(Register, i128)> {
    let va = 0x1_4000_1000;
    let cancel = Cancellation::NEVER;
    let decoded = disasm::disassemble_recursive(bytes, va, &[va], 64);
    let lifted = ir::lift_function(None, va, &decoded, Vec::new(), cancel).unwrap();
    let layout = Layout::new(&lifted, cancel).unwrap();
    match_terminal_remainder(&layout)
}

#[test]
fn terminal_remainder_checks_mask_branch_and_both_return_arms() {
    let bytes = [
        0x81, 0xe1, 0x07, 0x00, 0x00, 0x80, // and ecx, 80000007h
        0x7d, 0x09, // jge positive
        0x8d, 0x41, 0xff, // lea eax, [rcx-1]
        0x83, 0xc8, 0xf8, // or eax, -8
        0xff, 0xc0, // inc eax
        0xc3, // ret
        0x8b, 0xc1, // positive: mov eax, ecx
        0xc3, // ret
    ];
    assert_eq!(
        terminal_remainder(&bytes),
        Some((
            Register {
                parent: Gpr::Rcx,
                part: RegisterPart::Low32
            },
            8
        ))
    );
    for (at, byte) in [
        (2, 5),     // non-contiguous mask
        (5, 0),     // missing sign bit
        (6, 0x7c),  // inverted branch without swapping the arms
        (7, 0x06),  // independent entry into the negative arm
        (10, 0xfe), // subtracts two
        (13, 0xf0), // fills the wrong high bits
        (15, 0xc1), // increments ecx instead of eax
        (18, 0xc2), // copied register is edx
    ] {
        let mut changed = bytes;
        changed[at] = byte;
        assert!(terminal_remainder(&changed).is_none(), "offset {at}");
    }

    let sign_branch = [
        &bytes[..6],
        &[0x78, 0x03], // js negative
        &bytes[17..],
        &bytes[8..17],
    ]
    .concat();
    assert_eq!(terminal_remainder(&sign_branch), terminal_remainder(&bytes));
}
