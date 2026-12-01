//! The built-in hash spec registry (suite plan T02 §4.3).
//!
//! Each spec reproduces an algorithm whose definition is public. Where the
//! OALabs HashDB project lists the same algorithm, the spec takes its name
//! (`ror13_add`, `add_ror13`, `crc32_bzip2`, ...) so analysts can
//! cross-reference; HashDB was read for reference only and nothing is copied
//! from it. `tests/api_hash.rs` checks every family against published values:
//! HashDB's `TEST_1` values, Metasploit's `block_api` constants, the CRC
//! RevEng catalogue's check values, the FNV reference test vectors, and the
//! one-at-a-time and MurmurHash3 values printed on Wikipedia.
//!
//! | Specs | Definition |
//! |---|---|
//! | `ror13_add`, `add_ror13`, `ror7_add`, `ror9_add`, `ror11_add`, `rol5_add`, `rol7_add`, `rol9_add`, `rol3_xor`, `rol7_xor`, `rol9_xor`, `xor_rol9` | Rotate and mix each byte of the ASCII name, from zero, in the step order the name gives: `ror13_add` rotates then adds, `add_ror13` adds then rotates (FLARE `shellcode_hashes`, HashDB) |
//! | `ror13_add_utf16_upper_nul` | The module half of `block_api` on its own. The function half on its own, ROR13-add with the terminator, equals `add_ror13`: rotating once more after a zero byte is the mix-first order |
//! | `ror13_add_upper` | `ror13_add` over the upper-cased name |
//! | `ror13_add_block_api` | Metasploit `block_api`: ROR13-add over the upper-cased UTF-16LE module name with its terminator, plus ROR13-add over the ASCII function name with its terminator |
//! | `crc32`, `crc32_upper`, `crc32_lower`, `crc32_jamcrc`, `crc32_bzip2`, `crc32_mpeg2`, `crc32c` | RevEng's CRC-32/ISO-HDLC (three case forms), CRC-32/JAMCRC, CRC-32/BZIP2, CRC-32/MPEG-2, and CRC-32/ISCSI |
//! | `fnv1`, `fnv1a`, `fnv1_64`, `fnv1a_64`, `fnv1a_lower`, `fnv1a_upper` | FNV-1 and FNV-1a with the standard offset bases |
//! | `djb2`, `djb2_xor`, `djb2_upper`, `djb2_lower` | djb2 from 5381, adding or XORing each byte |
//! | `sdbm`, `sdbm_lower`, `sdbm_64` | sdbm (`h * 65599 + byte`) from zero |
//! | `one_at_a_time` | Jenkins one-at-a-time from zero |
//! | `murmur3_32` | MurmurHash3 x86 32-bit, seed zero |
//! | `x65599_utf16_upper` | `RtlHashUnicodeString` with `CaseInSensitive` and `HASH_STRING_ALGORITHM_X65599` |
//!
//! Rotation counts and families outside this list are expressible as a
//! [`HashSpec`] and can be passed to [`super::Index::new`]. No two built-in
//! specs agree on every name (a unit test probes this), so one cluster is
//! never reported twice under two names for the same algorithm.

use super::{Case, Combine, Encoding, Family, HashSpec, Mix, NameForm, Order, Rotation, Width};

const CRC32_POLYNOMIAL: u32 = 0x04c1_1db7;
const CRC32C_POLYNOMIAL: u32 = 0x1edc_6f41;
const FNV32_OFFSET_BASIS: u64 = 0x811c_9dc5;
const FNV64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const DJB2_INIT: u64 = 5381;

fn spec(name: &str, family: Family, width: Width, init: u64, form: NameForm) -> HashSpec {
    HashSpec {
        name: name.to_owned(),
        family,
        width,
        init,
        final_xor: 0,
        form,
        combine: None,
    }
}

fn cased(case: Case) -> NameForm {
    NameForm {
        case,
        ..NameForm::ASCII
    }
}

fn rotate(rotation: Rotation, count: u32, mix: Mix, order: Order) -> Family {
    Family::Rotate {
        rotation,
        count,
        mix,
        order,
    }
}

fn crc(name: &str, polynomial: u32, reflected: bool, final_xor: u64, case: Case) -> HashSpec {
    HashSpec {
        final_xor,
        ..spec(
            name,
            Family::Crc32 {
                polynomial,
                reflected,
            },
            Width::Bits32,
            0xffff_ffff,
            cased(case),
        )
    }
}

/// The registry, in a fixed order that scans and hits follow.
pub fn builtin() -> Vec<HashSpec> {
    use Case::{AsIs, Lower, Upper};
    use Mix::{Add, Xor};
    use Order::{MixFirst, RotateFirst};
    use Rotation::{Left, Right};
    use Width::{Bits32, Bits64};

    let ascii = NameForm::ASCII;
    let ascii_nul = NameForm {
        include_nul: true,
        ..ascii
    };
    let utf16_upper_nul = NameForm {
        case: Upper,
        encoding: Encoding::Utf16Le,
        include_nul: true,
    };
    let ror13 = rotate(Right, 13, Add, RotateFirst);
    let mut specs = vec![
        spec("ror13_add", ror13, Bits32, 0, ascii),
        spec("ror13_add_upper", ror13, Bits32, 0, cased(Upper)),
        spec(
            "ror13_add_utf16_upper_nul",
            ror13,
            Bits32,
            0,
            utf16_upper_nul,
        ),
        HashSpec {
            combine: Some(Combine {
                module: utf16_upper_nul,
                mix: Add,
            }),
            ..spec("ror13_add_block_api", ror13, Bits32, 0, ascii_nul)
        },
        spec(
            "add_ror13",
            rotate(Right, 13, Add, MixFirst),
            Bits32,
            0,
            ascii,
        ),
    ];
    for (name, rotation, count, mix, order) in [
        ("ror7_add", Right, 7, Add, RotateFirst),
        ("ror9_add", Right, 9, Add, RotateFirst),
        ("ror11_add", Right, 11, Add, RotateFirst),
        ("rol5_add", Left, 5, Add, RotateFirst),
        ("rol7_add", Left, 7, Add, RotateFirst),
        ("rol9_add", Left, 9, Add, RotateFirst),
        ("rol3_xor", Left, 3, Xor, RotateFirst),
        ("rol7_xor", Left, 7, Xor, RotateFirst),
        ("rol9_xor", Left, 9, Xor, RotateFirst),
        ("xor_rol9", Left, 9, Xor, MixFirst),
    ] {
        specs.push(spec(
            name,
            rotate(rotation, count, mix, order),
            Bits32,
            0,
            ascii,
        ));
    }
    specs.extend([
        crc("crc32", CRC32_POLYNOMIAL, true, 0xffff_ffff, AsIs),
        crc("crc32_upper", CRC32_POLYNOMIAL, true, 0xffff_ffff, Upper),
        crc("crc32_lower", CRC32_POLYNOMIAL, true, 0xffff_ffff, Lower),
        crc("crc32_jamcrc", CRC32_POLYNOMIAL, true, 0, AsIs),
        crc("crc32_bzip2", CRC32_POLYNOMIAL, false, 0xffff_ffff, AsIs),
        crc("crc32_mpeg2", CRC32_POLYNOMIAL, false, 0, AsIs),
        crc("crc32c", CRC32C_POLYNOMIAL, true, 0xffff_ffff, AsIs),
        spec("fnv1", Family::Fnv1, Bits32, FNV32_OFFSET_BASIS, ascii),
        spec("fnv1a", Family::Fnv1a, Bits32, FNV32_OFFSET_BASIS, ascii),
        spec("fnv1_64", Family::Fnv1, Bits64, FNV64_OFFSET_BASIS, ascii),
        spec("fnv1a_64", Family::Fnv1a, Bits64, FNV64_OFFSET_BASIS, ascii),
        spec(
            "fnv1a_lower",
            Family::Fnv1a,
            Bits32,
            FNV32_OFFSET_BASIS,
            cased(Lower),
        ),
        spec(
            "fnv1a_upper",
            Family::Fnv1a,
            Bits32,
            FNV32_OFFSET_BASIS,
            cased(Upper),
        ),
        spec("djb2", Family::Djb2 { mix: Add }, Bits32, DJB2_INIT, ascii),
        spec(
            "djb2_xor",
            Family::Djb2 { mix: Xor },
            Bits32,
            DJB2_INIT,
            ascii,
        ),
        spec(
            "djb2_upper",
            Family::Djb2 { mix: Add },
            Bits32,
            DJB2_INIT,
            cased(Upper),
        ),
        spec(
            "djb2_lower",
            Family::Djb2 { mix: Add },
            Bits32,
            DJB2_INIT,
            cased(Lower),
        ),
        spec("sdbm", Family::Sdbm, Bits32, 0, ascii),
        spec("sdbm_lower", Family::Sdbm, Bits32, 0, cased(Lower)),
        spec("sdbm_64", Family::Sdbm, Bits64, 0, ascii),
        spec("one_at_a_time", Family::OneAtATime, Bits32, 0, ascii),
        spec("murmur3_32", Family::Murmur3, Bits32, 0, ascii),
        spec(
            "x65599_utf16_upper",
            Family::X65599,
            Bits32,
            0,
            NameForm {
                case: Upper,
                encoding: Encoding::Utf16Le,
                include_nul: false,
            },
        ),
    ]);
    specs
}

#[cfg(test)]
mod tests {
    use super::super::MAX_SPECS;
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn registry_is_valid_unique_and_within_the_spec_cap() {
        let specs = builtin();
        assert!(specs.len() <= MAX_SPECS);
        let names: BTreeSet<_> = specs.iter().map(|spec| spec.name.as_str()).collect();
        assert_eq!(names.len(), specs.len());
        for spec in &specs {
            spec.validate().unwrap();
        }
        assert_eq!(crate::api::hash::specs(), specs.as_slice());
    }

    #[test]
    fn no_two_specs_agree_on_every_probe() {
        const PROBES: [(&str, &str); 5] = [
            ("kernel32.dll", "LoadLibraryA"),
            ("ntdll.dll", "NtClose"),
            ("ws2_32.dll", "WSAStartup"),
            ("user32.dll", "a"),
            ("KERNELBASE.dll", "get_proc_address_9"),
        ];
        let specs = builtin();
        let values: Vec<Vec<u64>> = specs
            .iter()
            .map(|spec| {
                PROBES
                    .iter()
                    .map(|&(module, function)| spec.hash_export(module, function).unwrap())
                    .collect()
            })
            .collect();
        for (a, first) in specs.iter().enumerate() {
            for (b, second) in specs.iter().enumerate().skip(a + 1) {
                assert_ne!(values[a], values[b], "{} and {}", first.name, second.name);
            }
        }
    }
}
