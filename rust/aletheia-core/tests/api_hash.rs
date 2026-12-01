//! Export-name hash specs, index, and clustered immediate matcher (suite plan
//! T02-P3, the hash half of T02-M4's check).
//!
//! - Every built-in spec, and a grid of custom specs over every family,
//!   agrees with [`naive`], a second implementation written here from the
//!   published definitions with different arithmetic (bitwise CRC, `u128`
//!   products, shift-built rotates).
//! - Every family reproduces published values. Sources, fetched 2026-11-27:
//!   HashDB `TEST_1` values (`https://github.com/OALabs/hashdb`,
//!   `algorithms/*.py`; each is the hash of [`HASHDB_INPUT`] per
//!   `tests/test_algorithms.py`), Metasploit's x64 `block_api` stager
//!   constants (`external/source/shellcode/windows/x64/src/block/`), the CRC
//!   RevEng catalogue (`https://reveng.sourceforge.io/crc-catalogue/17plus.htm`),
//!   the FNV reference vectors (`https://github.com/lcn2/fnv`,
//!   `test_fnv.c`), and Wikipedia's "Jenkins hash function" and
//!   "MurmurHash" articles. The T02-P3 report records each URL and SHA-256.
//! - The matcher finds exactly the three clusters of T02-M4's layout and no
//!   hit for the lone constant: on hand-assembled PEs (always run) and on
//!   `tests/fixtures/api_hash_resolver.asm` built with MASM (`#[ignore]`,
//!   MSVC x64 only).

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "../../test-support/corpus.rs"]
mod corpus;
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "../../test-support/msvc.rs"]
mod msvc;
#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;

use aletheia_core::{
    analysis::{self, AnalysisSnapshot},
    api::hash::{
        Budgets, Candidate, Case, Combine, Encoding, Family, HashScan, HashSpec, Index,
        IndexLimits, MAX_INDEX_BYTES, Mix, NameForm, NameSet, Order, Rotation, ScanError, Width,
        scan_function, specs,
    },
    cancellation::{self, Cancellation},
    pe,
};
use pe_builder::{CODE, PeBuilder, RDATA};

/// HashDB's `TEST_1` input.
const HASHDB_INPUT: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// RevEng's check input.
const CHECK_INPUT: &str = "123456789";
const FOX: &str = "The quick brown fox jumps over the lazy dog";

// Fixture constants, shared with `api_hash_resolver.asm` and checked by
// `fixture_constants_are_the_hashes_they_claim`.
const LOAD_LIBRARY_A_BLOCK_API: u32 = 0x0726_774c;
const VIRTUAL_ALLOC_BLOCK_API: u32 = 0xe553_a458;
const GET_PROC_ADDRESS_FNV1A: u32 = 0xf8f4_5725;
const EXIT_PROCESS_FNV1A: u32 = 0x0e80_fd3a;
const CREATE_FILE_W_CRC32: u32 = 0xa1ef_e929;
const WRITE_FILE_CRC32: u32 = 0xcce9_5612;
const WIN_EXEC_ROR13: u32 = 0x0e8a_fe98;
const VIRTUAL_PROTECT_FNV1A_64: u64 = 0xed10_0622_3abb_bd53;
const CREATE_THREAD_FNV1A_64: u64 = 0xac14_ee10_6ff0_f8b9;

/// A second implementation of every family, from the public definitions.
mod naive {
    use aletheia_core::api::hash::{
        Case, Encoding, Family, HashSpec, Mix, NameForm, Order, Rotation, Width,
    };

    fn folded(text: &str, case: Case) -> String {
        match case {
            Case::AsIs => text.to_owned(),
            Case::Upper => text.to_ascii_uppercase(),
            Case::Lower => text.to_ascii_lowercase(),
        }
    }

    /// Code units: bytes for ASCII, UTF-16 units for UTF-16LE.
    fn units(text: &str, form: &NameForm) -> Vec<u128> {
        let text = folded(text, form.case);
        let mut units: Vec<u128> = match form.encoding {
            Encoding::Ascii => text.bytes().map(u128::from).collect(),
            Encoding::Utf16Le => text.encode_utf16().map(u128::from).collect(),
        };
        if form.include_nul {
            units.push(0);
        }
        units
    }

    fn bytes(text: &str, form: &NameForm) -> Vec<u128> {
        let units = units(text, form);
        match form.encoding {
            Encoding::Ascii => units,
            Encoding::Utf16Le => units
                .into_iter()
                .flat_map(|unit| [unit % 256, unit / 256])
                .collect(),
        }
    }

    fn bits(width: Width) -> u32 {
        match width {
            Width::Bits32 => 32,
            Width::Bits64 => 64,
        }
    }

    fn rotate_left(value: u128, count: u32, bits: u32) -> u128 {
        let modulus = 1u128 << bits;
        ((value << count) | (value >> (bits - count))) % modulus
    }

    fn crc(polynomial: u32, reflected: bool, init: u128, data: &[u128]) -> u128 {
        let polynomial = u128::from(polynomial);
        let mut crc = init;
        for &byte in data {
            if reflected {
                // Process the reflected register against the reflected polynomial.
                let reversed = u128::from((polynomial as u32).reverse_bits());
                crc ^= byte;
                for _ in 0..8 {
                    crc = if crc % 2 == 1 {
                        (crc >> 1) ^ reversed
                    } else {
                        crc >> 1
                    };
                }
            } else {
                crc ^= byte << 24;
                for _ in 0..8 {
                    let top = (crc >> 31) & 1 == 1;
                    crc = (crc << 1) % (1 << 32);
                    if top {
                        crc ^= polynomial;
                    }
                }
            }
        }
        crc
    }

    fn murmur3(seed: u128, data: &[u128]) -> u128 {
        const M: u128 = 1 << 32;
        let rol = |value: u128, count: u32| rotate_left(value, count, 32);
        let (c1, c2) = (0xcc9e_2d51u128, 0x1b87_3593u128);
        let mut hash = seed;
        let full = data.len() / 4 * 4;
        for chunk in data[..full].chunks(4) {
            let mut k = chunk[0] + (chunk[1] << 8) + (chunk[2] << 16) + (chunk[3] << 24);
            k = k * c1 % M;
            k = rol(k, 15);
            k = k * c2 % M;
            hash ^= k;
            hash = rol(hash, 13);
            hash = (hash * 5 + 0xe654_6b64) % M;
        }
        let rest = &data[full..];
        if !rest.is_empty() {
            let mut k = 0;
            for (index, &byte) in rest.iter().enumerate() {
                k += byte << (8 * index);
            }
            k = k * c1 % M;
            k = rol(k, 15);
            k = k * c2 % M;
            hash ^= k;
        }
        hash ^= data.len() as u128 % M;
        hash ^= hash >> 16;
        hash = hash * 0x85eb_ca6b % M;
        hash ^= hash >> 13;
        hash = hash * 0xc2b2_ae35 % M;
        hash ^ (hash >> 16)
    }

    pub fn hash(spec: &HashSpec, text: &str, form: &NameForm) -> u64 {
        let bits = bits(spec.width);
        let modulus = 1u128 << bits;
        let init = u128::from(spec.init);
        let data = bytes(text, form);
        let mixed = |hash: u128, byte: u128, mix: Mix| match mix {
            Mix::Add => (hash + byte) % modulus,
            Mix::Xor => hash ^ byte,
        };
        let value = match spec.family {
            Family::Rotate {
                rotation,
                count,
                mix,
                order,
            } => {
                let left = match rotation {
                    Rotation::Left => count,
                    Rotation::Right => bits - count,
                };
                data.iter().fold(init, |hash, &byte| match order {
                    Order::RotateFirst => mixed(rotate_left(hash, left, bits), byte, mix),
                    Order::MixFirst => rotate_left(mixed(hash, byte, mix), left, bits),
                })
            }
            Family::Crc32 {
                polynomial,
                reflected,
            } => crc(polynomial, reflected, init, &data),
            Family::Fnv1 | Family::Fnv1a => {
                let prime: u128 = if bits == 32 {
                    16_777_619
                } else {
                    1_099_511_628_211
                };
                data.iter().fold(init, |hash, &byte| {
                    if spec.family == Family::Fnv1 {
                        (hash * prime % modulus) ^ byte
                    } else {
                        (hash ^ byte) * prime % modulus
                    }
                })
            }
            Family::Djb2 { mix } => data.iter().fold(init, |hash, &byte| {
                mixed(((hash << 5) + hash) % modulus, byte, mix)
            }),
            Family::Sdbm => data
                .iter()
                .fold(init, |hash, &byte| (hash * 65_599 + byte) % modulus),
            Family::OneAtATime => {
                const M: u128 = 1 << 32;
                let mut hash = init;
                for &byte in &data {
                    hash = (hash + byte) % M;
                    hash = (hash + (hash << 10)) % M;
                    hash ^= hash >> 6;
                }
                hash = (hash + (hash << 3)) % M;
                hash ^= hash >> 11;
                (hash + (hash << 15)) % M
            }
            Family::Murmur3 => murmur3(init, &data),
            Family::X65599 => units(text, form)
                .into_iter()
                .fold(init, |hash, unit| (hash * 65_599 + unit) % modulus),
        };
        (value as u64) ^ spec.final_xor
    }

    pub fn hash_export(spec: &HashSpec, module: &str, function: &str) -> u64 {
        let function = hash(spec, function, &spec.form);
        match &spec.combine {
            Some(combine) => {
                let module = hash(spec, module, &combine.module);
                let modulus = 1u128 << bits(spec.width);
                match combine.mix {
                    Mix::Add => ((u128::from(module) + u128::from(function)) % modulus) as u64,
                    Mix::Xor => module ^ function,
                }
            }
            None => function,
        }
    }
}

fn builtin(name: &str) -> &'static HashSpec {
    specs()
        .iter()
        .find(|spec| spec.name == name)
        .unwrap_or_else(|| panic!("no built-in spec {name}"))
}

fn custom(family: Family, width: Width, init: u64, form: NameForm) -> HashSpec {
    HashSpec {
        name: "custom".into(),
        family,
        width,
        init,
        final_xor: 0,
        form,
        combine: None,
    }
}

/// Custom specs over the parameter space the registry leaves out.
fn custom_grid() -> Vec<HashSpec> {
    let forms = [
        NameForm::ASCII,
        NameForm {
            case: Case::Lower,
            encoding: Encoding::Utf16Le,
            include_nul: true,
        },
        NameForm {
            case: Case::Upper,
            encoding: Encoding::Ascii,
            include_nul: true,
        },
    ];
    let mut families = vec![
        Family::Crc32 {
            polynomial: 0x814141ab,
            reflected: false,
        },
        Family::Crc32 {
            polynomial: 0xf4acfb13,
            reflected: true,
        },
        Family::Fnv1,
        Family::Fnv1a,
        Family::Djb2 { mix: Mix::Add },
        Family::Djb2 { mix: Mix::Xor },
        Family::Sdbm,
        Family::OneAtATime,
        Family::Murmur3,
        Family::X65599,
    ];
    for count in [1, 5, 13, 31] {
        for rotation in [Rotation::Left, Rotation::Right] {
            for mix in [Mix::Add, Mix::Xor] {
                for order in [Order::RotateFirst, Order::MixFirst] {
                    families.push(Family::Rotate {
                        rotation,
                        count,
                        mix,
                        order,
                    });
                }
            }
        }
    }
    let mut grid = Vec::new();
    for family in families {
        for width in [Width::Bits32, Width::Bits64] {
            for (index, form) in forms.iter().enumerate() {
                let mut spec = custom(family, width, 0x1234_5678 * index as u64, *form);
                spec.final_xor = if index == 1 { 0x9e37_79b9 } else { 0 };
                if index == 2 {
                    spec.combine = Some(Combine {
                        module: forms[1],
                        mix: Mix::Xor,
                    });
                }
                if spec.validate().is_ok() {
                    grid.push(spec);
                }
            }
        }
    }
    grid
}

fn agreement_names() -> Vec<String> {
    let index = Index::builtin().unwrap();
    let mut names: Vec<String> = index
        .names()
        .functions()
        .step_by(97)
        .map(str::to_owned)
        .collect();
    names.extend(index.names().modules().map(str::to_owned));
    names.extend(
        [
            "",
            "a",
            "Z",
            " ",
            "~",
            "a_b.C-d",
            HASHDB_INPUT,
            FOX,
            CHECK_INPUT,
        ]
        .map(str::to_owned),
    );
    names.push("x".repeat(256));
    names.push("Ab".repeat(37) + "c");
    names
}

#[test]
fn every_spec_agrees_with_the_naive_implementation() {
    let names = agreement_names();
    let modules = ["kernel32.dll", "WS2_32.DLL", "ntdll.dll", "x"];
    let mut checked = 0usize;
    for spec in specs().iter().chain(&custom_grid()) {
        for name in &names {
            assert_eq!(
                spec.hash(name).unwrap(),
                naive::hash(spec, name, &spec.form),
                "{spec:?} on {name:?}"
            );
            checked += 1;
        }
        for module in modules {
            for name in names.iter().step_by(7) {
                assert_eq!(
                    spec.hash_export(module, name).unwrap(),
                    naive::hash_export(spec, module, name),
                    "{spec:?} on {module}!{name}"
                );
            }
        }
    }
    // Guard against a vacuous run: the grid and the name sample are large.
    assert!(custom_grid().len() > 100);
    assert!(checked > 20_000, "{checked}");
}

#[test]
fn rotate_and_add_families_match_hashdb_test_values() {
    for (spec, expected) in [
        ("ror13_add", 2_879_724_916u64),
        ("add_ror13", 3_953_483_048),
        ("ror7_add", 1_892_787_106),
        ("ror9_add", 3_168_699_451),
        ("ror11_add", 1_347_818_236),
        ("rol5_add", 4_160_318_296),
        ("rol7_add", 2_379_854_656),
        ("rol9_add", 1_175_244_391),
        ("rol3_xor", 831_512_572),
        ("rol7_xor", 2_845_590_054),
        ("rol9_xor", 433_466_918),
        ("xor_rol9", 2_891_729_971),
        ("crc32", 532_866_770),
        ("crc32_bzip2", 2_691_965_320),
        ("crc32_mpeg2", 1_603_001_975),
        ("fnv1", 116_207_608),
        ("fnv1a", 2_603_339_342),
        ("fnv1_64", 10_612_290_624_328_353_880),
        ("fnv1a_64", 14_074_705_352_429_455_374),
        // HashDB djb2_nokoyawa: 5381, upper-cased letters.
        ("djb2_upper", 3_792_689_168),
        // HashDB sdbm_65599_x64.
        ("sdbm_64", 18_326_187_587_583_583_519),
        // HashDB brc4_joaat.
        ("one_at_a_time", 4_059_668_722),
    ] {
        assert_eq!(
            builtin(spec).hash(HASHDB_INPUT).unwrap(),
            expected,
            "{spec}"
        );
    }
    // sdbm and x65599 reduce the same products modulo 2^32.
    let sdbm_64 = 18_326_187_587_583_583_519u64;
    assert_eq!(
        builtin("sdbm").hash(HASHDB_INPUT).unwrap(),
        sdbm_64 & 0xffff_ffff
    );
    let x65599 = custom(
        Family::X65599,
        Width::Bits32,
        0,
        NameForm {
            encoding: Encoding::Utf16Le,
            ..NameForm::ASCII
        },
    );
    assert_eq!(x65599.hash(HASHDB_INPUT).unwrap(), sdbm_64 & 0xffff_ffff);
    // HashDB djb2_uppercase, djb2_lowercase, and DJB2_Upper_3698 vary the seed.
    let djb2 = |init, case| {
        custom(
            Family::Djb2 { mix: Mix::Add },
            Width::Bits32,
            init,
            NameForm {
                case,
                ..NameForm::ASCII
            },
        )
    };
    assert_eq!(
        djb2(4919, Case::Upper).hash(HASHDB_INPUT).unwrap(),
        0x07ab_31c2
    );
    assert_eq!(
        djb2(0x624, Case::Lower).hash(HASHDB_INPUT).unwrap(),
        0xd87d_4bef
    );
    assert_eq!(
        djb2(3698, Case::Upper).hash(HASHDB_INPUT).unwrap(),
        3_023_272_509
    );
}

#[test]
fn block_api_matches_metasploit_stager_constants() {
    let spec = builtin("ror13_add_block_api");
    for (module, function, expected) in [
        ("kernel32.dll", "LoadLibraryA", 0x0726_774c),
        ("kernel32.dll", "VirtualAlloc", 0xe553_a458),
        ("ws2_32.dll", "WSAStartup", 0x006b_8029),
        ("ws2_32.dll", "WSASocketA", 0xe0df_0fea),
        ("ws2_32.dll", "connect", 0x6174_a599),
        ("ws2_32.dll", "bind", 0x6737_dbc2),
        ("ws2_32.dll", "listen", 0xff38_e9b7),
        ("ws2_32.dll", "accept", 0xe13b_ec74),
        ("ws2_32.dll", "closesocket", 0x614d_6e75),
        ("ws2_32.dll", "recv", 0x5fc8_d902),
    ] {
        assert_eq!(
            spec.hash_export(module, function).unwrap(),
            expected,
            "{module}!{function}"
        );
        // Module case does not matter: the module half is upper-cased.
        let upper = module.to_ascii_uppercase();
        assert_eq!(spec.hash_export(&upper, function).unwrap(), expected);
        // The halves are registry specs of their own.
        let module_half = builtin("ror13_add_utf16_upper_nul").hash(module).unwrap();
        let function_half = builtin("add_ror13").hash(function).unwrap();
        assert_eq!((module_half + function_half) & 0xffff_ffff, expected);
    }
}

#[test]
fn crc_specs_match_the_reveng_check_values() {
    for (spec, check) in [
        ("crc32", 0xcbf4_3926u64),
        ("crc32_jamcrc", 0x340b_c6d9),
        ("crc32_bzip2", 0xfc89_1918),
        ("crc32_mpeg2", 0x0376_e6e7),
        ("crc32c", 0xe306_9283),
    ] {
        assert_eq!(builtin(spec).hash(CHECK_INPUT).unwrap(), check, "{spec}");
    }
    // Other polynomials and seeds: CRC-32/CKSUM, CRC-32/AIXM, CRC-32/AUTOSAR.
    let crc = |polynomial, reflected, init, final_xor| HashSpec {
        final_xor,
        ..custom(
            Family::Crc32 {
                polynomial,
                reflected,
            },
            Width::Bits32,
            init,
            NameForm::ASCII,
        )
    };
    assert_eq!(
        crc(0x04c11db7, false, 0, 0xffff_ffff)
            .hash(CHECK_INPUT)
            .unwrap(),
        0x765e_7680
    );
    assert_eq!(
        crc(0x814141ab, false, 0, 0).hash(CHECK_INPUT).unwrap(),
        0x3010_bf7f
    );
    assert_eq!(
        crc(0xf4acfb13, true, 0xffff_ffff, 0xffff_ffff)
            .hash(CHECK_INPUT)
            .unwrap(),
        0x1697_d06a
    );
}

#[test]
fn fnv_specs_match_the_reference_vectors() {
    for (text, fnv1, fnv1a, fnv1_64, fnv1a_64) in [
        (
            "",
            0x811c_9dc5u64,
            0x811c_9dc5u64,
            0xcbf2_9ce4_8422_2325u64,
            0xcbf2_9ce4_8422_2325u64,
        ),
        (
            "a",
            0x050c_5d7e,
            0xe40c_292c,
            0xaf63_bd4c_8601_b7be,
            0xaf63_dc4c_8601_ec8c,
        ),
        (
            "foobar",
            0x31f0_b262,
            0xbf9c_f968,
            0x340d_8765_a4dd_a9c2,
            0x8594_4171_f739_67e8,
        ),
    ] {
        assert_eq!(builtin("fnv1").hash(text).unwrap(), fnv1, "{text:?}");
        assert_eq!(builtin("fnv1a").hash(text).unwrap(), fnv1a, "{text:?}");
        assert_eq!(builtin("fnv1_64").hash(text).unwrap(), fnv1_64, "{text:?}");
        assert_eq!(
            builtin("fnv1a_64").hash(text).unwrap(),
            fnv1a_64,
            "{text:?}"
        );
    }
}

#[test]
fn one_at_a_time_and_murmur3_match_wikipedia() {
    let oaat = builtin("one_at_a_time");
    assert_eq!(oaat.hash("a").unwrap(), 0xca2e_9442);
    assert_eq!(oaat.hash(FOX).unwrap(), 0x519e_91f5);
    for (text, seed, expected) in [
        ("", 0, 0),
        ("", 1, 0x514e_28b7),
        ("", 0xffff_ffff, 0x81f1_6f39),
        ("test", 0, 0xba6b_d213),
        ("test", 0x9747_b28c, 0x704b_81dc),
        ("Hello, world!", 0, 0xc036_3e43),
        ("Hello, world!", 0x9747_b28c, 0x2488_4cba),
        (FOX, 0, 0x2e4f_f723),
        (FOX, 0x9747_b28c, 0x2fa8_26cd),
    ] {
        let spec = custom(Family::Murmur3, Width::Bits32, seed, NameForm::ASCII);
        assert_eq!(
            spec.hash(text).unwrap(),
            expected,
            "{text:?} seed {seed:#x}"
        );
        if seed == 0 {
            assert_eq!(builtin("murmur3_32").hash(text).unwrap(), expected);
        }
    }
}

#[test]
fn fixture_constants_are_the_hashes_they_claim() {
    let check = |spec: &str, module: &str, function: &str| {
        naive::hash_export(builtin(spec), module, function)
    };
    assert_eq!(
        check("ror13_add_block_api", "kernel32.dll", "LoadLibraryA"),
        u64::from(LOAD_LIBRARY_A_BLOCK_API)
    );
    assert_eq!(
        check("ror13_add_block_api", "kernel32.dll", "VirtualAlloc"),
        u64::from(VIRTUAL_ALLOC_BLOCK_API)
    );
    assert_eq!(
        check("fnv1a", "", "GetProcAddress"),
        u64::from(GET_PROC_ADDRESS_FNV1A)
    );
    assert_eq!(
        check("fnv1a", "", "ExitProcess"),
        u64::from(EXIT_PROCESS_FNV1A)
    );
    assert_eq!(
        check("crc32", "", "CreateFileW"),
        u64::from(CREATE_FILE_W_CRC32)
    );
    assert_eq!(check("crc32", "", "WriteFile"), u64::from(WRITE_FILE_CRC32));
    assert_eq!(check("ror13_add", "", "WinExec"), u64::from(WIN_EXEC_ROR13));
    assert_eq!(
        check("fnv1a_64", "", "VirtualProtect"),
        VIRTUAL_PROTECT_FNV1A_64
    );
    assert_eq!(
        check("fnv1a_64", "", "CreateThread"),
        CREATE_THREAD_FNV1A_64
    );
}

#[test]
fn builtin_index_names_exports_functions_and_modules() {
    let index = Index::builtin().unwrap();
    let position = |name| index.position(name).unwrap();
    let found = index
        .lookup(
            position("ror13_add_block_api"),
            u64::from(LOAD_LIBRARY_A_BLOCK_API),
        )
        .unwrap();
    assert!(found.candidates.contains(&Candidate::Export {
        module: "kernel32.dll".into(),
        function: "LoadLibraryA".into(),
    }));
    let found = index
        .lookup(position("fnv1a"), u64::from(GET_PROC_ADDRESS_FNV1A))
        .unwrap();
    assert!(found.candidates.iter().any(|candidate| matches!(
        candidate,
        Candidate::Function { name, libraries }
            if name == "GetProcAddress" && libraries.iter().any(|l| l == "kernel32.dll")
    )));
    let crc32 = builtin("crc32");
    let module = crc32.hash("kernel32.dll").unwrap();
    assert!(
        index
            .lookup(position("crc32"), module)
            .unwrap()
            .candidates
            .contains(&Candidate::Module {
                name: "kernel32.dll".into()
            })
    );
    // A name outside the catalog has no candidate.
    let absent = crc32.hash("NotAnExportAnywhere_42").unwrap();
    assert_eq!(index.lookup(position("crc32"), absent).unwrap().total, 0);
}

#[test]
fn every_builtin_table_fits_the_index_budget() {
    let index = Index::builtin().unwrap();
    for position in 0..index.specs().len() {
        index.lookup(position, 0).unwrap();
        assert_eq!(index.skipped_names(position).unwrap(), 0);
    }
    let used = index.used_bytes();
    assert!(used > 0 && used <= MAX_INDEX_BYTES, "{used}");
    println!(
        "built-in index: {} specs, {} names, {used} bytes",
        index.specs().len(),
        index.names().functions().len() + index.names().modules().len()
    );
}

/// x64 functions at 0x40-byte strides of one `.text` section.
fn x64_functions() -> Vec<Vec<u8>> {
    let mov_r10d = |value: u32| [&[0x41, 0xba][..], &value.to_le_bytes()].concat();
    let mut repeated = vec![0xb9];
    repeated.extend(WIN_EXEC_ROR13.to_le_bytes());
    repeated.push(0xba);
    repeated.extend(WIN_EXEC_ROR13.to_le_bytes());
    vec![
        // 0: block_api pair, `mov r10d, imm32`.
        [
            mov_r10d(LOAD_LIBRARY_A_BLOCK_API),
            mov_r10d(VIRTUAL_ALLOC_BLOCK_API),
        ]
        .concat(),
        // 1: FNV-1a pair, `cmp eax, imm32` and `cmp ecx, imm32`.
        [
            &[0x3d][..],
            &GET_PROC_ADDRESS_FNV1A.to_le_bytes(),
            &[0x81, 0xf9],
            &EXIT_PROCESS_FNV1A.to_le_bytes(),
        ]
        .concat(),
        // 2: CRC-32 pair, `mov eax, imm32` and a sign-extended `push imm32`.
        [
            &[0xb8][..],
            &CREATE_FILE_W_CRC32.to_le_bytes(),
            &[0x68],
            &WRITE_FILE_CRC32.to_le_bytes(),
            &[0x58],
        ]
        .concat(),
        // 3: one catalog hash beside an ordinary constant.
        [
            &[0xb9][..],
            &WIN_EXEC_ROR13.to_le_bytes(),
            &[0xba, 0x00, 0x10, 0x00, 0x00],
        ]
        .concat(),
        // 4: the same catalog hash twice is still one value.
        repeated,
        // 5: FNV-1a 64 pair, `mov r64, imm64`.
        [
            &[0x48, 0xb8][..],
            &VIRTUAL_PROTECT_FNV1A_64.to_le_bytes(),
            &[0x48, 0xba],
            &CREATE_THREAD_FNV1A_64.to_le_bytes(),
        ]
        .concat(),
        // 6: two ordinary constants before the block_api pair.
        [
            &[0xb8, 0x01, 0x00, 0x00, 0x00][..],
            &[0xb9, 0x02, 0x00, 0x00, 0x00],
            &mov_r10d(LOAD_LIBRARY_A_BLOCK_API),
            &mov_r10d(VIRTUAL_ALLOC_BLOCK_API),
        ]
        .concat(),
    ]
}

const STRIDE: u32 = 0x40;

/// A PE with `functions` (each followed by `ret`) at `STRIDE` offsets, and a
/// data section; returns the snapshot and the `.text` and `.rdata` RVAs.
fn image(builder: &mut PeBuilder, functions: &[Vec<u8>]) -> (AnalysisSnapshot, u32, u32) {
    let mut code = vec![0xcc; functions.len() * STRIDE as usize];
    for (index, body) in functions.iter().enumerate() {
        let start = index * STRIDE as usize;
        assert!(body.len() < STRIDE as usize);
        code[start..start + body.len()].copy_from_slice(body);
        code[start + body.len()] = 0xc3;
    }
    let text = builder.section(".text", &code, CODE);
    builder.entry(text, 0);
    let data = builder.section(".rdata", &[0; 0x40], RDATA);
    let (text_rva, data_rva) = (builder.section_rva(text), builder.section_rva(data));
    let built = builder.build();
    (
        AnalysisSnapshot::from_bytes(built.bytes),
        text_rva,
        data_rva,
    )
}

fn scan(snapshot: &AnalysisSnapshot, rva: u32) -> HashScan {
    scan_function(snapshot, rva, &Budgets::default(), Cancellation::NEVER).unwrap()
}

fn export(module: &str, function: &str) -> Candidate {
    Candidate::Export {
        module: module.into(),
        function: function.into(),
    }
}

fn function_names(scan: &HashScan) -> Vec<Vec<String>> {
    scan.hits
        .iter()
        .map(|hit| {
            hit.matches
                .iter()
                .flat_map(|matched| &matched.candidates)
                .map(|candidate| match candidate {
                    Candidate::Function { name, .. } | Candidate::Module { name } => name.clone(),
                    Candidate::Export { module, function } => format!("{module}!{function}"),
                })
                .collect()
        })
        .collect()
}

#[test]
fn three_clusters_and_no_lone_constant_hit_on_a_hand_assembled_pe() {
    let (snapshot, text, _) = image(&mut PeBuilder::pe32_plus(), &x64_functions());
    let base = snapshot.pe.image_base;

    let ror13 = scan(&snapshot, text);
    assert_eq!(ror13.function_va, base + u64::from(text));
    assert_eq!(ror13.hits.len(), 1, "{ror13:#?}");
    assert_eq!(ror13.hits[0].specs, ["ror13_add_block_api"]);
    let site = base + u64::from(text);
    assert_eq!(ror13.hits[0].matches[0].sites, [site]);
    assert_eq!(ror13.hits[0].matches[1].sites, [site + 6]);
    assert_eq!(
        ror13.hits[0].matches[0].value,
        u64::from(LOAD_LIBRARY_A_BLOCK_API)
    );
    assert!(
        ror13.hits[0].matches[0]
            .candidates
            .contains(&export("kernel32.dll", "LoadLibraryA"))
    );
    assert!(
        ror13.hits[0].matches[1]
            .candidates
            .contains(&export("kernel32.dll", "VirtualAlloc"))
    );
    assert!(ror13.budget.disassembly_complete);
    assert_eq!(ror13.budget.immediates, 2);

    let fnv = scan(&snapshot, text + STRIDE);
    assert_eq!(fnv.hits.len(), 1, "{fnv:#?}");
    assert_eq!(fnv.hits[0].specs, ["fnv1a"]);
    assert_eq!(function_names(&fnv), [["GetProcAddress", "ExitProcess"]]);

    let crc = scan(&snapshot, text + 2 * STRIDE);
    assert_eq!(crc.hits.len(), 1, "{crc:#?}");
    assert_eq!(crc.hits[0].specs, ["crc32"]);
    assert_eq!(function_names(&crc), [["CreateFileW", "WriteFile"]]);

    let lone = scan(&snapshot, text + 3 * STRIDE);
    assert!(lone.hits.is_empty(), "{lone:#?}");
    assert_eq!(lone.lone.len(), 1);
    assert_eq!(lone.lone[0].spec, "ror13_add");
    assert_eq!(lone.lone[0].matched.value, u64::from(WIN_EXEC_ROR13));
    assert_eq!(lone.budget.immediates, 2);

    let repeated = scan(&snapshot, text + 4 * STRIDE);
    assert!(repeated.hits.is_empty(), "{repeated:#?}");
    assert_eq!(repeated.lone.len(), 1);
    let sites = &repeated.lone[0].matched.sites;
    assert_eq!(sites.len(), 2);
    assert!(sites[0] < sites[1]);
}

#[test]
fn sixty_four_bit_immediates_match_sixty_four_bit_specs() {
    let (snapshot, text, _) = image(&mut PeBuilder::pe32_plus(), &x64_functions());
    let wide = scan(&snapshot, text + 5 * STRIDE);
    assert_eq!(wide.hits.len(), 1, "{wide:#?}");
    assert_eq!(wide.hits[0].specs, ["fnv1a_64"]);
    assert_eq!(function_names(&wide), [["VirtualProtect", "CreateThread"]]);
    assert_eq!(wide.hits[0].matches[0].value, VIRTUAL_PROTECT_FNV1A_64);
    let json = serde_json::to_value(&wide).unwrap();
    assert_eq!(
        json["hits"][0]["matches"][0]["value"],
        format!("{VIRTUAL_PROTECT_FNV1A_64:#x}")
    );
}

#[test]
fn x86_push_immediates_cluster_too() {
    let push = |value: u32| [&[0x68][..], &value.to_le_bytes()].concat();
    let body = [
        push(LOAD_LIBRARY_A_BLOCK_API),
        push(VIRTUAL_ALLOC_BLOCK_API),
    ]
    .concat();
    let (snapshot, text, _) = image(&mut PeBuilder::pe32(), &[body]);
    assert_eq!(snapshot.pe.machine, 0x14c);
    let scan = scan(&snapshot, text);
    assert_eq!(scan.hits.len(), 1, "{scan:#?}");
    assert_eq!(scan.hits[0].specs, ["ror13_add_block_api"]);
}

#[test]
fn immediate_and_match_budgets_are_reported() {
    let (snapshot, text, _) = image(&mut PeBuilder::pe32_plus(), &x64_functions());
    let rva = text + 6 * STRIDE;
    let full = scan(&snapshot, rva);
    assert_eq!(full.hits.len(), 1);
    assert_eq!(full.budget.immediates, 4);

    let tight = Budgets {
        max_immediates: 2,
        ..Budgets::default()
    };
    let starved = scan_function(&snapshot, rva, &tight, Cancellation::NEVER).unwrap();
    assert!(starved.hits.is_empty());
    assert_eq!(starved.budget.immediates, 2);
    assert_eq!(starved.budget.immediates_skipped, 2);

    let one_match = Budgets {
        max_matches: 1,
        ..Budgets::default()
    };
    let dropped = scan_function(&snapshot, rva, &one_match, Cancellation::NEVER).unwrap();
    assert!(dropped.hits.is_empty());
    assert_eq!(dropped.budget.matches_dropped, 2);

    // Oversized requests are clamped to the constants.
    let generous = Budgets {
        max_instructions: u32::MAX,
        max_immediates: usize::MAX,
        max_matches: usize::MAX,
    };
    let clamped = scan_function(&snapshot, rva, &generous, Cancellation::NEVER).unwrap();
    assert_eq!(clamped.hits, full.hits);
}

#[test]
fn a_spec_outside_the_index_budget_is_reported_unavailable() {
    let names = NameSet::new(
        [
            ("kernel32.dll", "LoadLibraryA"),
            ("kernel32.dll", "VirtualAlloc"),
        ],
        ["kernel32.dll"],
    )
    .unwrap();
    let block_api = builtin("ror13_add_block_api").clone();
    let fnv = builtin("fnv1a").clone();
    // Room for the two-entry block_api table (2 * 8 bytes), not for FNV's
    // three-entry table.
    let limits = IndexLimits {
        max_specs: 2,
        max_bytes: 16,
    };
    let index = Index::new(vec![fnv, block_api], names, limits).unwrap();
    let (snapshot, text, _) = image(&mut PeBuilder::pe32_plus(), &x64_functions());
    let scan = index
        .scan_function(&snapshot, text, &Budgets::default(), Cancellation::NEVER)
        .unwrap();
    assert_eq!(scan.budget.unavailable_specs.len(), 1, "{scan:#?}");
    assert_eq!(scan.budget.unavailable_specs[0].spec, "fnv1a");
    assert!(scan.budget.unavailable_specs[0].reason.contains("budget"));
    // Specs are scanned in index order: FNV-1a's table did not fit, and the
    // block_api table still did.
    assert_eq!(index.used_bytes(), 16);
    assert_eq!(scan.hits.len(), 1);
    assert_eq!(scan.hits[0].specs, ["ror13_add_block_api"]);
}

#[test]
fn equivalent_specs_share_one_hit() {
    // Two specs that agree on these names (the module names are already
    // lower case) report one hit listing both.
    let names = NameSet::new([], ["kernel32.dll", "ntdll.dll"]).unwrap();
    let as_is = HashSpec {
        name: "crc_as_is".into(),
        ..builtin("crc32").clone()
    };
    let lower = HashSpec {
        name: "crc_lower".into(),
        ..builtin("crc32_lower").clone()
    };
    let index = Index::new(vec![as_is.clone(), lower], names, IndexLimits::default()).unwrap();
    let body = [
        &[0xb8][..],
        &(as_is.hash("kernel32.dll").unwrap() as u32).to_le_bytes(),
        &[0xb9],
        &(as_is.hash("ntdll.dll").unwrap() as u32).to_le_bytes(),
    ]
    .concat();
    let (snapshot, text, _) = image(&mut PeBuilder::pe32_plus(), &[body]);
    let scan = index
        .scan_function(&snapshot, text, &Budgets::default(), Cancellation::NEVER)
        .unwrap();
    assert_eq!(scan.hits.len(), 1, "{scan:#?}");
    assert_eq!(scan.hits[0].specs, ["crc_as_is", "crc_lower"]);
    assert_eq!(
        scan.hits[0].matches[0].candidates,
        [Candidate::Module {
            name: "kernel32.dll".into()
        }]
    );
}

#[test]
fn malformed_requests_return_errors() {
    let (snapshot, text, data) = image(&mut PeBuilder::pe32_plus(), &x64_functions());
    let budgets = Budgets::default();
    for rva in [data, 0x7fff_0000, u32::MAX] {
        assert!(matches!(
            scan_function(&snapshot, rva, &budgets, Cancellation::NEVER),
            Err(ScanError::Analysis(_))
        ));
    }
    let cancelled = || true;
    assert!(matches!(
        scan_function(&snapshot, text, &budgets, Cancellation::new(&cancelled)),
        Err(ScanError::Analysis(analysis::AnalysisError::Cancelled(_)))
    ));
    let garbage = AnalysisSnapshot::from_bytes(b"MZ not a PE at all".to_vec());
    assert!(scan_function(&garbage, 0x1000, &budgets, Cancellation::NEVER).is_err());
    let mut arm64 = PeBuilder::pe32_plus();
    arm64.machine(0xaa64);
    let (arm, arm_text, _) = image(&mut arm64, &x64_functions());
    assert!(matches!(
        scan_function(&arm, arm_text, &budgets, Cancellation::NEVER),
        Err(ScanError::Analysis(
            analysis::AnalysisError::UnsupportedMachine(0xaa64)
        ))
    ));
}

#[test]
fn truncated_code_is_scanned_without_panicking() {
    // Every proper prefix of the block_api function, cut mid-instruction and
    // followed by `ret` and padding, keeps at most one of the two hashes:
    // no hit, and no panic.
    let body = x64_functions().swap_remove(0);
    for cut in 0..body.len() {
        let (snapshot, text, _) = image(&mut PeBuilder::pe32_plus(), &[body[..cut].to_vec()]);
        let scan = scan(&snapshot, text);
        assert!(scan.hits.is_empty(), "cut {cut}: {scan:#?}");
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
#[ignore = "requires MSVC x64 (ml64.exe and link.exe)"]
fn masm_fixture_has_three_clusters_and_no_lone_constant_hit() {
    use std::{fs, path::Path};

    const EXPORTS: [&str; 4] = ["ror13_pair", "fnv1a_pair", "crc32_pair", "lone_constant"];
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/api_hash_resolver.asm");
    let scratch = msvc::new_scratch();
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &source, &scratch, &EXPORTS),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
    let exports = metadata.exports.expect("fixture exports");
    let rva = |name: &str| {
        exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap_or_else(|| panic!("export {name}"))
            .target_rva
    };
    let scans: Vec<HashScan> = EXPORTS
        .iter()
        .map(|name| scan(&snapshot, rva(name)))
        .collect();
    let clusters: Vec<Vec<String>> = scans
        .iter()
        .flat_map(|scan| &scan.hits)
        .map(|hit| hit.specs.clone())
        .collect();
    assert_eq!(
        clusters,
        [["ror13_add_block_api"], ["fnv1a"], ["crc32"]],
        "{scans:#?}"
    );
    assert!(
        scans[0].hits[0].matches[0]
            .candidates
            .contains(&export("kernel32.dll", "LoadLibraryA"))
    );
    assert_eq!(
        function_names(&scans[1]),
        [["GetProcAddress", "ExitProcess"]]
    );
    assert_eq!(function_names(&scans[2]), [["CreateFileW", "WriteFile"]]);
    // The lone constant is a match, not a hit.
    assert!(scans[3].hits.is_empty());
    assert_eq!(scans[3].lone.len(), 1);
    assert_eq!(scans[3].lone[0].spec, "ror13_add");
    // Callees are not scanned: resolve_api holds no immediate.
    assert!(scans.iter().all(|scan| scan.budget.disassembly_complete));
}
