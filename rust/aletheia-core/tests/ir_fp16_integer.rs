#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::ir::evaluate::{EvalError, Machine};
use aletheia_core::ir::{
    Address, AddressWidth, EmbeddedRounding, FloatToIntegerRounding, Function, Gpr, Location,
    MaskRegister, Operation, PackedHalfConversion, PackedLocation, Register, RegisterPart,
    ScalarLocation, VectorMask, Width, Xmm,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs};

const STACK: u64 = 0x8000;
const INPUT: u64 = 0xa000;
const INVALID: u16 = 1;
const OVERFLOW: u16 = 8;
const PRECISION: u16 = 0x20;
const MODES: [(&str, EmbeddedRounding); 4] = [
    ("rn", EmbeddedRounding::NearestEven),
    ("rd", EmbeddedRounding::Down),
    ("ru", EmbeddedRounding::Up),
    ("rz", EmbeddedRounding::TowardZero),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Half,
    Integer,
    Truncate,
}

#[derive(Clone, Copy)]
struct Family {
    direction: Direction,
    width: Width,
    signed: bool,
}

impl Family {
    fn mode(self, mode: Option<EmbeddedRounding>, sae: bool) -> FloatToIntegerRounding {
        if self.direction == Direction::Truncate {
            FloatToIntegerRounding::Truncate {
                suppress_exceptions: sae,
            }
        } else {
            mode.map_or(FloatToIntegerRounding::Mxcsr, |rounding| {
                FloatToIntegerRounding::Embedded { rounding }
            })
        }
    }

    fn element_bytes(self) -> (usize, usize) {
        let integer = self.width.bits() as usize / 8;
        if self.direction == Direction::Half {
            (integer, 2)
        } else {
            (2, integer)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operand {
    Register,
    Memory,
    Broadcast,
}

struct Form {
    name: String,
    family: Family,
    lanes: Option<u8>,
    operand: Operand,
    rounding: Option<EmbeddedRounding>,
    sae: bool,
    mask: Option<VectorMask>,
}

fn forms() -> Vec<Form> {
    let mut forms = Vec::new();
    for (width, suffix) in [(Width::W16, "w"), (Width::W32, "dq"), (Width::W64, "qq")] {
        for (signed, prefix) in [(true, ""), (false, "u")] {
            for (direction, stem) in [
                (Direction::Half, format!("{prefix}{suffix}2ph")),
                (Direction::Integer, format!("ph2{prefix}{suffix}")),
                (Direction::Truncate, format!("tph2{prefix}{suffix}")),
            ] {
                let family = Family {
                    direction,
                    width,
                    signed,
                };
                for vl in [128, 256, 512] {
                    for (suffix, operand, mask) in [
                        ("reg", Operand::Register, None),
                        (
                            "mem",
                            Operand::Memory,
                            Some(VectorMask {
                                register: MaskRegister::K3,
                                zeroing: false,
                            }),
                        ),
                        (
                            "bcst",
                            Operand::Broadcast,
                            Some(VectorMask {
                                register: MaskRegister::K5,
                                zeroing: true,
                            }),
                        ),
                    ] {
                        forms.push(Form {
                            name: format!("{stem}{vl}_{suffix}"),
                            family,
                            lanes: Some((vl / width.bits()) as u8),
                            operand,
                            rounding: None,
                            sae: false,
                            mask,
                        });
                    }
                }
                add_sae_forms(&mut forms, &stem, family, Some((512 / width.bits()) as u8));
            }
        }
    }
    for (width, bits) in [(Width::W32, 32), (Width::W64, 64)] {
        for (stem, direction, signed) in [
            ("si2sh", Direction::Half, true),
            ("usi2sh", Direction::Half, false),
            ("sh2si", Direction::Integer, true),
            ("sh2usi", Direction::Integer, false),
            ("tsh2si", Direction::Truncate, true),
            ("tsh2usi", Direction::Truncate, false),
        ] {
            let family = Family {
                direction,
                width,
                signed,
            };
            let stem = format!("{stem}{bits}");
            for (suffix, operand) in [("reg", Operand::Register), ("mem", Operand::Memory)] {
                forms.push(Form {
                    name: format!("{stem}_{suffix}"),
                    family,
                    lanes: None,
                    operand,
                    rounding: None,
                    sae: false,
                    mask: None,
                });
            }
            add_sae_forms(&mut forms, &stem, family, None);
        }
    }
    forms
}

fn add_sae_forms(forms: &mut Vec<Form>, stem: &str, family: Family, lanes: Option<u8>) {
    let rounding: Vec<_> = if family.direction == Direction::Truncate {
        vec![("sae", None)]
    } else {
        MODES
            .into_iter()
            .map(|(name, mode)| (name, Some(mode)))
            .collect()
    };
    for (suffix, rounding) in rounding {
        forms.push(Form {
            name: format!("{stem}_{suffix}"),
            family,
            lanes,
            operand: Operand::Register,
            rounding,
            sae: true,
            mask: lanes.map(|_| VectorMask {
                register: MaskRegister::K3,
                zeroing: false,
            }),
        });
    }
}

fn memory() -> Address {
    Address {
        base: Some(Gpr::Rdx),
        index: None,
        scale: 1,
        displacement: 64,
        width: AddressWidth::W64,
    }
}

fn gpr(parent: Gpr, width: Width) -> Register {
    Register {
        parent,
        part: if width == Width::W32 {
            RegisterPart::Low32
        } else {
            RegisterPart::Full64
        },
    }
}

impl Form {
    fn expected_lift(&self) -> Operation {
        let Family {
            direction,
            width,
            signed,
        } = self.family;
        let mode = self.family.mode(self.rounding, self.sae);
        if let Some(lanes) = self.lanes {
            return Operation::PackedHalfInteger {
                destination: Xmm::Xmm19,
                source: if self.operand == Operand::Register {
                    PackedLocation::Register {
                        register: Xmm::Xmm30,
                    }
                } else {
                    PackedLocation::Memory { address: memory() }
                },
                conversion: if direction == Direction::Half {
                    PackedHalfConversion::ToHalf {
                        integer_width: width,
                        signed,
                        rounding: self.rounding,
                    }
                } else {
                    PackedHalfConversion::ToInteger {
                        integer_width: width,
                        signed,
                        rounding: mode,
                    }
                },
                lanes,
                mask: self.mask,
                broadcast: self.operand == Operand::Broadcast,
            };
        }
        if direction == Direction::Half {
            Operation::IntegerToHalf {
                destination: Xmm::Xmm19,
                merge: Xmm::Xmm21,
                source: if self.operand == Operand::Register {
                    Location::Register {
                        register: gpr(Gpr::R8, width),
                    }
                } else {
                    Location::Memory {
                        address: memory(),
                        width,
                    }
                },
                signed,
                rounding: self.rounding,
            }
        } else {
            Operation::HalfToInteger {
                destination: gpr(Gpr::R9, width),
                source: if self.operand == Operand::Register {
                    ScalarLocation::Xmm {
                        register: Xmm::Xmm30,
                    }
                } else {
                    ScalarLocation::Memory { address: memory() }
                },
                signed,
                rounding: mode,
            }
        }
    }
}

fn checked(command: &mut Command) -> Output {
    let result = command
        .output()
        .unwrap_or_else(|error| panic!("{command:?}: {error}"));
    assert!(
        result.status.success(),
        "{command:?}\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    result
}

fn linker() -> PathBuf {
    if let Some(path) = env::var_os("ALETHEIA_TEST_CL") {
        return PathBuf::from(path).with_file_name("link.exe");
    }
    let vswhere = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap())
        .join("Microsoft Visual Studio/Installer/vswhere.exe");
    let result = checked(Command::new(vswhere).args([
        "-latest",
        "-products",
        "*",
        "-requires",
        "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
        "-find",
        "VC/Tools/MSVC/**/bin/Hostx64/x64/link.exe",
    ]));
    String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(|item| PathBuf::from(item.trim()))
        .find(|path| path.is_file())
        .expect("install the MSVC x64 linker or set ALETHEIA_TEST_CL")
}

fn wsl_path(path: &Path) -> String {
    let output = checked(
        Command::new("wsl.exe")
            .args(["--exec", "wslpath", "-a"])
            .arg(path),
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn compile_fixture(forms: &[Form]) -> AnalysisSnapshot {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let work = env::temp_dir().join(format!(
        "aletheia-fp16-integer-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir(&work).unwrap();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_fp16_integer.s");
    let elf = wsl_path(&work.join("instructions.o"));
    let coff = wsl_path(&work.join("instructions.obj"));
    checked(Command::new("wsl.exe").args(["--exec", "as", "--64", "-o", &elf, &wsl_path(&source)]));
    checked(Command::new("wsl.exe").args(["--exec", "objcopy", "-O", "pe-x86-64", &elf, &coff]));
    checked(
        Command::new(linker())
            .current_dir(&work)
            .env_remove("LINK")
            .env_remove("_LINK_")
            .args([
                "/NOLOGO",
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                "/MACHINE:X64",
                "/INCREMENTAL:NO",
                "/NOIMPLIB",
                "/OUT:instructions.dll",
                "instructions.obj",
            ])
            .args(forms.iter().map(|form| format!("/EXPORT:{}", form.name))),
    );
    AnalysisSnapshot::from_bytes(fs::read(work.join("instructions.dll")).unwrap())
}

fn write_lane(bytes: &mut [u8], lane: usize, width: usize, bits: u64) {
    bytes[lane * width..(lane + 1) * width].copy_from_slice(&bits.to_le_bytes()[..width]);
}

fn pack(bytes: &[u8; 64]) -> [u128; 4] {
    std::array::from_fn(|i| u128::from_le_bytes(bytes[16 * i..16 * (i + 1)].try_into().unwrap()))
}

fn convert(form: &Form, bits: u64, mxcsr: u16) -> (u64, u16) {
    use EmbeddedRounding::*;
    let Family {
        width,
        direction,
        signed,
    } = form.family;
    let mode = if direction == Direction::Truncate {
        TowardZero
    } else {
        form.rounding
            .unwrap_or(MODES[usize::from(mxcsr >> 13 & 3)].1)
    };
    let width_bits = width.bits();
    if direction == Direction::Half {
        let bits = bits & width.mask();
        let negative = signed && bits & (1 << (width_bits - 1)) != 0;
        let magnitude = if negative {
            bits.wrapping_neg() & width.mask()
        } else {
            bits
        };
        if magnitude == 0 {
            return (0, 0);
        }
        let sign = if negative { 0x8000 } else { 0 };
        let mut exponent = magnitude.ilog2();
        if exponent <= 10 {
            return (
                sign | (u64::from(exponent + 15) << 10) | ((magnitude << (10 - exponent)) & 1023),
                0,
            );
        }
        let unit = 1 << (exponent - 10);
        let mut rounded = magnitude / unit;
        let remainder = magnitude % unit;
        rounded += u64::from(match mode {
            NearestEven => remainder > unit / 2 || remainder == unit / 2 && rounded & 1 != 0,
            Down => negative && remainder != 0,
            Up => !negative && remainder != 0,
            TowardZero => false,
        });
        if rounded == 2048 {
            rounded /= 2;
            exponent += 1;
        }
        if exponent > 15 {
            let infinity =
                mode == NearestEven || mode == Down && negative || mode == Up && !negative;
            return (
                sign | if infinity { 0x7c00 } else { 0x7bff },
                OVERFLOW | PRECISION,
            );
        }
        return (
            sign | (u64::from(exponent + 15) << 10) | (rounded & 1023),
            if remainder == 0 { 0 } else { PRECISION },
        );
    }

    let indefinite = if signed {
        1 << (width_bits - 1)
    } else {
        width.mask()
    };
    let exponent = (bits >> 10) as i32 & 0x1f;
    if exponent == 31 {
        return (indefinite, INVALID);
    }
    let fraction = (bits & 1023) as u16;
    let magnitude = match exponent {
        0 => f64::from(fraction) * 2.0_f64.powi(-24),
        _ => f64::from(1024 + fraction) * 2.0_f64.powi(exponent - 25),
    };
    let value = if bits & 0x8000 == 0 {
        magnitude
    } else {
        -magnitude
    };
    let rounded = match mode {
        NearestEven => value.round_ties_even(),
        Down => value.floor(),
        Up => value.ceil(),
        TowardZero => value.trunc(),
    };
    let upper = 2.0_f64.powi((width_bits - u32::from(signed)) as i32);
    if !(if signed { -upper } else { 0.0 }..upper).contains(&rounded) {
        return (indefinite, INVALID);
    }
    (
        rounded as i64 as u64 & width.mask(),
        if rounded == value { 0 } else { PRECISION },
    )
}

const INTEGERS: [u64; 29] = [
    0,
    1,
    17,
    2048,
    2049,
    2051,
    32767,
    32768,
    65503,
    65504,
    65505,
    65519,
    65520,
    65535,
    65536,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    i64::MAX as u64,
    i64::MIN as u64,
    u64::MAX,
    (-2049_i64) as u64,
    (-2051_i64) as u64,
    (-65503_i64) as u64,
    (-65504_i64) as u64,
    (-65505_i64) as u64,
    (-65519_i64) as u64,
    (-65520_i64) as u64,
    (-65536_i64) as u64,
];
const HALVES: [u64; 29] = [
    0x0000, 0x8000, 0x0001, 0x8001, 0x03ff, 0x83ff, 0x0400, 0x8400, 0x3800, 0xb800, 0x3801, 0xb801,
    0xba00, 0x3c00, 0xbc00, 0x3e00, 0xbe00, 0x4100, 0xc100, 0x77ff, 0x7800, 0xf800, 0xf801, 0x7bff,
    0xfbff, 0x7c00, 0xfc00, 0x7c01, 0x7e01,
];

fn machine(mxcsr: u16) -> Machine {
    let mut machine = Machine::default();
    machine.set_register(Gpr::Rsp, STACK);
    machine.map_memory(STACK, vec![0; 8], true).unwrap();
    machine.set_register(Gpr::Rdx, INPUT);
    machine.set_mxcsr(mxcsr);
    machine.flags.carry = Some(true);
    machine
}

fn exercise(form: &Form, function: &Function) -> usize {
    let samples = if form.family.direction == Direction::Half {
        &INTEGERS
    } else {
        &HALVES
    };
    let (input, output) = form.family.element_bytes();
    let lanes = usize::from(form.lanes.unwrap_or(1));
    let old = std::array::from_fn(|i| 0xc0 + i as u8);
    let mut cases = 0;
    for mxcsr in [
        0x1f80, 0x3f80, 0x5f80, 0x7f80, 0x5fc0, 0x1fc5, 0x1f00, 0x1b80, 0x0f80, 0x0b80,
    ] {
        for first in 0..samples.len() {
            let mut model = machine(mxcsr);
            let mask = [u64::MAX, 0xaaaa_aaaa_aaaa_aaaa, 0x5555_5555_5555_5555, 0][first % 4];
            let mut expected = [0; 64];
            let mut source = [0; 64];
            let mut status = 0;
            for lane in 0..lanes {
                let bits = samples[(first + 5 * lane) % samples.len()];
                write_lane(&mut source, lane, input, bits);
                if let Some(policy) = form.mask
                    && mask & (1 << lane) == 0
                {
                    if !policy.zeroing {
                        let bounds = output * lane..output * (lane + 1);
                        expected[bounds.clone()].copy_from_slice(&old[bounds]);
                    }
                } else {
                    let bits = if form.operand == Operand::Broadcast {
                        samples[first]
                    } else {
                        bits
                    };
                    let (bits, exceptions) = convert(form, bits, mxcsr);
                    write_lane(&mut expected, lane, output, bits);
                    status |= exceptions;
                }
            }
            model.set_zmm(Xmm::Xmm19, pack(&old));
            if form.lanes.is_none() && form.family.direction == Direction::Half {
                model.set_zmm(Xmm::Xmm21, pack(&old));
                model.set_register(Gpr::R8, samples[first]);
                expected[2..16].copy_from_slice(&old[2..16]);
            }
            model.set_register(Gpr::R9, u64::MAX);
            if let Some(policy) = form.mask {
                model.set_mask(policy.register, mask);
            }
            match form.operand {
                Operand::Register => model.set_zmm(Xmm::Xmm30, pack(&source)),
                Operand::Memory => {
                    // Map only active lanes. A mask bug reads an unmapped lane.
                    for lane in 0..lanes {
                        if form.mask.is_none() || mask & (1 << lane) != 0 {
                            let offset = lane * input;
                            model
                                .map_memory(
                                    INPUT + 64 + offset as u64,
                                    source[offset..offset + input].to_vec(),
                                    false,
                                )
                                .unwrap();
                        }
                    }
                }
                Operand::Broadcast => {
                    if mask & ((1 << lanes) - 1) != 0 {
                        model
                            .map_memory(INPUT + 64, source[..input].to_vec(), false)
                            .unwrap();
                    }
                }
            }
            if form.sae {
                status = 0;
            }
            if status & INVALID != 0 && mxcsr & 0x80 == 0 {
                status = INVALID;
            }
            let trap = status & !(mxcsr >> 7);
            let result = model.run(function, 2);
            let context = || format!("{}: MXCSR {mxcsr:#06x}, sample {first}", form.name);
            if trap != 0 {
                let Err(error) = result else {
                    panic!("{}: expected trap {trap:#x}", context());
                };
                assert_eq!(
                    error,
                    EvalError::SimdFloatingPoint {
                        va: function.entry_va,
                        exceptions: trap
                    },
                    "{}",
                    context()
                );
            } else {
                let result = result
                    .unwrap_or_else(|error| panic!("{}: {error}", context()))
                    .machine;
                if form.lanes.is_some() || form.family.direction == Direction::Half {
                    assert_eq!(result.zmm(Xmm::Xmm19), pack(&expected), "{}", context());
                } else {
                    let bits = u64::from_le_bytes(expected[..8].try_into().unwrap());
                    assert_eq!(result.register(Gpr::R9), bits, "{}", context());
                }
                assert_eq!(result.mxcsr(), mxcsr | status, "{}", context());
                assert_eq!(result.flags.carry, Some(true), "{}", context());
            }
            cases += 1;
        }
    }
    cases
}

#[test]
#[ignore = "requires GNU as and objcopy in WSL and the MSVC x64 linker"]
fn win64_fp16_integer_conversions_match_assembled_encodings_and_software_results() {
    let forms = forms();
    assert_eq!(forms.len(), 276);
    let snapshot = compile_fixture(&forms);
    let export_table = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let mut cases = 0;
    for form in &forms {
        let entry = export_table
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|name| name.text == form.name))
            .unwrap();
        let function = snapshot.lift_ir(u64::from(entry.target_rva), 2).unwrap();
        assert_eq!(
            function.instructions[0].operation,
            form.expected_lift(),
            "{}",
            form.name
        );
        cases += exercise(form, &function);
    }
    println!(
        "qualified {} FP16 integer conversion encodings across {cases} software cases",
        forms.len()
    );
}
