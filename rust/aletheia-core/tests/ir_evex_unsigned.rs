#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::ir::evaluate::{EvalError, Flags, Machine};
use aletheia_core::ir::{
    Address, AddressWidth, EmbeddedRounding, FloatToUnsignedRounding, Function, Gpr, MaskLocation,
    MaskRegister, Operation, PackedLocation, PackedUnsignedConversion, Register, RegisterPart,
    ScalarWidth, VectorMask, Width, Xmm,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs};

const STACK: u64 = 0x8000;
const INPUT: u64 = 0xa000;
const MXCSR_RESET: u16 = 0x1f80;
const INVALID: u16 = 1;
const PRECISION: u16 = 0x20;
const FLAGS: Flags = Flags {
    carry: Some(true),
    parity: Some(false),
    auxiliary: Some(true),
    zero: Some(false),
    sign: Some(true),
    overflow: Some(false),
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    ToFloat,
    ToUnsigned,
    Truncate,
}

#[derive(Clone, Copy)]
struct Family {
    name: &'static str,
    input: ScalarWidth,
    output: ScalarWidth,
    direction: Direction,
}

const FAMILIES: [Family; 12] = {
    use Direction::*;
    use ScalarWidth::*;
    [
        Family::new("udq2ps", W32, W32, ToFloat),
        Family::new("udq2pd", W32, W64, ToFloat),
        Family::new("uqq2ps", W64, W32, ToFloat),
        Family::new("uqq2pd", W64, W64, ToFloat),
        Family::new("ps2udq", W32, W32, ToUnsigned),
        Family::new("ps2uqq", W32, W64, ToUnsigned),
        Family::new("pd2udq", W64, W32, ToUnsigned),
        Family::new("pd2uqq", W64, W64, ToUnsigned),
        Family::new("tps2udq", W32, W32, Truncate),
        Family::new("tps2uqq", W32, W64, Truncate),
        Family::new("tpd2udq", W64, W32, Truncate),
        Family::new("tpd2uqq", W64, W64, Truncate),
    ]
};

impl Family {
    const fn new(
        name: &'static str,
        input: ScalarWidth,
        output: ScalarWidth,
        direction: Direction,
    ) -> Self {
        Self {
            name,
            input,
            output,
            direction,
        }
    }
}

#[derive(Clone, Copy)]
enum Operand {
    Register(Xmm),
    Memory,
    Broadcast,
}

struct Form {
    name: String,
    family: Family,
    lanes: u8,
    operand: Operand,
    mask: Option<VectorMask>,
    rounding: Option<EmbeddedRounding>,
    sae: bool,
}

fn memory_address(displacement: u64) -> Address {
    Address {
        base: Some(Gpr::Rdx),
        index: None,
        scale: 1,
        displacement,
        width: AddressWidth::W64,
    }
}

impl Form {
    fn expected_lift(&self) -> Operation {
        let Family {
            input,
            output,
            direction,
            ..
        } = self.family;
        let conversion = match direction {
            Direction::ToFloat => PackedUnsignedConversion::ToFloat {
                input,
                output,
                rounding: self.rounding,
            },
            Direction::ToUnsigned | Direction::Truncate => PackedUnsignedConversion::ToUnsigned {
                input,
                output,
                rounding: if direction == Direction::Truncate {
                    FloatToUnsignedRounding::Truncate {
                        suppress_exceptions: self.sae,
                    }
                } else {
                    self.rounding
                        .map_or(FloatToUnsignedRounding::Mxcsr, |rounding| {
                            FloatToUnsignedRounding::Embedded { rounding }
                        })
                },
            },
        };
        Operation::EvexPackedUnsigned {
            destination: Xmm::Xmm19,
            source: match self.operand {
                Operand::Register(register) => PackedLocation::Register { register },
                Operand::Memory | Operand::Broadcast => PackedLocation::Memory {
                    address: memory_address(64),
                },
            },
            lanes: self.lanes,
            conversion,
            mask: self.mask,
            broadcast: matches!(self.operand, Operand::Broadcast),
        }
    }
}

fn packed_forms() -> Vec<Form> {
    use EmbeddedRounding::*;
    const MERGE: Option<VectorMask> = Some(VectorMask {
        register: MaskRegister::K3,
        zeroing: false,
    });
    const ZERO: Option<VectorMask> = Some(VectorMask {
        register: MaskRegister::K5,
        zeroing: true,
    });
    let source = Operand::Register(Xmm::Xmm30);
    let mut forms = Vec::new();
    for family in FAMILIES {
        let widest = family
            .input
            .width()
            .bits()
            .max(family.output.width().bits());
        for vl in [128, 256, 512] {
            for (suffix, operand, mask) in [
                ("reg", source, None),
                ("mem", Operand::Memory, MERGE),
                ("bcst", Operand::Broadcast, ZERO),
            ] {
                forms.push(Form {
                    name: format!("{}{vl}_{suffix}", family.name),
                    lanes: (vl / widest) as u8,
                    family,
                    operand,
                    mask,
                    rounding: None,
                    sae: false,
                });
            }
        }
        let controls: &[_] = match family.direction {
            Direction::Truncate => &[("sae", None)],
            _ if family.name == "udq2pd" => &[],
            _ => &[
                ("rn", Some(NearestEven)),
                ("rd", Some(Down)),
                ("ru", Some(Up)),
                ("rz", Some(TowardZero)),
            ],
        };
        for &(suffix, rounding) in controls {
            forms.push(Form {
                name: format!("{}_{suffix}", family.name),
                lanes: (512 / widest) as u8,
                family,
                operand: source,
                mask: MERGE,
                rounding,
                sae: true,
            });
        }
    }
    assert_eq!(forms.len(), 140);
    for (name, operand) in [
        ("same_register", Operand::Register(Xmm::Xmm19)),
        ("exact_ignores_rounding", source),
    ] {
        forms.push(Form {
            name: name.to_owned(),
            family: FAMILIES[1],
            lanes: 8,
            operand,
            mask: MERGE,
            rounding: None,
            sae: false,
        });
    }
    forms
}

const MASK_WIDTHS: [(&str, Width); 4] = [
    ("byte", Width::W8),
    ("word", Width::W16),
    ("dword", Width::W32),
    ("qword", Width::W64),
];
const MASK_SUFFIXES: [&str; 5] = ["kk", "km", "mk", "kg", "gk"];
const VECTOR_WRITES: [&str; 4] = [
    "zero_upper",
    "zero_all",
    "vex_narrow_write",
    "legacy_narrow_write",
];

fn checked(command: &mut Command) -> std::process::Output {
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

fn msvc_tools() -> PathBuf {
    if let Some(path) = env::var_os("ALETHEIA_TEST_CL") {
        return fs::canonicalize(path)
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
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
        "VC/Tools/MSVC/**/bin/Hostx64/x64/ml64.exe",
    ]));
    String::from_utf8(result.stdout)
        .unwrap()
        .lines()
        .map(|path| PathBuf::from(path.trim()))
        .find(|path| path.is_file())
        .expect("install the MSVC x64 tools or set ALETHEIA_TEST_CL")
        .parent()
        .unwrap()
        .to_path_buf()
}

fn compile_fixture(exports: &[String]) -> AnalysisSnapshot {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let scratch = env::temp_dir().join(format!("aletheia-evex-{}-{stamp}", std::process::id()));
    fs::create_dir(&scratch).unwrap();
    let tools = msvc_tools();
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_evex_unsigned.asm");
    checked(
        Command::new(tools.join("ml64.exe"))
            .current_dir(&scratch)
            .args(["/nologo", "/c", "/Foir_evex_unsigned.obj"])
            .arg(source),
    );
    checked(
        Command::new(tools.join("link.exe"))
            .current_dir(&scratch)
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
                "/OUT:ir_evex_unsigned.dll",
            ])
            .args(exports.iter().map(|name| format!("/EXPORT:{name}")))
            .arg("ir_evex_unsigned.obj"),
    );
    AnalysisSnapshot::from_bytes(fs::read(scratch.join("ir_evex_unsigned.dll")).unwrap())
}

fn seeded_machine(mxcsr: u16) -> Machine {
    let mut machine = Machine::default();
    machine.set_register(Gpr::Rsp, STACK);
    machine.map_memory(STACK, vec![0; 8], true).unwrap();
    machine.set_register(Gpr::Rdx, INPUT);
    machine.set_mxcsr(mxcsr);
    machine.flags = FLAGS;
    machine
}

fn lane_bytes(width: ScalarWidth) -> usize {
    (width.width().bits() / 8) as usize
}

fn unpack(bits: [u128; 4]) -> [u8; 64] {
    let mut bytes = [0; 64];
    for (chunk, bits) in bytes.as_chunks_mut::<16>().0.iter_mut().zip(bits) {
        *chunk = bits.to_le_bytes();
    }
    bytes
}

fn pack(bytes: [u8; 64]) -> [u128; 4] {
    std::array::from_fn(|i| u128::from_le_bytes(bytes[i * 16..(i + 1) * 16].try_into().unwrap()))
}

fn write_lane(bytes: &mut [u8], lane: usize, width: usize, bits: u64) {
    bytes[lane * width..(lane + 1) * width].copy_from_slice(&bits.to_le_bytes()[..width]);
}

fn read_lane(bytes: &[u8], lane: usize, width: usize) -> u64 {
    let mut bits = [0; 8];
    bits[..width].copy_from_slice(&bytes[lane * width..(lane + 1) * width]);
    u64::from_le_bytes(bits)
}

const UNSIGNED: &[u64] = &[
    0,
    1,
    3,
    0x00ff_ffff,
    0x0100_0001,
    0x0100_0003,
    0x8000_0000,
    0xffff_ffff,
    0x001f_ffff_ffff_ffff,
    0x0020_0000_0000_0001,
    0x0020_0000_0000_0003,
    0x8000_0000_0000_0000,
    u64::MAX - 1024,
    u64::MAX,
];
const SINGLE: &[u64] = &[
    0,
    0x8000_0000,
    1,
    0x8000_0001,
    0x3f00_0000,
    0xbf00_0000,
    0x3fc0_0000,
    0x4020_0000,
    0xbf80_0000,
    0x4f7f_ffff,
    0x4f80_0000,
    0x5f7f_ffff,
    0x5f80_0000,
    0x7f80_0000,
    0xff80_0000,
    0x7f80_0001,
    0x7fc0_0001,
    0x7f7f_ffff,
];
const DOUBLE: &[u64] = &[
    0,
    0x8000_0000_0000_0000,
    1,
    0x8000_0000_0000_0001,
    0x3fe0_0000_0000_0000,
    0xbfe0_0000_0000_0000,
    0x3ff8_0000_0000_0000,
    0x4004_0000_0000_0000,
    0xbff0_0000_0000_0000,
    0x41ef_ffff_ffec_0000,
    0x41ef_ffff_fffd_ffff,
    0x41ef_ffff_ffff_ffff,
    0x41f0_0000_0000_0000,
    0x43ef_ffff_ffff_ffff,
    0x43f0_0000_0000_0000,
    0x7ff0_0000_0000_0000,
    0xfff0_0000_0000_0000,
    0x7ff0_0000_0000_0001,
    0x7ff8_0000_0000_0001,
    0x7fef_ffff_ffff_ffff,
];

fn mxcsr_rounding(mxcsr: u16) -> EmbeddedRounding {
    use EmbeddedRounding::*;
    [NearestEven, Down, Up, TowardZero][usize::from((mxcsr >> 13) & 3)]
}

fn unsigned_float_reference(bits: u64, output: ScalarWidth, round: EmbeddedRounding) -> (u64, u16) {
    // The rounded float may equal 2^64. Compare in u128 to avoid saturation
    // and step its IEEE-754 bit pattern by one ULP for directed rounding.
    let (nearest_bits, nearest_value) = match output {
        ScalarWidth::W32 => {
            let nearest = bits as f32;
            (u64::from(nearest.to_bits()), nearest as u128)
        }
        ScalarWidth::W64 => {
            let nearest = bits as f64;
            (nearest.to_bits(), nearest as u128)
        }
    };
    let exact = u128::from(bits);
    let adjusted = match round {
        EmbeddedRounding::Down | EmbeddedRounding::TowardZero if nearest_value > exact => {
            nearest_bits - 1
        }
        EmbeddedRounding::Up if nearest_value < exact => nearest_bits + 1,
        _ => nearest_bits,
    };
    (adjusted, if exact != nearest_value { PRECISION } else { 0 })
}

fn conversion_reference(form: &Form, bits: u64, mxcsr: u16) -> (u64, u16) {
    use EmbeddedRounding::*;
    let round = form.rounding.unwrap_or_else(|| mxcsr_rounding(mxcsr));
    let Family {
        direction,
        input,
        output,
        ..
    } = form.family;
    if direction == Direction::ToFloat {
        return unsigned_float_reference(bits, output, round);
    }
    let (value, subnormal) = match input {
        ScalarWidth::W32 => {
            let value = f32::from_bits(bits as u32);
            (f64::from(value), value.is_subnormal())
        }
        ScalarWidth::W64 => {
            let value = f64::from_bits(bits);
            (value, value.is_subnormal())
        }
    };
    let value = if subnormal && mxcsr & 0x40 != 0 {
        0.0
    } else {
        value
    };
    let rounded = if direction == Direction::Truncate {
        value.trunc()
    } else {
        match round {
            NearestEven => value.round_ties_even(),
            Down => value.floor(),
            Up => value.ceil(),
            TowardZero => value.trunc(),
        }
    };
    let upper = 2.0_f64.powi(output.width().bits() as i32);
    if !(0.0..upper).contains(&rounded) {
        (output.width().mask(), INVALID)
    } else {
        (rounded as u64, if rounded != value { PRECISION } else { 0 })
    }
}

fn exercise_form(form: &Form, ir: &Function) -> usize {
    let samples = match (form.family.direction, form.family.input) {
        (Direction::ToFloat, _) => UNSIGNED,
        (_, ScalarWidth::W32) => SINGLE,
        (_, ScalarWidth::W64) => DOUBLE,
    };
    let input_width = lane_bytes(form.family.input);
    let output_width = lane_bytes(form.family.output);
    let lanes = usize::from(form.lanes);
    let mut cases = 0;
    for mxcsr in [
        0x1f80, 0x3f80, 0x5f80, 0x7f80, 0x5fc0, 0x1f85, 0x1f00, 0x0f80, 0x0f00,
    ] {
        for first in 0..samples.len() {
            let mut source = std::array::from_fn(|i| 0x40 + i as u8);
            for lane in 0..lanes {
                write_lane(
                    &mut source,
                    lane,
                    input_width,
                    samples[(first + 5 * lane) % samples.len()],
                );
            }
            let old = if matches!(form.operand, Operand::Register(Xmm::Xmm19)) {
                source
            } else {
                std::array::from_fn(|i| 0x80 + i as u8)
            };
            let mask_bits = [u64::MAX, 0xaaaa_aaaa_aaaa_aaaa, 0x5555_5555_5555_5555][first % 3];
            let mut machine = seeded_machine(mxcsr);
            machine.set_zmm(Xmm::Xmm19, pack(old));
            if let Some(mask) = form.mask {
                machine.set_mask(mask.register, mask_bits);
            }
            match form.operand {
                Operand::Register(register) => machine.set_zmm(register, pack(source)),
                Operand::Memory | Operand::Broadcast => {
                    let bytes = if matches!(form.operand, Operand::Broadcast) {
                        input_width
                    } else {
                        lanes * input_width
                    };
                    machine
                        .map_memory(INPUT + 64, source[..bytes].to_vec(), false)
                        .unwrap();
                }
            }

            let mut expected = [0; 64];
            let mut exceptions = 0;
            for lane in 0..lanes {
                let bits = match form.mask {
                    Some(mask) if mask_bits & (1 << lane) == 0 => {
                        if mask.zeroing {
                            0
                        } else {
                            read_lane(&old, lane, output_width)
                        }
                    }
                    _ => {
                        let source_lane = if matches!(form.operand, Operand::Broadcast) {
                            0
                        } else {
                            lane
                        };
                        let (bits, raised) = conversion_reference(
                            form,
                            read_lane(&source, source_lane, input_width),
                            mxcsr,
                        );
                        exceptions |= raised;
                        bits
                    }
                };
                write_lane(&mut expected, lane, output_width, bits);
            }
            if form.sae {
                exceptions = 0;
            }
            if mxcsr & 0x80 == 0 && exceptions & INVALID != 0 {
                exceptions = INVALID;
            }
            let trap = exceptions & !(mxcsr >> 7);
            let result = machine.run(ir, 2);
            let context = || format!("{} at MXCSR {mxcsr:#06x}, sample {first}", form.name);
            if trap != 0 {
                let Err(error) = result else {
                    panic!("{}: expected trap {trap:#04x}", context());
                };
                assert_eq!(
                    error,
                    EvalError::SimdFloatingPoint {
                        va: ir.entry_va,
                        exceptions: trap,
                    },
                    "{}",
                    context(),
                );
            } else {
                let result = result
                    .unwrap_or_else(|e| panic!("{}: {e}", context()))
                    .machine;
                assert_eq!(unpack(result.zmm(Xmm::Xmm19)), expected, "{}", context());
                assert_eq!(result.mxcsr(), mxcsr | exceptions, "{}", context());
                assert_eq!(result.flags, FLAGS, "{}", context());
                if let Some(mask) = form.mask {
                    assert_eq!(result.mask(mask.register), mask_bits, "{}", context());
                }
            }
            cases += 1;
        }
    }
    cases
}

fn exercise_mask_move(ir: &Function, suffix: &str, width: Width) {
    let part = if width == Width::W64 {
        RegisterPart::Full64
    } else {
        RegisterPart::Low32
    };
    let k0 = MaskLocation::Register {
        register: MaskRegister::K0,
    };
    let k7 = MaskLocation::Register {
        register: MaskRegister::K7,
    };
    let memory = MaskLocation::Memory {
        address: memory_address(3),
    };
    let r8 = MaskLocation::Gpr {
        register: Register {
            parent: Gpr::R8,
            part,
        },
    };
    let r9 = MaskLocation::Gpr {
        register: Register {
            parent: Gpr::R9,
            part,
        },
    };
    let (destination, source) = match suffix {
        "kk" => (k7, k0),
        "km" => (k7, memory),
        "mk" => (memory, k0),
        "kg" => (k0, r8),
        "gk" => (r9, k0),
        _ => unreachable!(),
    };
    assert_eq!(
        ir.instructions[0].operation,
        Operation::MoveMask {
            destination,
            source,
            width
        }
    );
    let mut machine = seeded_machine(MXCSR_RESET | INVALID);
    let value = 0xfedc_ba98_7654_32a1_u64;
    let result = value & width.mask();
    machine.set_mask(MaskRegister::K0, value);
    machine.set_mask(MaskRegister::K7, u64::MAX);
    machine.set_register(Gpr::R8, value);
    machine.set_register(Gpr::R9, u64::MAX);
    match suffix {
        "km" => machine
            .map_memory(
                INPUT + 3,
                value.to_le_bytes()[..(width.bits() / 8) as usize].to_vec(),
                false,
            )
            .unwrap(),
        "mk" => machine.map_memory(INPUT + 2, vec![0x59; 10], true).unwrap(),
        _ => {}
    }
    let machine = machine.run(ir, 2).unwrap().machine;
    match suffix {
        "kk" | "km" => assert_eq!(machine.mask(MaskRegister::K7), result),
        "kg" => assert_eq!(machine.mask(MaskRegister::K0), result),
        "gk" => assert_eq!(machine.register(Gpr::R9), result),
        "mk" => {
            let before = u64::from_le_bytes([0x59; 8]);
            assert_eq!(
                machine.read_memory(INPUT + 3, Width::W64).unwrap(),
                (before & !width.mask()) | result
            );
            for address in [INPUT + 2, INPUT + 11] {
                assert_eq!(machine.read_memory(address, Width::W8).unwrap(), 0x59);
            }
        }
        _ => unreachable!(),
    }
    assert_eq!(machine.mxcsr(), MXCSR_RESET | INVALID);
    assert_eq!(machine.flags, FLAGS);
}

#[test]
#[ignore = "requires MSVC x64 MASM and linker"]
fn win64_evex_packed_unsigned_and_mask_moves_match_masm() {
    let forms = packed_forms();
    let mut names: Vec<_> = forms.iter().map(|form| form.name.clone()).collect();
    for (kind, _) in MASK_WIDTHS {
        names.extend(MASK_SUFFIXES.map(|suffix| format!("mask_{kind}_{suffix}")));
    }
    names.extend(VECTOR_WRITES.map(str::to_owned));
    let snapshot = compile_fixture(&names);
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let lift = |name: &str| {
        let entry = exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|symbol| symbol.text == name))
            .unwrap_or_else(|| panic!("missing export {name}"));
        let ir = snapshot.lift_ir(u64::from(entry.target_rva), 2).unwrap();
        assert!(ir.warnings.is_empty(), "{name}: {:?}", ir.warnings);
        assert_eq!(ir.instructions.len(), 2, "{name}");
        assert!(
            matches!(
                ir.instructions[1].operation,
                Operation::Return { stack_adjust: 0 }
            ),
            "{name}"
        );
        ir
    };

    let mut comparisons = 0;
    for form in forms {
        let ir = lift(&form.name);
        assert_eq!(
            ir.instructions[0].operation,
            form.expected_lift(),
            "{}",
            form.name
        );
        comparisons += exercise_form(&form, &ir);
    }
    for (kind, width) in MASK_WIDTHS {
        for suffix in MASK_SUFFIXES {
            exercise_mask_move(&lift(&format!("mask_{kind}_{suffix}")), suffix, width);
        }
    }

    let old = [1, 2, 3, 4];
    let source = [5, 6, 7, 8];
    for (name, expected) in
        VECTOR_WRITES
            .into_iter()
            .zip([[1, 0, 0, 0], [0; 4], [5, 6, 0, 0], [5, 2, 3, 4]])
    {
        let mut machine = seeded_machine(MXCSR_RESET);
        machine.set_zmm(Xmm::Xmm4, old);
        machine.set_zmm(Xmm::Xmm5, source);
        machine.set_zmm(Xmm::Xmm19, source);
        let machine = machine.run(&lift(name), 2).unwrap().machine;
        assert_eq!(machine.zmm(Xmm::Xmm4), expected, "{name}");
        assert_eq!(machine.zmm(Xmm::Xmm19), source, "{name}");
    }

    let mut machine = seeded_machine(MXCSR_RESET);
    machine.set_zmm(Xmm::Xmm19, [u128::MAX; 4]);
    machine.set_mask(MaskRegister::K3, 0xffff_ffff_ffff_fffe);
    machine
        .map_memory(INPUT + 68, 3_u32.to_le_bytes().to_vec(), false)
        .unwrap();
    let machine = machine.run(&lift("udq2pd128_mem"), 2).unwrap().machine;
    let expected = u128::from(u64::MAX) | (u128::from(3.0_f64.to_bits()) << 64);
    assert_eq!(machine.zmm(Xmm::Xmm19), [expected, 0, 0, 0]);

    // High mask bits alone cannot activate any of the source lanes. There is
    // no backing memory, even for the shared element of a broadcast.
    let mut machine = seeded_machine(0x0f00);
    machine.set_zmm(Xmm::Xmm19, [u128::MAX; 4]);
    machine.set_mask(MaskRegister::K5, 1 << 30);
    let machine = machine.run(&lift("ps2udq512_bcst"), 2).unwrap().machine;
    assert_eq!(machine.zmm(Xmm::Xmm19), [0; 4]);
    assert_eq!(machine.mxcsr(), 0x0f00);

    let mut machine = seeded_machine(MXCSR_RESET);
    machine.set_mask(MaskRegister::K5, 1 << 15);
    let Err(error) = machine.run(&lift("ps2udq512_bcst"), 2) else {
        panic!("an active lane must read the shared broadcast element");
    };
    assert!(
        matches!(error, EvalError::Memory { access: "read", address, .. }
        if address == INPUT + 64)
    );

    println!(
        "140 canonical packed forms plus two edge encodings matched {comparisons} software reference cases, with 20 KMOV operand shapes and four vector-alias checks"
    );
}
