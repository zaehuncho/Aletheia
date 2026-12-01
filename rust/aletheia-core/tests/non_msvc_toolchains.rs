//! T17-P7 non-MSVC toolchain helpers: one case per builder in
//! `test-support/toolchains.rs`. Each case builds a tiny fixture and checks
//! the artifact's header (format, file type, and machine), or prints
//! `NOT RUN` when its tool is absent. The header readers are checked against
//! synthetic headers below, so they are proven even where no tool exists.
//!
//! Output goes under the `CARGO_TARGET_TMPDIR` directory Cargo gives
//! integration tests (read here, never set). A case's directory is created by
//! the builder only once its tools are found, and removed when the case ends.
//!
//! Header layouts: ELF <https://www.sco.com/developers/gabi/latest/ch4.eheader.html>,
//! PE <https://learn.microsoft.com/en-us/windows/win32/debug/pe-format>,
//! Mach-O `mach-o/loader.h` and `mach/machine.h` from
//! <https://github.com/apple-oss-distributions/xnu>.

#[path = "../../test-support/toolchains.rs"]
mod toolchains;

use std::fs;
use std::path::{Path, PathBuf};

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_386: u16 = 3;
const EM_PPC64: u16 = 21;
const EM_S390: u16 = 22;
const EM_ARM: u16 = 40;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const EM_RISCV: u16 = 243;

const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_EXECUTE: u32 = 0x2;
const MH_DYLIB: u32 = 0x6;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
/// Load commands read, at most.
const MAX_LOAD_COMMANDS: u32 = 4096;

const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;
const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
const IMAGE_FILE_DLL: u16 = 0x2000;

#[test]
fn clang_elf_builds_elf_or_prints_not_run() {
    let scratch = Scratch::new("clang-elf");
    let Some(built) = toolchains::clang_elf(
        "x86_64-unknown-linux-gnu",
        "-O0",
        &[tiny_c()],
        &scratch.file("tiny.so"),
    ) else {
        scratch.assert_untouched();
        return;
    };
    assert_eq!(built.tool_versions.len(), 2, "clang and ld.lld versions");
    let bytes = fs::read(&built.artifact).unwrap();
    assert_eq!(
        read_elf(&bytes),
        Some(Elf {
            class64: true,
            little_endian: true,
            e_type: ET_DYN,
            machine: EM_X86_64,
        }),
        "not an x86-64 ELF shared object: {:02x?}",
        head(&bytes)
    );
}

#[test]
fn clang_macho_builds_macho_or_prints_not_run() {
    let scratch = Scratch::new("clang-macho");
    let Some(chained) = toolchains::clang_macho(
        "x86_64",
        true,
        &[tiny_c()],
        &scratch.file("tiny-chained.dylib"),
    ) else {
        scratch.assert_untouched();
        return;
    };
    assert_eq!(chained.target, "x86_64-apple-macos11.0");
    assert_eq!(
        chained.tool_versions.len(),
        2,
        "clang and ld64.lld versions"
    );
    let bytes = fs::read(&chained.artifact).unwrap();
    let macho = read_macho(&bytes).unwrap_or_else(|| panic!("not Mach-O: {:02x?}", head(&bytes)));
    assert_eq!(macho.cputype, CPU_TYPE_X86_64, "Mach-O CPU type");
    assert_eq!(macho.filetype, MH_DYLIB, "Mach-O file type");
    assert!(macho.chained_fixups, "-fixup_chains gave no chained fixups");

    let classic = toolchains::clang_macho(
        "x86_64",
        false,
        &[tiny_c()],
        &scratch.file("tiny-classic.dylib"),
    )
    .expect("the tools were found a moment ago");
    let bytes = fs::read(&classic.artifact).unwrap();
    let macho = read_macho(&bytes).unwrap_or_else(|| panic!("not Mach-O: {:02x?}", head(&bytes)));
    assert_eq!(macho.cputype, CPU_TYPE_X86_64, "Mach-O CPU type");
    assert!(
        !macho.chained_fixups,
        "-no_fixup_chains gave chained fixups"
    );
}

#[test]
fn clang_pe_arm64_builds_pe_arm64_or_prints_not_run() {
    let scratch = Scratch::new("clang-pe-arm64");
    let Some(built) = toolchains::clang_pe_arm64(&[tiny_c()], &scratch.file("tiny.dll")) else {
        scratch.assert_untouched();
        return;
    };
    assert_eq!(
        built.tool_versions.len(),
        2,
        "clang-cl and lld-link versions"
    );
    let bytes = fs::read(&built.artifact).unwrap();
    assert_pe_arm64(&bytes);
}

#[test]
fn gcc_elf_builds_elf_or_prints_not_run() {
    let scratch = Scratch::new("gcc-elf");
    let Some(built) = toolchains::gcc_elf("-O0", &[tiny_c()], &scratch.file("tiny.so")) else {
        scratch.assert_untouched();
        return;
    };
    assert!(!built.tool_versions.is_empty());
    let machine = elf_machine_for(&built.target)
        .unwrap_or_else(|| panic!("no e_machine known for gcc target {:?}", built.target));
    let bytes = fs::read(&built.artifact).unwrap();
    let elf = read_elf(&bytes).unwrap_or_else(|| panic!("not ELF: {:02x?}", head(&bytes)));
    assert_eq!(elf.e_type, ET_DYN, "ELF type is not ET_DYN");
    assert_eq!(elf.machine, machine, "ELF machine for {}", built.target);
}

#[test]
fn go_build_builds_go_output_or_prints_not_run() {
    let scratch = Scratch::new("go-build");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/non_msvc/go");
    let Some(built) = toolchains::go_build("windows", "amd64", &dir, &scratch.file("tiny.exe"))
    else {
        scratch.assert_untouched();
        return;
    };
    assert_eq!(built.target, "windows/amd64");
    assert_eq!(built.tool_versions.len(), 1, "go version");
    let bytes = fs::read(&built.artifact).unwrap();
    let pe =
        read_pe(&bytes).unwrap_or_else(|| panic!("GOOS=windows not PE: {:02x?}", head(&bytes)));
    assert_eq!(pe.machine, IMAGE_FILE_MACHINE_AMD64, "PE machine");
    assert_ne!(pe.characteristics & IMAGE_FILE_EXECUTABLE_IMAGE, 0);
    assert_eq!(
        pe.characteristics & IMAGE_FILE_DLL,
        0,
        "go build gave a DLL"
    );
}

#[test]
fn rustc_build_builds_rust_output_or_prints_not_run() {
    let scratch = Scratch::new("rustc-build");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/non_msvc/tiny.rs");
    let Some(built) = toolchains::rustc_build("bin", &source, &scratch.file("tiny.exe")) else {
        scratch.assert_untouched();
        return;
    };
    assert_eq!(built.tool_versions.len(), 1, "rustc -vV");
    assert!(
        built.tool_versions[0].output.starts_with("rustc "),
        "{:?}",
        built.tool_versions[0].output
    );
    let bytes = fs::read(&built.artifact).unwrap();
    assert_host_executable(&bytes);

    let dir = scratch.dir.clone();
    assert!(dir.is_dir());
    drop(scratch);
    assert!(
        !dir.exists(),
        "scratch directory {} was not removed",
        dir.display()
    );
}

// --- Header readers, checked on synthetic headers --------------------------

#[test]
fn read_elf_reads_type_and_machine_in_either_byte_order() {
    let mut le = vec![0u8; 64];
    le[..4].copy_from_slice(b"\x7fELF");
    le[4] = 2;
    le[5] = 1;
    le[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    le[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    assert_eq!(
        read_elf(&le),
        Some(Elf {
            class64: true,
            little_endian: true,
            e_type: ET_DYN,
            machine: EM_X86_64,
        })
    );

    let mut be = le.clone();
    be[4] = 1;
    be[5] = 2;
    be[16..18].copy_from_slice(&ET_EXEC.to_be_bytes());
    be[18..20].copy_from_slice(&EM_PPC64.to_be_bytes());
    assert_eq!(
        read_elf(&be),
        Some(Elf {
            class64: false,
            little_endian: false,
            e_type: ET_EXEC,
            machine: EM_PPC64,
        })
    );

    assert_eq!(read_elf(&le[..19]), None, "truncated header");
    let mut bad_class = le.clone();
    bad_class[4] = 0;
    assert_eq!(read_elf(&bad_class), None);
    let mut bad_data = le.clone();
    bad_data[5] = 3;
    assert_eq!(read_elf(&bad_data), None);
    assert_eq!(read_elf(b"MZ\0\0"), None);
}

#[test]
fn read_macho_reads_cpu_type_file_type_and_chained_fixups() {
    let with_fixups = synthetic_macho(&[(0x19, 72), (LC_DYLD_CHAINED_FIXUPS, 16)]);
    assert_eq!(
        read_macho(&with_fixups),
        Some(MachO {
            cputype: CPU_TYPE_ARM64,
            filetype: MH_DYLIB,
            chained_fixups: true,
        })
    );
    let without = synthetic_macho(&[(0x19, 72), (0x22, 48)]);
    assert_eq!(read_macho(&without).map(|m| m.chained_fixups), Some(false));

    assert_eq!(read_macho(&with_fixups[..31]), None, "truncated header");
    let mut zero_size = with_fixups.clone();
    zero_size[36..40].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(read_macho(&zero_size), None, "cmdsize 0 must not loop");
    let mut overlong = with_fixups.clone();
    overlong[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(read_macho(&overlong), None, "ncmds past the file");
    let mut fat = with_fixups.clone();
    fat[..4].copy_from_slice(&0xcafe_babe_u32.to_be_bytes());
    assert_eq!(read_macho(&fat), None, "a fat file is not one slice");
}

#[test]
fn read_pe_requires_the_signature_and_bounds_e_lfanew() {
    let pe = synthetic_pe(
        IMAGE_FILE_MACHINE_ARM64,
        IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE,
    );
    assert_eq!(
        read_pe(&pe),
        Some(Pe {
            machine: IMAGE_FILE_MACHINE_ARM64,
            characteristics: IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE,
        })
    );
    let mut no_signature = pe.clone();
    no_signature[0x80..0x84].copy_from_slice(b"PE\0\x01");
    assert_eq!(read_pe(&no_signature), None, "PE\\0\\0 is required");
    let mut far = pe.clone();
    far[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(read_pe(&far), None, "e_lfanew past the file");
    assert_eq!(read_pe(&pe[..0x90]), None, "truncated COFF header");
    assert_eq!(read_pe(b"MZ"), None);
}

#[test]
fn elf_machine_for_maps_gcc_triples() {
    assert_eq!(elf_machine_for("x86_64-linux-gnu"), Some(EM_X86_64));
    assert_eq!(elf_machine_for("aarch64-linux-gnu"), Some(EM_AARCH64));
    assert_eq!(elf_machine_for("i686-pc-linux-gnu"), Some(EM_386));
    assert_eq!(elf_machine_for("arm-linux-gnueabihf"), Some(EM_ARM));
    assert_eq!(elf_machine_for("riscv64-linux-gnu"), Some(EM_RISCV));
    assert_eq!(elf_machine_for("powerpc64le-linux-gnu"), Some(EM_PPC64));
    assert_eq!(elf_machine_for("s390x-linux-gnu"), Some(EM_S390));
    assert_eq!(elf_machine_for("mips-linux-gnu"), None);
}

// --- Helpers ----------------------------------------------------------------

fn tiny_c() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/non_msvc/tiny.c")
}

/// A per-case directory under `CARGO_TARGET_TMPDIR`. It is not created here
/// (the builder creates it once its tools are found) and is removed on drop,
/// also when the case panics.
struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("t17-p7-{}-{name}", std::process::id()));
        Self { dir }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn assert_untouched(&self) {
        assert!(
            !self.dir.exists(),
            "a skipped build created {}",
            self.dir.display()
        );
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.dir.exists() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn head(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len().min(64)]
}

fn u16_at(bytes: &[u8], offset: usize, little_endian: bool) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(if little_endian {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

fn u32_le_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

#[derive(Debug, PartialEq, Eq)]
struct Elf {
    class64: bool,
    little_endian: bool,
    e_type: u16,
    machine: u16,
}

/// `e_ident` class and data encoding, then `e_type` (offset 16) and
/// `e_machine` (offset 18), which sit at the same offsets in both classes.
fn read_elf(bytes: &[u8]) -> Option<Elf> {
    if !bytes.starts_with(b"\x7fELF") {
        return None;
    }
    let class64 = match *bytes.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let little_endian = match *bytes.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    Some(Elf {
        class64,
        little_endian,
        e_type: u16_at(bytes, 16, little_endian)?,
        machine: u16_at(bytes, 18, little_endian)?,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct MachO {
    cputype: u32,
    filetype: u32,
    chained_fixups: bool,
}

/// A little-endian 64-bit Mach-O header (`mach_header_64`, 32 bytes) and its
/// load commands, walked with every size checked against the file.
fn read_macho(bytes: &[u8]) -> Option<MachO> {
    const HEADER: usize = 32;
    if u32_le_at(bytes, 0)? != MH_MAGIC_64 || bytes.len() < HEADER {
        return None;
    }
    let ncmds = u32_le_at(bytes, 16)?;
    if ncmds > MAX_LOAD_COMMANDS {
        return None;
    }
    let mut offset = HEADER;
    let mut chained_fixups = false;
    for _ in 0..ncmds {
        let cmd = u32_le_at(bytes, offset)?;
        let size = usize::try_from(u32_le_at(bytes, offset.checked_add(4)?)?).ok()?;
        if size < 8 {
            return None;
        }
        chained_fixups |= cmd == LC_DYLD_CHAINED_FIXUPS;
        offset = offset.checked_add(size)?;
        if offset > bytes.len() {
            return None;
        }
    }
    Some(MachO {
        cputype: u32_le_at(bytes, 4)?,
        filetype: u32_le_at(bytes, 12)?,
        chained_fixups,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Pe {
    machine: u16,
    characteristics: u16,
}

/// `MZ`, then `e_lfanew` at 0x3c pointing at `PE\0\0`, then the COFF header's
/// `Machine` (+4) and `Characteristics` (+22).
fn read_pe(bytes: &[u8]) -> Option<Pe> {
    if !bytes.starts_with(b"MZ") {
        return None;
    }
    let signature = usize::try_from(u32_le_at(bytes, 0x3c)?).ok()?;
    if bytes.get(signature..signature.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    Some(Pe {
        machine: u16_at(bytes, signature.checked_add(4)?, true)?,
        characteristics: u16_at(bytes, signature.checked_add(22)?, true)?,
    })
}

fn assert_pe_arm64(bytes: &[u8]) {
    let pe = read_pe(bytes).unwrap_or_else(|| panic!("not PE: {:02x?}", head(bytes)));
    assert_eq!(
        pe.machine, IMAGE_FILE_MACHINE_ARM64,
        "PE machine is not ARM64"
    );
    assert_ne!(pe.characteristics & IMAGE_FILE_DLL, 0, "PE is not a DLL");
}

/// `e_machine` for the architecture of a `gcc -dumpmachine` triple.
fn elf_machine_for(triple: &str) -> Option<u16> {
    let arch = triple.split('-').next()?;
    Some(match arch {
        "x86_64" => EM_X86_64,
        "aarch64" | "aarch64_be" | "arm64" => EM_AARCH64,
        "i386" | "i486" | "i586" | "i686" => EM_386,
        _ if arch.starts_with("arm") => EM_ARM,
        _ if arch.starts_with("riscv") => EM_RISCV,
        _ if arch.starts_with("powerpc64") || arch.starts_with("ppc64") => EM_PPC64,
        "s390x" => EM_S390,
        _ => return None,
    })
}

/// `rustc` builds for its host, which is this test binary's host: PE on
/// Windows, Mach-O on Apple targets, and ELF elsewhere, each for this
/// machine's architecture.
fn assert_host_executable(bytes: &[u8]) {
    let arch = std::env::consts::ARCH;
    if cfg!(windows) {
        let pe = read_pe(bytes).unwrap_or_else(|| panic!("not PE: {:02x?}", head(bytes)));
        let machine = match arch {
            "x86_64" => IMAGE_FILE_MACHINE_AMD64,
            "aarch64" => IMAGE_FILE_MACHINE_ARM64,
            "x86" => IMAGE_FILE_MACHINE_I386,
            other => panic!("no PE machine known for host arch {other}"),
        };
        assert_eq!(pe.machine, machine, "PE machine");
        assert_ne!(pe.characteristics & IMAGE_FILE_EXECUTABLE_IMAGE, 0);
        assert_eq!(
            pe.characteristics & IMAGE_FILE_DLL,
            0,
            "a bin crate gave a DLL"
        );
    } else if cfg!(target_vendor = "apple") {
        let macho = read_macho(bytes).unwrap_or_else(|| panic!("not Mach-O: {:02x?}", head(bytes)));
        let cputype = match arch {
            "x86_64" => CPU_TYPE_X86_64,
            "aarch64" => CPU_TYPE_ARM64,
            other => panic!("no Mach-O CPU type known for host arch {other}"),
        };
        assert_eq!(macho.cputype, cputype, "Mach-O CPU type");
        assert_eq!(macho.filetype, MH_EXECUTE, "Mach-O file type");
    } else {
        let elf = read_elf(bytes).unwrap_or_else(|| panic!("not ELF: {:02x?}", head(bytes)));
        let machine = match arch {
            "x86_64" => EM_X86_64,
            "aarch64" => EM_AARCH64,
            "x86" => EM_386,
            "riscv64" => EM_RISCV,
            other => panic!("no ELF machine known for host arch {other}"),
        };
        assert_eq!(elf.machine, machine, "ELF machine");
        // A position-independent executable is ET_DYN.
        assert!(
            matches!(elf.e_type, ET_EXEC | ET_DYN),
            "ELF type {}",
            elf.e_type
        );
    }
}

fn synthetic_macho(commands: &[(u32, u32)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    bytes.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&MH_DYLIB.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(commands.len()).unwrap().to_le_bytes());
    let total: u32 = commands.iter().map(|(_, size)| size).sum();
    bytes.extend_from_slice(&total.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    for &(cmd, size) in commands {
        let start = bytes.len();
        bytes.extend_from_slice(&cmd.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.resize(start + usize::try_from(size).unwrap(), 0);
    }
    bytes
}

fn synthetic_pe(machine: u16, characteristics: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x80 + 24];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    bytes[0x96..0x98].copy_from_slice(&characteristics.to_le_bytes());
    bytes
}
