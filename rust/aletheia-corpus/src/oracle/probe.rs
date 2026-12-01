//! The in-repo MASM FP probe DLL (design section 4.4): built from
//! `tools/corpus_oracle/fp_probe.asm` with the `ml64.exe` and `link.exe`
//! beside the toolchain's `cl.exe`, then checked (PE32+ x64 DLL, no
//! imports, no TLS, exactly the two probe exports) and hashed. The oracle
//! child loads it itself, after re-hashing the file; no corpus fixture
//! imports it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::build::msvc::{MsvcToolchain, plain_path};
use crate::build::pe::{CHARACTERISTIC_DLL, Image, MACHINE_AMD64};
use crate::build::sha256_hex;

use super::runner::OracleError;

/// The probe's MASM source, as checked in.
pub const PROBE_SOURCE: &str = include_str!("../../../../tools/corpus_oracle/fp_probe.asm");
/// The probe's exports.
pub const PROBE_EXPORTS: [&str; 2] = ["fp_probe_read", "fp_probe_write"];
/// Largest probe DLL read, in bytes.
const MAX_PROBE_BYTES: u64 = 1024 * 1024;

/// A built, checked FP probe DLL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeDll {
    pub path: PathBuf,
    pub sha256: String,
}

/// Builds the probe into `directory` (created if missing; earlier probe
/// files there are replaced).
pub fn build_probe(toolchain: &MsvcToolchain, directory: &Path) -> Result<ProbeDll, OracleError> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| OracleError::Io { path, source }
    };
    fs::create_dir_all(directory).map_err(io(directory))?;
    let directory = plain_path(&fs::canonicalize(directory).map_err(io(directory))?);
    let source = directory.join("fp_probe.asm");
    fs::write(&source, PROBE_SOURCE).map_err(io(&source))?;
    let tool = |name: &str| {
        let path = toolchain.cl.with_file_name(name);
        if path.is_file() {
            Ok(path)
        } else {
            Err(OracleError::Probe(format!("{name} is not beside cl.exe")))
        }
    };
    let ml64 = tool("ml64.exe")?;
    let link = tool("link.exe")?;
    run(
        Command::new(&ml64)
            .current_dir(&directory)
            .env_remove("ML")
            .args(["/nologo", "/c", "/Fofp_probe.obj", "fp_probe.asm"]),
        "ml64",
    )?;
    let mut command = Command::new(&link);
    command
        .current_dir(&directory)
        .env_remove("LINK")
        .env_remove("_LINK_")
        .env_remove("LIB")
        .env_remove("LIBPATH")
        .args([
            "/NOLOGO",
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/MACHINE:X64",
            "/INCREMENTAL:NO",
            "/NOIMPLIB",
            "/Brepro",
            "/OUT:fp_probe.dll",
        ])
        .args(PROBE_EXPORTS.iter().map(|name| format!("/EXPORT:{name}")))
        .arg("fp_probe.obj");
    run(&mut command, "link")?;
    let path = directory.join("fp_probe.dll");
    let bytes = crate::envelope::read_bounded(&path, MAX_PROBE_BYTES)
        .map_err(|error| OracleError::Probe(format!("cannot read the probe DLL: {error:?}")))?;
    check_probe(&bytes)?;
    Ok(ProbeDll {
        sha256: sha256_hex(&bytes),
        path,
    })
}

/// The probe must be an x64 DLL with no imports, no TLS, and exactly the
/// probe exports.
pub fn check_probe(bytes: &[u8]) -> Result<(), OracleError> {
    let bad = |reason: String| OracleError::Probe(reason);
    let image = Image::parse(bytes).map_err(|error| bad(format!("{error}")))?;
    if image.machine() != MACHINE_AMD64 || image.characteristics() & CHARACTERISTIC_DLL == 0 {
        return Err(bad("not an x64 DLL".to_owned()));
    }
    if image.has_tls() {
        return Err(bad("has a TLS directory".to_owned()));
    }
    if !image
        .imports()
        .map_err(|error| bad(format!("{error}")))?
        .is_empty()
    {
        return Err(bad("has imports".to_owned()));
    }
    let mut names: Vec<String> = image
        .exports()
        .map_err(|error| bad(format!("{error}")))?
        .into_iter()
        .map(|export| export.name)
        .collect();
    names.sort();
    if names != PROBE_EXPORTS {
        return Err(bad(format!("exports {names:?}")));
    }
    Ok(())
}

fn run(command: &mut Command, what: &str) -> Result<(), OracleError> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|error| OracleError::Probe(format!("{what} did not start: {error}")))?;
    if !output.status.success() {
        return Err(OracleError::Probe(format!(
            "{what} failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}
