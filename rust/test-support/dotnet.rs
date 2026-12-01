//! Build managed fixtures with the pinned SDK and a package-free restore.

#[path = "corpus.rs"]
mod corpus;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::{env, fs};

pub const SDK_VERSION: &str = "10.0.404";

pub struct Dotnet {
    binary: PathBuf,
    scratch: PathBuf,
}

impl Dotnet {
    #[track_caller]
    pub fn find(scratch: &Path) -> Option<Self> {
        let candidate = match env::var_os("ALETHEIA_TEST_DOTNET") {
            Some(path) => fs::canonicalize(path).ok().filter(|path| path.is_file()),
            None => corpus::find_tool("dotnet"),
        };
        let found = candidate.filter(|binary| {
            Command::new(binary)
                .arg("--list-sdks")
                .output()
                .is_ok_and(|output| {
                    output.status.success()
                        && String::from_utf8_lossy(&output.stdout)
                            .lines()
                            .any(|line| line.split_ascii_whitespace().next() == Some(SDK_VERSION))
                })
        });
        corpus::require_found(".NET SDK 10.0.404 (ALETHEIA_TEST_DOTNET)", found).map(|binary| {
            Self {
                binary,
                scratch: scratch.to_path_buf(),
            }
        })
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .current_dir(&self.scratch)
            .env("DOTNET_CLI_HOME", self.scratch.join("dotnet-home"))
            .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
            .env("DOTNET_NOLOGO", "1")
            .env("DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE", "1")
            .env("MSBUILDDISABLENODEREUSE", "1")
            .env("NUGET_PACKAGES", self.scratch.join("packages"));
        command
    }

    pub fn build(&self, project: &Path, config: &Path) -> PathBuf {
        let name = project.file_stem().unwrap().to_str().unwrap();
        let output = self.scratch.join(name);
        let artifacts = format!("-p:ArtifactsPath={}", output.display());
        checked(
            self.command()
                .arg("restore")
                .arg(project)
                .arg("--configfile")
                .arg(config)
                .arg(&artifacts)
                .arg("-p:NuGetAudit=false"),
        );
        checked(
            self.command()
                .arg("build")
                .arg(project)
                .args(["--no-restore", "--configuration", "Debug"])
                .arg(&artifacts)
                .arg("-p:UseSharedCompilation=false"),
        );
        output
            .join("bin")
            .join(name)
            .join("debug")
            .join(format!("{name}.dll"))
    }
}

#[track_caller]
pub fn checked(command: &mut Command) -> Output {
    let output = command.output().expect("run managed fixture tool");
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}
