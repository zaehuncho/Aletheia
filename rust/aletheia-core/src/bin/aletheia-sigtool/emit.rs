use crate::{archive, coff};
use aletheia_core::identify::catalog::{
    Archive, Generator, Relocation, RelocationKind, TargetClass, Toolchain,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAX_INPUT: u64 = 128 * 1024 * 1024;
const MAX_CATALOG: usize = 64 * 1024 * 1024;
const MAX_COLLECTED_BYTES: usize = 2 * MAX_CATALOG;
const MAX_SOURCES: usize = 1_000_000;
const MIN_DISTINCT: usize = 12;
const MIN_UNMASKED: usize = 16;
const HEAD: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Legacy,
    Masked,
}

pub enum Format {
    Legacy { toolset: String, sdk: String },
    Masked(MaskedOptions),
}

pub struct MaskedOptions {
    pub id: String,
    pub component: String,
    pub version: String,
    pub license: String,
    pub kind: String,
    pub machine: Option<u16>,
    pub toolchain: Toolchain,
    pub recipe: String,
    pub generator_sha256: String,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub inputs: usize,
    pub rows: usize,
    pub short_imports: usize,
    pub unsupported: usize,
    pub malformed: usize,
    pub skipped_bodies: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot read {path}: {error}")]
    Read { path: PathBuf, error: io::Error },
    #[error("expected a regular input file, at most 128 MiB: {0}")]
    InputSize(PathBuf),
    #[error("invalid input basename: {0}")]
    Name(PathBuf),
    #[error("input basenames must be unique (case insensitive): {0}")]
    Duplicate(String),
    #[error("{name}: {error}")]
    Archive { name: String, error: archive::Error },
    #[error("{name}: {error}")]
    Object { name: String, error: coff::Error },
    #[error("thin archives reference external files: {0}")]
    Thin(String),
    #[error("expected a COFF archive or supported object: {0}")]
    Unsupported(String),
    #[error("mixed AMD64 and I386 signature bodies, select a machine with --machine")]
    MixedMachines,
    #[error("no eligible function bodies found in the supplied inputs")]
    Empty,
    #[error("signature has more than 64 aliases")]
    AliasLimit,
    #[error("catalog exceeds its source, name, or byte limit")]
    CatalogLimit,
    #[error(
        "catalog metadata must be non-empty, at most 512 bytes, and contain no control characters"
    )]
    Metadata,
    #[error("cannot encode catalog: {0}")]
    Json(#[from] serde_json::Error),
}

type LegacyRow = (String, usize, String, String, usize, usize);
type Source = (usize, usize);

#[derive(Serialize)]
struct Legacy<'a> {
    schema: u8,
    machine: u16,
    toolset: &'a str,
    sdk: &'a str,
    libraries: Vec<Archive>,
    records: BTreeSet<LegacyRow>,
}

#[derive(Serialize)]
struct Masked<'a> {
    format: &'static str,
    schema: u8,
    set: Metadata<'a>,
    names: Vec<&'a str>,
    signatures: Vec<Row<'a>>,
}

#[derive(Serialize)]
struct Metadata<'a> {
    id: &'a str,
    component: &'a str,
    version: &'a str,
    kind: &'a str,
    machine: u16,
    toolchain: &'a Toolchain,
    license: &'a str,
    mask_source: &'static str,
    generator: Generator,
    inputs: Vec<Archive>,
    recipe: &'a str,
}

#[derive(Serialize)]
struct Row<'a> {
    len: usize,
    prefix: usize,
    key: &'a str,
    hash: &'a str,
    mask: Vec<Relocation>,
    names: Vec<u32>,
    src: &'a BTreeSet<Source>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Shape {
    len: usize,
    prefix: usize,
    key: String,
    hash: String,
    mask: Vec<(u16, RelocationKind, Option<String>, TargetClass)>,
}

#[derive(Default)]
struct Aliases {
    names: BTreeSet<String>,
    sources: BTreeSet<Source>,
}

#[derive(Default)]
struct Collector {
    machine: Option<u16>,
    archives: Vec<Archive>,
    legacy: BTreeSet<LegacyRow>,
    masked: BTreeMap<Shape, Aliases>,
    sources: usize,
    collected_bytes: usize,
    stats: Stats,
}

pub fn generate(paths: &[PathBuf], format: &Format) -> Result<(Vec<u8>, Stats), Error> {
    let mode = match format {
        Format::Legacy { toolset, sdk } => {
            validate_text([toolset.as_str(), sdk.as_str()])?;
            Mode::Legacy
        }
        Format::Masked(options) => {
            validate_text(
                [
                    options.id.as_str(),
                    &options.component,
                    &options.version,
                    &options.kind,
                    &options.license,
                    &options.toolchain.compiler,
                    &options.recipe,
                ]
                .into_iter()
                .chain(options.toolchain.flags.iter().map(String::as_str)),
            )?;
            Mode::Masked
        }
    };
    if paths.len() > MAX_SOURCES {
        return Err(Error::CatalogLimit);
    }
    let mut inputs = BTreeMap::new();
    for path in paths {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| valid_text(name))
            .ok_or_else(|| Error::Name(path.clone()))?;
        if inputs
            .insert(name.to_lowercase(), (name, path.as_path()))
            .is_some()
        {
            return Err(Error::Duplicate(name.into()));
        }
    }
    let mut collector = Collector::default();
    let selected = match format {
        Format::Legacy { .. } => Some(coff::AMD64),
        Format::Masked(options) => options.machine,
    };
    for (index, (name, path)) in inputs.into_values().enumerate() {
        let data = read(path)?;
        collector.archives.push(Archive {
            name: name.into(),
            sha256: digest(&data, 64),
        });
        collector.stats.inputs += 1;
        if data.starts_with(archive::THIN_MAGIC) {
            return Err(Error::Thin(name.into()));
        }
        if data.starts_with(archive::MAGIC) {
            for member in archive::Members::new(&data, mode) {
                let member = member.map_err(|error| Error::Archive {
                    name: name.into(),
                    error,
                })?;
                collector.object(name, member, index, mode, selected, true)?;
            }
        } else {
            let member = archive::Member {
                offset: 0,
                bytes: &data,
            };
            collector.object(name, member, index, mode, selected, false)?;
        }
    }
    collector.finish(format)
}

impl Collector {
    fn object(
        &mut self,
        name: &str,
        member: archive::Member<'_>,
        index: usize,
        mode: Mode,
        selected: Option<u16>,
        in_archive: bool,
    ) -> Result<(), Error> {
        let parsed = coff::parse(member.bytes, mode);
        let bodies = match parsed {
            Ok(coff::Parsed::ShortImport) => {
                self.stats.short_imports += 1;
                return Ok(());
            }
            Ok(coff::Parsed::Unsupported) if in_archive => {
                self.stats.unsupported += 1;
                return Ok(());
            }
            Ok(coff::Parsed::Unsupported) => return Err(Error::Unsupported(name.into())),
            Ok(coff::Parsed::Object(object)) => {
                if selected.is_some_and(|machine| machine != object.machine) {
                    self.stats.unsupported += 1;
                    return Ok(());
                }
                object.bodies(mode).map(|bodies| (object.machine, bodies))
            }
            Err(error) => Err(error),
        };
        let (machine, bodies) = match bodies {
            Ok(bodies) => bodies,
            Err(_) if in_archive => {
                self.stats.malformed += 1;
                return Ok(());
            }
            Err(error) => {
                return Err(Error::Object {
                    name: name.into(),
                    error,
                });
            }
        };
        self.stats.skipped_bodies += bodies.skipped;
        for body in bodies.bodies {
            let source = (index, member.offset + body.offset);
            let added = match mode {
                Mode::Legacy => self.add_legacy(body, source)?,
                Mode::Masked => self.add_masked(body, source, machine)?,
            };
            if !added {
                self.stats.skipped_bodies += 1;
            }
            if self.sources > MAX_SOURCES || self.collected_bytes > MAX_COLLECTED_BYTES {
                return Err(Error::CatalogLimit);
            }
        }
        Ok(())
    }

    fn add_legacy(&mut self, body: coff::Body<'_>, source: Source) -> Result<bool, Error> {
        if distinct(body.code.iter().copied()) < MIN_DISTINCT {
            return Ok(false);
        }
        let key = digest(&body.code[..HEAD], 16);
        let hash = digest(body.code, 64);
        for name in body.names {
            let row = (
                key.clone(),
                body.code.len(),
                hash.clone(),
                name.into(),
                source.0,
                source.1,
            );
            if self.legacy.insert(row) {
                self.sources += 1;
                self.collected_bytes += 128 + name.len();
                if self.collected_bytes > MAX_COLLECTED_BYTES {
                    return Err(Error::CatalogLimit);
                }
            }
        }
        Ok(true)
    }

    fn add_masked(
        &mut self,
        body: coff::Body<'_>,
        source: Source,
        machine: u16,
    ) -> Result<bool, Error> {
        let Some(shape) = masked_shape(&body) else {
            return Ok(false);
        };
        if self.machine.is_some_and(|existing| existing != machine) {
            return Err(Error::MixedMachines);
        }
        self.machine = Some(machine);
        let aliases = self.masked.entry(shape).or_insert_with_key(|shape| {
            self.collected_bytes += 128
                + shape
                    .mask
                    .iter()
                    .map(|(_, _, target, _)| 32 + target.as_ref().map_or(0, String::len))
                    .sum::<usize>();
            Aliases::default()
        });
        for name in body.names {
            if aliases.names.insert(name.into()) {
                self.collected_bytes += 32 + name.len();
            }
        }
        if aliases.names.len() > coff::MAX_ALIASES {
            return Err(Error::AliasLimit);
        }
        if aliases.sources.insert(source) {
            self.sources += 1;
            self.collected_bytes += 16;
        }
        Ok(true)
    }

    fn finish(mut self, format: &Format) -> Result<(Vec<u8>, Stats), Error> {
        let mut bytes = Output::default();
        let result = match format {
            Format::Legacy { toolset, sdk } => {
                self.stats.rows = self.legacy.len();
                let catalog = Legacy {
                    schema: 1,
                    machine: coff::AMD64,
                    toolset,
                    sdk,
                    libraries: self.archives,
                    records: self.legacy,
                };
                catalog.serialize(&mut serde_json::Serializer::with_formatter(
                    &mut bytes, Ascii,
                ))
            }
            Format::Masked(options) => {
                let machine = self.machine.ok_or(Error::Empty)?;
                let catalog = masked_catalog(options, machine, self.archives, &self.masked)?;
                self.stats.rows = catalog.signatures.len();
                serde_json::to_writer(&mut bytes, &catalog)
            }
        };
        if bytes.full {
            return Err(Error::CatalogLimit);
        }
        result?;
        if self.stats.rows == 0 {
            return Err(Error::Empty);
        }
        bytes.write_all(b"\n").map_err(|_| Error::CatalogLimit)?;
        Ok((bytes.bytes, self.stats))
    }
}

fn masked_shape(body: &coff::Body<'_>) -> Option<Shape> {
    let mut code = body.code.to_vec();
    let mut unmasked = Vec::with_capacity(code.len());
    let mut previous_end = 0;
    for mask in &body.masks {
        let offset = usize::from(mask.offset);
        unmasked.extend_from_slice(&code[previous_end..offset]);
        previous_end = offset + mask.kind.width();
        code[offset..previous_end].fill(0);
    }
    unmasked.extend_from_slice(&code[previous_end..]);
    if unmasked.len() < MIN_UNMASKED || distinct(unmasked) < MIN_DISTINCT {
        return None;
    }
    let first_mask = body
        .masks
        .first()
        .map_or(code.len(), |mask| usize::from(mask.offset));
    let prefix = [32, 24, 16, 8]
        .into_iter()
        .find(|&prefix| prefix <= first_mask)
        .unwrap_or(0);
    let key_len = if prefix == 0 {
        code.len().min(HEAD)
    } else {
        prefix
    };
    Some(Shape {
        len: code.len(),
        prefix,
        key: digest(&code[..key_len], 16),
        hash: digest(&code, 32),
        mask: body
            .masks
            .iter()
            .map(|mask| {
                (
                    mask.offset,
                    mask.kind,
                    mask.target.map(str::to_owned),
                    mask.class,
                )
            })
            .collect(),
    })
}

fn masked_catalog<'a>(
    options: &'a MaskedOptions,
    machine: u16,
    inputs: Vec<Archive>,
    groups: &'a BTreeMap<Shape, Aliases>,
) -> Result<Masked<'a>, Error> {
    let names: BTreeSet<_> = groups
        .iter()
        .flat_map(|(shape, aliases)| {
            aliases.names.iter().map(String::as_str).chain(
                shape
                    .mask
                    .iter()
                    .filter_map(|(_, _, target, _)| target.as_deref()),
            )
        })
        .collect();
    if names.len() > MAX_SOURCES {
        return Err(Error::CatalogLimit);
    }
    let names: Vec<_> = names.into_iter().collect();
    let signatures = groups
        .iter()
        .map(|(shape, aliases)| Row {
            len: shape.len,
            prefix: shape.prefix,
            key: &shape.key,
            hash: &shape.hash,
            mask: shape
                .mask
                .iter()
                .map(|(offset, kind, target, class)| {
                    Relocation(
                        *offset,
                        *kind,
                        target.as_deref().map(|name| name_index(&names, name)),
                        *class,
                    )
                })
                .collect(),
            names: aliases
                .names
                .iter()
                .map(|name| name_index(&names, name))
                .collect(),
            src: &aliases.sources,
        })
        .collect();
    let set = Metadata {
        id: &options.id,
        component: &options.component,
        version: &options.version,
        kind: &options.kind,
        machine,
        toolchain: &options.toolchain,
        license: &options.license,
        mask_source: "coff_relocations",
        generator: Generator {
            name: "aletheia-sigtool".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            sha256: options.generator_sha256.clone(),
        },
        inputs,
        recipe: &options.recipe,
    };
    Ok(Masked {
        format: "aletheia-signatures",
        schema: 2,
        set,
        names,
        signatures,
    })
}

fn name_index(names: &[&str], name: &str) -> u32 {
    names
        .binary_search(&name)
        .expect("names include every alias and relocation target") as u32
}

pub fn file_sha256(path: &Path) -> Result<String, Error> {
    Ok(digest(&read(path)?, 64))
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    let read_error = |error| Error::Read {
        path: path.into(),
        error,
    };
    let metadata = path.metadata().map_err(read_error)?;
    if !metadata.is_file() || metadata.len() > MAX_INPUT {
        return Err(Error::InputSize(path.into()));
    }
    let mut data = Vec::new();
    File::open(path)
        .map_err(read_error)?
        .take(MAX_INPUT + 1)
        .read_to_end(&mut data)
        .map_err(read_error)?;
    if data.len() as u64 > MAX_INPUT {
        return Err(Error::InputSize(path.into()));
    }
    Ok(data)
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
}

fn validate_text<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<(), Error> {
    if texts.into_iter().all(valid_text) {
        Ok(())
    } else {
        Err(Error::Metadata)
    }
}

fn digest(bytes: &[u8], hex_len: usize) -> String {
    format!("{:x}", Sha256::digest(bytes))[..hex_len].into()
}

fn distinct(bytes: impl IntoIterator<Item = u8>) -> usize {
    let mut seen = [false; 256];
    for byte in bytes {
        seen[usize::from(byte)] = true;
    }
    seen.into_iter().filter(|&used| used).count()
}

#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    full: bool,
}

impl Write for Output {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if chunk.len() > MAX_CATALOG - self.bytes.len() {
            self.full = true;
            return Err(io::Error::other("catalog exceeds 64 MiB"));
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Ascii;

impl serde_json::ser::Formatter for Ascii {
    fn write_string_fragment<W: Write + ?Sized>(
        &mut self,
        out: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        for ch in fragment.chars() {
            if ch.is_ascii() {
                out.write_all(&[ch as u8])?;
            } else {
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    write!(out, "\\u{unit:04x}")?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aletheia_core::identify::catalog::{Origin, load};
    use serde_json::{Value, json};
    use std::{
        fs,
        sync::atomic::{AtomicUsize, Ordering},
    };

    const CODE: u32 = 0x2000_0020;
    const COMDAT: u32 = 0x1000;
    static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

    pub struct Scratch(PathBuf);

    impl Scratch {
        pub fn new() -> Self {
            loop {
                let suffix = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
                let root = std::env::temp_dir().join(format!(
                    "aletheia-sigtool-test-{}-{suffix}",
                    std::process::id()
                ));
                match fs::create_dir(&root) {
                    Ok(()) => return Self(root),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => panic!("cannot create {}: {error}", root.display()),
                }
            }
        }

        pub fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            for entry in fs::read_dir(&self.0).unwrap().flatten() {
                let _ = fs::remove_file(entry.path());
            }
            let _ = fs::remove_dir(&self.0);
        }
    }

    fn masked(machine: Option<u16>) -> Format {
        Format::Masked(MaskedOptions {
            id: "fixture".into(),
            component: "fixture".into(),
            version: "1".into(),
            license: "fixture".into(),
            kind: "library".into(),
            machine,
            toolchain: Toolchain {
                compiler: "fixture".into(),
                build: 0,
                flags: vec![],
            },
            recipe: "fixture".into(),
            generator_sha256: "00".repeat(32),
        })
    }

    #[test]
    fn aliases_and_sources_are_deterministic_and_loadable() {
        let dir = Scratch::new();
        let code: Vec<_> = (0..48).collect();
        let alpha = coff::fixture(
            coff::AMD64,
            CODE | COMDAT,
            &code,
            &[("alpha", 0)],
            &[(3, 2, 4)],
        );
        let mut changed = code.clone();
        changed[3..7].fill(0xff);
        let beta = coff::fixture(
            coff::AMD64,
            CODE | COMDAT,
            &changed,
            &[("beta", 0)],
            &[(3, 2, 4)],
        );
        let mut short_import = [0; 24];
        short_import[..4].copy_from_slice(&[0, 0, 0xff, 0xff]);
        short_import[6..8].copy_from_slice(&coff::AMD64.to_le_bytes());
        short_import[12..16].copy_from_slice(&4u32.to_le_bytes());
        short_import[20..].copy_from_slice(b"n\0d\0");
        let mut archive = archive::MAGIC.to_vec();
        archive.extend(archive::fixture_member("import.obj/", &short_import));
        let payload_start = archive.len() + 60;
        archive.extend(archive::fixture_member("beta.obj/", &beta));
        let a = dir.write("Alpha.obj", &alpha);
        let b = dir.write("beta.lib", &archive);
        let (encoded, stats) = generate(&[b.clone(), a.clone()], &masked(None)).unwrap();
        assert_eq!(encoded, generate(&[a, b], &masked(None)).unwrap().0);
        assert_eq!(
            (
                stats.rows,
                stats.short_imports,
                stats.unsupported,
                stats.malformed
            ),
            (1, 1, 0, 0)
        );
        let catalog = load(&encoded, Origin::Local).unwrap();
        assert_eq!(catalog.machine, coff::AMD64);
        assert_eq!(catalog.archive(0).unwrap().name, "Alpha.obj");
        assert_eq!(
            catalog.signatures()[0].sources(),
            [(0, 60), (1, payload_start + 60)]
        );
        assert_eq!(catalog.signatures()[0].masked_bytes(), 4);
        let document: Value = serde_json::from_slice(&encoded).unwrap();
        let signature = &document["signatures"][0];
        assert_eq!(document["names"], json!(["alpha", "beta", "external"]));
        assert_eq!(signature["names"], json!([0, 1]));
        assert_eq!(signature["prefix"], 0);
        assert_eq!(signature["mask"], json!([[3, "rel32", 2, "code"]]));
        changed[3..7].fill(0);
        assert_eq!(signature["key"], digest(&changed[..32], 16));
        assert_eq!(signature["hash"], digest(&changed, 32));
    }

    #[test]
    fn selects_one_architecture_from_mixed_inputs() {
        let dir = Scratch::new();
        let code: Vec<_> = (0..32).collect();
        let paths = [("x64.obj", coff::AMD64), ("x86.obj", coff::I386)].map(|(name, machine)| {
            dir.write(
                name,
                &coff::fixture(machine, CODE, &code, &[("body", 0)], &[]),
            )
        });
        assert!(matches!(
            generate(&paths, &masked(None)),
            Err(Error::MixedMachines)
        ));
        let (encoded, stats) = generate(&paths, &masked(Some(coff::I386))).unwrap();
        assert_eq!(stats.unsupported, 1);
        assert_eq!(load(&encoded, Origin::Local).unwrap().machine, coff::I386);
    }

    #[test]
    fn legacy_json_escapes_unicode_and_uses_python_tuple_order() {
        let dir = Scratch::new();
        let code: Vec<_> = (0..32).collect();
        let object = coff::fixture(
            coff::AMD64,
            CODE | COMDAT,
            &code,
            &[("z", 0), ("a", 0)],
            &[],
        );
        let path = dir.write("É.obj", &object);
        let format = Format::Legacy {
            toolset: "🚀".into(),
            sdk: "1".into(),
        };
        let (encoded, stats) = generate(&[path], &format).unwrap();
        let key = digest(&code, 16);
        let hash = digest(&code, 64);
        let archive_hash = digest(&object, 64);
        let expected = format!(
            "{{\"schema\":1,\"machine\":34404,\"toolset\":\"\\ud83d\\ude80\",\"sdk\":\"1\",\"libraries\":[{{\"name\":\"\\u00c9.obj\",\"sha256\":\"{archive_hash}\"}}],\"records\":[[\"{key}\",32,\"{hash}\",\"a\",0,60],[\"{key}\",32,\"{hash}\",\"z\",0,60]]}}\n"
        );
        assert_eq!(encoded, expected.as_bytes());
        assert_eq!(stats.rows, 2);
    }

    #[cfg(all(target_os = "windows", target_env = "msvc"))]
    #[test]
    #[ignore = "requires MSVC 14.44.35207 archives and SDK 10.0.26100.0"]
    fn pinned_msvc_archives_reproduce_the_bundled_v1_catalog() {
        const TOOLSET: &str = "14.44.35207";
        const SDK: &str = "10.0.26100.0";
        const BUNDLED: &[u8] = include_bytes!("../../../data/msvc-library-fingerprints.json");
        let vc =
            PathBuf::from(r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC")
                .join(TOOLSET)
                .join("lib/x64");
        let ucrt = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\Lib")
            .join(SDK)
            .join("ucrt/x64/libucrt.lib");
        let candidates = [
            vc.join("libcmt.lib"),
            vc.join("libcpmt.lib"),
            vc.join("libvcruntime.lib"),
            ucrt,
        ];
        let mut paths = Vec::new();
        for path in candidates {
            let description = format!("pinned input {}", path.display());
            let Some(path) =
                crate::corpus::require_found(&description, path.is_file().then_some(path))
            else {
                return;
            };
            paths.push(path);
        }
        let format = Format::Legacy {
            toolset: TOOLSET.into(),
            sdk: SDK.into(),
        };
        let (actual, stats) = generate(&paths, &format).unwrap();
        assert_eq!(stats.rows, 825);
        assert_eq!(actual.len(), BUNDLED.len());
        assert!(
            actual == BUNDLED,
            "generated {} instead of {}",
            digest(&actual, 64),
            digest(BUNDLED, 64)
        );
        eprintln!(
            "{} bytes, {} records, SHA-256 {}",
            actual.len(),
            stats.rows,
            digest(&actual, 64)
        );
    }
}
