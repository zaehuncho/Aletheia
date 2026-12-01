//! Locate panic source records using on-disk PE base relocation evidence.

use super::{Cancellation, Cancelled, Image, Relocation, Span};
use crate::pe::u32_le;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_SCANNED: usize = 65_536;
const MAX_REPORTED: usize = 8_192;
const MAX_PATH_BYTES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustPanics {
    pub locations: Vec<RustPanicLocation>,
    pub rustc_commits: Vec<RustcSources>,
    pub registry_crates: Vec<RustRegistrySources>,
    pub local_paths: Vec<String>,
    pub scanned_relocations: usize,
    pub omitted_locations: usize,
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustPanicLocation {
    pub path: String,
    pub line: u32,
    pub column: u32,
    pub record: Span,
    pub path_span: Span,
    pub relocation: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustcSources {
    pub commit: String,
    pub crates: Vec<String>,
    /// Indices into the report's locations array.
    pub locations: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RustRegistrySources {
    pub name: String,
    pub version: String,
    /// Indices into the report's locations array.
    pub locations: Vec<usize>,
}

#[derive(Clone, Copy)]
struct Candidate<'a> {
    path: &'a str,
    line: u32,
    column: u32,
    record: Span,
    path_span: Span,
    relocation: Span,
}

pub(super) fn read(
    image: &Image<'_>,
    relocations: &[Relocation],
    relocation_scan_capped: bool,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<RustPanics>, Cancelled> {
    let width = image.pointer_size;
    let relocation_type = match (image.pe.machine, width) {
        (0x14c, 4) => 3,
        (0x8664 | 0xaa64, 8) => 10,
        _ => return Ok(None),
    };
    let scanned_relocations = relocations.len().min(MAX_SCANNED);
    let mut pointers = BTreeMap::new();
    for relocation in &relocations[..scanned_relocations] {
        cancel.check()?;
        if relocation.type_id == relocation_type
            && relocation.target.is_some_and(|target| target.size == width)
            && relocation.target_rva.is_multiple_of(width as u32)
        {
            pointers
                .entry(relocation.target_rva)
                .and_modify(|unique| *unique = None)
                .or_insert(Some(relocation.source));
        }
    }

    let mut candidates = Vec::new();
    let mut section_orders = BTreeMap::<usize, [bool; 2]>::new();
    for (&rva, &relocation) in &pointers {
        cancel.check()?;
        let Some(relocation) = relocation else {
            continue;
        };
        let Some(section) = read_only_section(image, rva) else {
            continue;
        };
        let Some((pointer_and_length, _)) = image.read(rva, width * 2) else {
            continue;
        };
        let Some(path_rva) = image.va_to_rva(image.pointer(pointer_and_length, 0)) else {
            continue;
        };
        let length = image.pointer(pointer_and_length, width);
        if !(4..=MAX_PATH_BYTES as u64).contains(&length)
            || read_only_section(image, path_rva).is_none()
        {
            continue;
        }
        let Some((bytes, path_span)) = image.read(path_rva, length as usize) else {
            continue;
        };
        let Ok(path) = std::str::from_utf8(bytes) else {
            continue;
        };
        if !valid_path(path) {
            continue;
        }
        let layouts = [false, true].map(|line_first| {
            let (start, fields) = if line_first {
                let start = rva.checked_sub(8)?;
                (start, 0)
            } else {
                (rva, width * 2)
            };
            let size = width * 2 + 8;
            let end = u64::from(start) + size as u64;
            if read_only_section(image, start) != Some(section)
                || pointers
                    .range(start..)
                    .take_while(|&(&other, _)| u64::from(other) < end)
                    .any(|(&other, _)| other != rva)
            {
                return None;
            }
            let (bytes, record) = image.read(start, size)?;
            let line = u32_le(bytes, fields);
            let column = u32_le(bytes, fields + 4);
            (line != 0 && column != 0).then_some(Candidate {
                path,
                line,
                column,
                record,
                path_span,
                relocation,
            })
        });
        match layouts {
            [None, None] => continue,
            [Some(_), None] => section_orders.entry(section).or_default()[0] = true,
            [None, Some(_)] => section_orders.entry(section).or_default()[1] = true,
            _ => {}
        }
        candidates.push((section, layouts));
    }

    let mut report = RustPanics {
        locations: Vec::new(),
        rustc_commits: Vec::new(),
        registry_crates: Vec::new(),
        local_paths: Vec::new(),
        scanned_relocations,
        omitted_locations: 0,
        partial: relocation_scan_capped || relocations.len() > scanned_relocations,
    };
    let mut commits = BTreeMap::<String, (BTreeSet<String>, Vec<usize>)>::new();
    let mut registry = BTreeMap::<(&str, &str), Vec<usize>>::new();
    let mut local = BTreeSet::new();
    for (section, layouts) in candidates {
        cancel.check()?;
        let candidate = match layouts {
            [Some(candidate), None] | [None, Some(candidate)] => Some(candidate),
            [Some(after), Some(before)] => match section_orders.get(&section) {
                Some([true, false]) => Some(after),
                Some([false, true]) => Some(before),
                _ => None,
            },
            [None, None] => None,
        };
        let Some(candidate) = candidate else {
            report.omitted_locations += 1;
            continue;
        };
        let index = report.locations.len();
        if index == MAX_REPORTED {
            report.omitted_locations += 1;
            report.partial = true;
            continue;
        }
        match classify(candidate.path) {
            Source::Rustc { commit, name } => {
                let (names, indices) = commits.entry(commit.to_ascii_lowercase()).or_default();
                names.insert(name.to_owned());
                indices.push(index);
            }
            Source::Registry { name, version } => {
                registry.entry((name, version)).or_default().push(index)
            }
            Source::Local => {
                local.insert(candidate.path);
            }
        }
        report.locations.push(RustPanicLocation {
            path: candidate.path.into(),
            line: candidate.line,
            column: candidate.column,
            record: candidate.record,
            path_span: candidate.path_span,
            relocation: candidate.relocation,
        });
    }
    if report.partial {
        warnings.push("Rust panic location scan is partial because a relocation or report budget was reached.".into());
    }
    if report.locations.is_empty() && report.omitted_locations == 0 && !report.partial {
        return Ok(None);
    }
    report.rustc_commits = commits
        .into_iter()
        .map(|(commit, (crates, locations))| RustcSources {
            commit,
            crates: crates.into_iter().collect(),
            locations,
        })
        .collect();
    report.registry_crates = registry
        .into_iter()
        .map(|((name, version), locations)| RustRegistrySources {
            name: name.into(),
            version: version.into(),
            locations,
        })
        .collect();
    report.local_paths = local.into_iter().map(str::to_owned).collect();
    Ok(Some(report))
}

fn read_only_section(image: &Image<'_>, rva: u32) -> Option<usize> {
    let mut matches = image
        .pe
        .sections
        .iter()
        .enumerate()
        .filter(|(_, section)| section.contains_rva(rva));
    let (index, section) = matches.next()?;
    (matches.next().is_none() && section.readable && !section.writable && !section.executable)
        .then_some(index)
}

fn valid_path(path: &str) -> bool {
    path.rsplit(['/', '\\'])
        .next()
        .is_some_and(|name| name.len() > 3 && name.ends_with(".rs"))
        && !path.chars().any(char::is_control)
}

enum Source<'a> {
    Rustc { commit: &'a str, name: &'a str },
    Registry { name: &'a str, version: &'a str },
    Local,
}

fn classify(path: &str) -> Source<'_> {
    let mut parts = path.split(['/', '\\']).filter(|part| !part.is_empty());
    if let Some("rustc") = parts.clone().next()
        && let (_, Some(commit), Some("library"), Some(name), Some(_)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        && commit.len() == 40
        && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        && crate_name(name)
    {
        return Source::Rustc { commit, name };
    }
    let mut parts = path.split(['/', '\\']).skip_while(|part| *part != ".cargo");
    if let (Some(_), Some("registry"), Some("src"), Some(index), Some(package), Some(_)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) && index.rsplit_once('-').is_some_and(|(host, hash)| {
        !host.is_empty() && hash.len() == 16 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) && let Some((major_prefix, _)) = package.split_once('.')
        && let Some((name, _)) = major_prefix.rsplit_once('-')
        && crate_name(name)
        && let version = &package[name.len() + 1..]
        && version_number(version)
    {
        return Source::Registry { name, version };
    }
    Source::Local
}

fn crate_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn version_number(version: &str) -> bool {
    let numeric = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
    };
    let ids = |value: &str, prerelease: bool| {
        value.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && (!prerelease || !part.bytes().all(|byte| byte.is_ascii_digit()) || numeric(part))
        })
    };
    let (version, build) = version
        .split_once('+')
        .map_or((version, None), |(main, build)| (main, Some(build)));
    let (core, pre) = version
        .split_once('-')
        .map_or((version, None), |(core, pre)| (core, Some(pre)));
    let mut numbers = core.split('.');
    let (Some(major), Some(minor), Some(patch), None) = (
        numbers.next(),
        numbers.next(),
        numbers.next(),
        numbers.next(),
    ) else {
        return false;
    };
    [major, minor, patch].into_iter().all(numeric)
        && pre.is_none_or(|pre| ids(pre, true))
        && build.is_none_or(|build| ids(build, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::{metadata, parse_bytes};
    use crate::test_pe_builder::{BuiltPe, CODE, DATA, DIR_BASE_RELOCATION, PeBuilder, RDATA};

    const DIR64: u16 = 10 << 12;
    const HIGHLOW: u16 = 3 << 12;
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn fixture(
        wide: bool,
        path_bytes: &[u8],
        permissions: u32,
        slots: &[u16],
    ) -> (BuiltPe, u32, u32) {
        let mut pe = if wide {
            PeBuilder::pe32_plus()
        } else {
            PeBuilder::pe32()
        };
        let text = pe.section(".text", &[0xc3], CODE);
        pe.entry(text, 0);
        let locations = pe.section(".rdata", &[0; 0x200], RDATA);
        let location_rva = pe.section_rva(locations);
        let paths = pe.section(".paths", path_bytes, permissions);
        let path_rva = pe.section_rva(paths);
        let mut block = Vec::new();
        block.extend_from_slice(&location_rva.to_le_bytes());
        block.extend_from_slice(&((slots.len() as u32) * 2 + 8).to_le_bytes());
        for slot in slots {
            block.extend_from_slice(&slot.to_le_bytes());
        }
        let relocations = pe.section(".reloc", &block, RDATA);
        pe.directory(DIR_BASE_RELOCATION, relocations, 0, block.len() as u32);
        (pe.build(), location_rva, path_rva)
    }

    fn write_location(
        pe: &mut BuiltPe,
        pointer: u32,
        path: u32,
        length: usize,
        line: u32,
        column: u32,
        line_first: bool,
    ) {
        let width = pe.layout.format.pointer_size();
        let address = pe.layout.image_base + u64::from(path);
        pe.patch(pointer, &address.to_le_bytes()[..width]);
        pe.patch(
            pointer + width as u32,
            &(length as u64).to_le_bytes()[..width],
        );
        let position = if line_first {
            pointer - 8
        } else {
            pointer + 2 * width as u32
        };
        pe.patch(position, &line.to_le_bytes());
        pe.patch(position + 4, &column.to_le_bytes());
    }

    fn inspect(pe: &BuiltPe) -> metadata::Report {
        let info = parse_bytes(&pe.bytes);
        assert!(info.ok, "{:?}", info.error);
        metadata::inspect(&pe.bytes, &info, Cancellation::NEVER).unwrap()
    }

    #[test]
    fn groups_both_field_orders_with_provenance() {
        let rustc = format!("/rustc/{COMMIT}/library/core/src/panicking.rs");
        let registry = r"C:\build\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\my-crate-1.2.3-rc.1+prod\src\lib.rs";
        let local = "src/λ.rs";
        let mut paths = Vec::new();
        for path in [rustc.as_str(), registry, local] {
            paths.extend_from_slice(path.as_bytes());
        }
        let (mut pe, record, path) = fixture(
            true,
            &paths,
            RDATA,
            &[DIR64 | 0x70, DIR64 | 0x20, DIR64 | 0xb0],
        );
        write_location(&mut pe, record + 0x20, path, rustc.len(), 9, 2, false);
        write_location(
            &mut pe,
            record + 0x70,
            path + rustc.len() as u32,
            registry.len(),
            13,
            5,
            true,
        );
        let local_rva = path + (rustc.len() + registry.len()) as u32;
        write_location(&mut pe, record + 0xb0, local_rva, local.len(), 4, 1, false);
        let report = inspect(&pe);
        let rust = report.rust_panics.unwrap();
        assert!(!rust.partial);
        assert_eq!(rust.scanned_relocations, 3);
        assert_eq!(rust.locations.len(), 3);
        assert_eq!(rust.locations[0].record.rva, Some(record + 0x20));
        assert_eq!(rust.locations[1].record.rva, Some(record + 0x68));
        assert_eq!(rust.locations[1].line, 13);
        assert_eq!(rust.locations[1].column, 5);
        assert_eq!(rust.locations[1].relocation, report.relocations[0].source);
        assert_eq!(rust.locations[2].path_span.rva, Some(local_rva));
        assert_eq!(rust.locations[2].path_span.size, local.len());
        assert_eq!(
            rust.rustc_commits,
            [RustcSources {
                commit: COMMIT.into(),
                crates: vec!["core".into()],
                locations: vec![0],
            }]
        );
        assert_eq!(
            rust.registry_crates,
            [RustRegistrySources {
                name: "my-crate".into(),
                version: "1.2.3-rc.1+prod".into(),
                locations: vec![1],
            }]
        );
        assert_eq!(rust.local_paths, [local]);
    }

    #[test]
    fn reads_x86_highlow_and_refuses_invalid_records() {
        let (mut pe, record, path) = fixture(false, b"main.rs", RDATA, &[HIGHLOW | 0x20]);
        write_location(&mut pe, record + 0x20, path, 7, 10, 3, false);
        let rust = inspect(&pe).rust_panics.unwrap();
        assert_eq!(rust.locations[0].record.size, 16);
        assert_eq!(rust.local_paths, ["main.rs"]);

        for (data, permissions, length, line, duplicate) in [
            (&b"bad\xff.rs"[..], RDATA, 7, 10, false),
            (&b"file.txt"[..], RDATA, 8, 10, false),
            (&b"main.rs"[..], RDATA, MAX_PATH_BYTES + 1, 10, false),
            (&b"main.rs"[..], CODE, 7, 10, false),
            (&b"main.rs"[..], DATA, 7, 10, false),
            (&b"main.rs"[..], RDATA, 7, 0, false),
            (&b"main.rs"[..], RDATA, 7, 10, true),
        ] {
            let slot = DIR64 | 0x20;
            let slots = [slot, slot];
            let (mut pe, record, path) = fixture(
                true,
                data,
                permissions,
                &slots[..1 + usize::from(duplicate)],
            );
            write_location(&mut pe, record + 0x20, path, length, line, 3, false);
            assert!(
                inspect(&pe).rust_panics.is_none(),
                "{data:?}, {permissions:#x}, {length}, {line}, {duplicate}"
            );
        }
    }

    #[test]
    fn capped_relocation_walk_preserves_locations_and_warns() {
        let mut slots = vec![0; 8_194];
        slots[0] = DIR64 | 0x20;
        slots[8_193] = DIR64 | 0x80;
        let (mut pe, record, path) = fixture(true, b"main.rs", RDATA, &slots);
        write_location(&mut pe, record + 0x20, path, 7, 8, 3, false);
        write_location(&mut pe, record + 0x80, path, 7, 9, 2, false);
        let report = inspect(&pe);
        let rust = report.rust_panics.unwrap();
        assert!(rust.partial);
        assert_eq!(rust.locations.len(), 1);
        assert_eq!(rust.locations[0].line, 8);
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.starts_with("Rust panic location scan is partial"))
        );
    }

    #[test]
    fn adjacent_records_use_a_unique_field_order_witness() {
        let (mut pe, record, path) =
            fixture(true, b"main.rs", RDATA, &[DIR64 | 0x20, DIR64 | 0x38]);
        write_location(&mut pe, record + 0x20, path, 7, 8, 3, false);
        write_location(&mut pe, record + 0x38, path, 7, 9, 2, false);
        let rust = inspect(&pe).rust_panics.unwrap();
        assert_eq!(
            rust.locations
                .iter()
                .map(|site| site.line)
                .collect::<Vec<_>>(),
            [8, 9]
        );
    }
}
