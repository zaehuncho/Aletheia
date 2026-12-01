//! A strict reader for the MSVC linker's `/MAP` file (corpus WP5): the
//! preferred load address, every line of the section group table (`Start
//! Length Name Class`: one per contribution group such as `.data` or
//! `.bss`, with its `section:offset` start and length), and every symbol
//! line of the "Publics by Value" and "Static symbols" tables, with its
//! `section:offset` address, name, `Rva+Base` value, function flag, and
//! `Lib:Object` origin.
//!
//! The `Lib:Object` column is what separates corpus objects (`memchr.obj`)
//! from C runtime import thunks (`vcruntime:VCRUNTIME140.dll`,
//! `ucrt:api-ms-win-crt-string-l1-1-0.dll`) and linker-made symbols
//! (`<absolute>`, `<linker-defined>`, `<program>.exp`).
//!
//! A line inside a symbol table that does not have that shape is an error,
//! not skipped, so a format change cannot silently drop identities. The
//! input is bounded ([`MAX_MAP_BYTES`], [`MAX_MAP_SYMBOLS`],
//! [`MAX_MAP_LINE_BYTES`]).

use thiserror::Error;

/// Largest MAP file accepted, in bytes.
pub const MAX_MAP_BYTES: usize = 16 * 1024 * 1024;
/// Most symbol lines read.
pub const MAX_MAP_SYMBOLS: usize = 262_144;
/// Longest line read, in bytes.
pub const MAX_MAP_LINE_BYTES: usize = 4096;

/// Why a MAP file was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum MapError {
    #[error("MAP larger than {MAX_MAP_BYTES} bytes")]
    TooLarge,
    #[error("MAP is not UTF-8")]
    NotText,
    #[error("line {line}: longer than {MAX_MAP_LINE_BYTES} bytes")]
    LongLine { line: usize },
    #[error("no \"Preferred load address is\" line")]
    NoBase,
    #[error("line {line}: bad preferred load address")]
    BadBase { line: usize },
    #[error("no \"Publics by Value\" table")]
    NoPublics,
    #[error("line {line}: symbol line has an unexpected shape: {reason}")]
    BadSymbol { line: usize, reason: &'static str },
    #[error("more than {MAX_MAP_SYMBOLS} symbols")]
    TooMany,
}

impl MapError {
    /// A stable code naming the variant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::NotText => "not_text",
            Self::LongLine { .. } => "long_line",
            Self::NoBase => "no_base",
            Self::BadBase { .. } => "bad_base",
            Self::NoPublics => "no_publics",
            Self::BadSymbol { .. } => "bad_symbol",
            Self::TooMany => "too_many",
        }
    }
}

/// Where a MAP symbol came from, decided from its `Lib:Object` column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// A plain object file (`memchr.obj`): one of the program's objects or
    /// another object given to the linker.
    Object(String),
    /// A member of a library (`vcruntime:VCRUNTIME140.dll`): `lib` is the
    /// library stem, `member` the member (for import libraries, the DLL).
    Library { lib: String, member: String },
    /// A linker-made symbol (`<absolute>`, `<linker-defined>`, or the
    /// export file `<stem>.exp`).
    Linker(String),
}

/// One symbol line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSymbol {
    /// 1-based section index (0 for absolute symbols).
    pub section: u16,
    pub offset: u32,
    pub name: String,
    /// The `Rva+Base` column.
    pub address: u64,
    /// The `f` flag: the symbol is a function.
    pub function: bool,
    /// From the "Static symbols" table rather than "Publics by Value".
    pub is_static: bool,
    pub origin: Origin,
}

/// One line of the section group table: a named group of contributions
/// (`.text$mn`, `.rdata`, `.data`, `.bss`) inside one PE section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapGroup {
    /// 1-based section index.
    pub section: u16,
    pub offset: u32,
    pub length: u32,
    pub name: String,
    /// `CODE` or `DATA`.
    pub class: String,
}

/// A parsed MAP file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapFile {
    pub preferred_base: u64,
    /// The section group table, in file order.
    pub groups: Vec<MapGroup>,
    pub symbols: Vec<MapSymbol>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Table {
    None,
    Groups,
    Publics,
    Statics,
}

impl MapFile {
    /// Parses MAP bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, MapError> {
        if bytes.len() > MAX_MAP_BYTES {
            return Err(MapError::TooLarge);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| MapError::NotText)?;
        let mut base = None;
        let mut table = Table::None;
        let mut saw_publics = false;
        let mut groups = Vec::new();
        let mut symbols = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index + 1;
            if raw.len() > MAX_MAP_LINE_BYTES {
                return Err(MapError::LongLine { line });
            }
            let trimmed = raw.trim();
            if let Some(rest) = trimmed.strip_prefix("Preferred load address is ") {
                let value = u64::from_str_radix(rest.trim(), 16)
                    .ok()
                    .filter(|_| rest.trim().len() == 16)
                    .ok_or(MapError::BadBase { line })?;
                base = Some(value);
                continue;
            }
            if trimmed
                .split_whitespace()
                .eq(["Start", "Length", "Name", "Class"])
            {
                table = Table::Groups;
                continue;
            }
            if trimmed.starts_with("Address") && trimmed.contains("Publics by Value") {
                table = Table::Publics;
                saw_publics = true;
                continue;
            }
            if trimmed == "Static symbols" {
                table = Table::Statics;
                continue;
            }
            if trimmed.starts_with("entry point at") {
                table = Table::None;
                continue;
            }
            if trimmed.is_empty() && table == Table::Groups {
                // The group table ends at its first blank line.
                table = Table::None;
                continue;
            }
            if trimmed.is_empty() || table == Table::None {
                continue;
            }
            if symbols.len() + groups.len() >= MAX_MAP_SYMBOLS {
                return Err(MapError::TooMany);
            }
            if table == Table::Groups {
                groups.push(parse_group(trimmed, line)?);
                continue;
            }
            symbols.push(parse_symbol(trimmed, line, table == Table::Statics)?);
        }
        if !saw_publics {
            return Err(MapError::NoPublics);
        }
        Ok(Self {
            preferred_base: base.ok_or(MapError::NoBase)?,
            groups,
            symbols,
        })
    }

    /// The group of section `section` whose range holds `offset`.
    pub fn group_at(&self, section: u16, offset: u32) -> Option<&MapGroup> {
        self.groups.iter().find(|group| {
            group.section == section
                && offset >= group.offset
                && u64::from(offset) < u64::from(group.offset) + u64::from(group.length)
        })
    }

    /// Every symbol named `name` in the "Publics by Value" table.
    pub fn publics<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a MapSymbol> + 'a {
        self.symbols
            .iter()
            .filter(move |symbol| !symbol.is_static && symbol.name == name)
    }
}

fn parse_group(line_text: &str, line: usize) -> Result<MapGroup, MapError> {
    let bad = |reason| MapError::BadSymbol { line, reason };
    let tokens: Vec<&str> = line_text.split_whitespace().take(5).collect();
    if tokens.len() != 4 {
        return Err(bad("expected start, length, name, and class"));
    }
    let (section, offset) = parse_address(tokens[0]).ok_or(bad("group start"))?;
    let length = tokens[1]
        .strip_suffix('H')
        .filter(|digits| digits.len() == 8)
        .and_then(|digits| u32::from_str_radix(digits, 16).ok())
        .ok_or(bad("group length"))?;
    if !matches!(tokens[3], "CODE" | "DATA") {
        return Err(bad("group class"));
    }
    Ok(MapGroup {
        section,
        offset,
        length,
        name: tokens[2].to_owned(),
        class: tokens[3].to_owned(),
    })
}

/// A `ssss:oooooooo` address.
fn parse_address(text: &str) -> Option<(u16, u32)> {
    let (section, offset) = text.split_once(':')?;
    if section.len() != 4 || offset.len() != 8 {
        return None;
    }
    Some((
        u16::from_str_radix(section, 16).ok()?,
        u32::from_str_radix(offset, 16).ok()?,
    ))
}

fn parse_symbol(line_text: &str, line: usize, is_static: bool) -> Result<MapSymbol, MapError> {
    let bad = |reason| MapError::BadSymbol { line, reason };
    let tokens: Vec<&str> = line_text.split_whitespace().take(8).collect();
    if tokens.len() < 4 || tokens.len() > 6 {
        return Err(bad(
            "expected address, name, Rva+Base, flags, and Lib:Object",
        ));
    }
    let (section, offset) = tokens[0].split_once(':').ok_or(bad("address"))?;
    if section.len() != 4 || offset.len() != 8 {
        return Err(bad("address"));
    }
    let section = u16::from_str_radix(section, 16).map_err(|_| bad("address section"))?;
    let offset = u32::from_str_radix(offset, 16).map_err(|_| bad("address offset"))?;
    let name = tokens[1].to_owned();
    if tokens[2].len() != 16 {
        return Err(bad("Rva+Base"));
    }
    let address = u64::from_str_radix(tokens[2], 16).map_err(|_| bad("Rva+Base"))?;
    let flags = &tokens[3..tokens.len() - 1];
    let mut function = false;
    for flag in flags {
        match *flag {
            "f" => function = true,
            "i" => {}
            _ => return Err(bad("flag")),
        }
    }
    let origin = origin(tokens[tokens.len() - 1]);
    Ok(MapSymbol {
        section,
        offset,
        name,
        address,
        function,
        is_static,
        origin,
    })
}

fn origin(column: &str) -> Origin {
    if column.starts_with('<') || column.to_ascii_lowercase().ends_with(".exp") {
        return Origin::Linker(column.to_owned());
    }
    match column.split_once(':') {
        Some((lib, member)) => Origin::Library {
            lib: lib.to_owned(),
            member: member.to_owned(),
        },
        None => Origin::Object(column.to_owned()),
    }
}
