//! Syntactic IOC classification over decoded text.
//!
//! [`classify`] finds indicator values inside one string and returns each
//! with its byte range in that string and a normalized value. It reads no
//! sample bytes and knows nothing about where the text came from, so other
//! inventories (T20's pipes, registry keys, and device paths) reuse it
//! through [`classify_value`].
//!
//! The rules are syntactic. Nothing is resolved, looked up, or checked
//! against a TLD list:
//!
//! - Path-like values are found first, at a token boundary: named pipes
//!   (`\\.\pipe\`, `\\?\pipe\`, `\\host\pipe\`, `\Device\NamedPipe\`),
//!   registry keys (full and abbreviated hives, PowerShell `HKLM:\` drives,
//!   NT `\Registry\Machine` and `\Registry\User`, and keys relative to
//!   `SOFTWARE\` or `SYSTEM\`), mutex candidates (`Global\`, `Local\`,
//!   `Session\<n>\`, `\BaseNamedObjects\`, `\Sessions\<n>\BaseNamedObjects\`),
//!   and file paths (drive, UNC, `\\.\` and `\\?\` device paths, the NT
//!   forms `\Device\`, `\??\`, `\DosDevices\`, `\GLOBAL??\`, `\SystemRoot\`,
//!   `%VARIABLE%\` paths, and Unix paths under a fixed set of roots). A file
//!   path ending in `.pdb` is a `pdb_path`. A Windows path may contain
//!   spaces; it ends at a control character, `"`, `<`, `>`, or `|`, at a
//!   space after a component with a one- to four-character extension, or at
//!   a space before `/` or `-` (a command-line switch). The words after its
//!   first space are also searched for URLs, domains, addresses, and email
//!   addresses (`HKCU\Run\A then 192.0.2.1`), except words that contain `\`
//!   or `/` without `://`.
//! - URLs are `scheme://authority...` with a scheme of up to 32 characters
//!   that starts with a letter and a non-empty host. A port must have one to
//!   five digits, so `h:/` is not a URL.
//! - In the remaining text, tokens of letters, digits, and `._@:%+-` are
//!   tried as an email address, an IPv6 address (parsed by `std`, written in
//!   RFC 5952 form), a dotted-quad IPv4 address (no leading zeros), a hex
//!   hash literal (32, 40, 64, or 128 digits, one letter case, with both a
//!   digit and a letter), and a domain name, in that order.
//! - A token that ends in a common file extension (`.dll`, `.exe`, `.sys`,
//!   `.pdb`, and the others in `FILE_EXTENSIONS`) is a file name, not a
//!   domain, unless a URL scheme precedes it. Some TLDs (`.zip`, `.mov`) are
//!   also extensions, so those stay domains. A bare file name is not an IOC.
//! - A domain needs two labels, an alphabetic or `xn--` TLD of at least two
//!   characters, and no mixed-case TLD (which rejects `System.Collections.Generic`).
//!
//! Values longer than [`MAX_VALUE_BYTES`] are skipped, and one text yields
//! at most [`MAX_MATCHES_PER_TEXT`] matches. Every loop is linear in the
//! text length; no rule backtracks over more than one value.

use super::IocKind;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

/// Longest value reported, in UTF-8 bytes.
pub const MAX_VALUE_BYTES: usize = 4096;
/// Most matches [`classify`] returns for one text.
pub const MAX_MATCHES_PER_TEXT: usize = 256;
const MAX_SCHEME_BYTES: usize = 32;

#[cfg(test)]
thread_local! {
    /// Bytes [`url_at`] has read on this thread, so tests can check that a
    /// text is read a bounded number of times.
    static URL_BYTES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn url_bytes_read(bytes: usize) {
    URL_BYTES_READ.with(|read| read.set(read.get() + bytes));
}

#[cfg(not(test))]
fn url_bytes_read(_bytes: usize) {}

/// File extensions that make a dotted token a file name rather than a domain.
/// None is a delegated TLD as of this writing (from memory; not checked
/// against the IANA list). `.zip`, `.mov`, and `.app` are TLDs and are absent.
const FILE_EXTENSIONS: &[&str] = &[
    "bat", "bin", "cmd", "cpl", "dat", "dll", "drv", "exe", "inf", "ini", "lnk", "log", "ocx",
    "pdb", "scr", "sys", "tmp", "txt", "vbs",
];

const UNIX_ROOTS: &[&str] = &[
    "bin", "dev", "etc", "home", "opt", "proc", "root", "sbin", "tmp", "usr", "var",
];

/// One value found in a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub kind: IocKind,
    /// Byte range of the value as written in the classified text. Port
    /// suffixes of addresses and domains lie outside it.
    pub range: Range<usize>,
    /// End of the text read as this value before trailing punctuation,
    /// unbalanced brackets, separators, and port suffixes were trimmed
    /// (at least `range.end`). A value whose extent reaches the end of a
    /// truncated text may continue past the cut.
    pub extent_end: usize,
    /// Normalized value: lowercase scheme, host, domain, and hash; RFC 5952
    /// IPv6; full hive names for registry keys; other kinds as written.
    pub value: String,
    /// The value is, or names a host in, a reserved or documentation range
    /// (see [`is_reserved`]).
    pub reserved: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Windows,
    Unix,
}

/// Find every indicator value in `text`, in text order.
pub fn classify(text: &str) -> Vec<Match> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut segment = 0;
    let mut index = 0;
    while index < bytes.len() && out.len() < MAX_MATCHES_PER_TEXT {
        if path_boundary(bytes, index)
            && let Some((kind, prefix, style)) = path_prefix(&bytes[index..])
        {
            let (end, value_end, complete) = path_end(text, index, index + prefix, kind, style);
            if value_end > index + prefix {
                tokens(text, segment..index, &mut out);
                if complete && let Some(found) = path_match(kind, index..value_end, end, text) {
                    let (range, extent_end) = (found.range.clone(), found.extent_end);
                    out.push(found);
                    path_tail(text, range, extent_end, &mut out);
                }
                index = end;
                segment = end;
                continue;
            }
        }
        index += 1;
    }
    if segment < bytes.len() {
        tokens(text, segment..bytes.len(), &mut out);
    }
    out.truncate(MAX_MATCHES_PER_TEXT);
    out
}

/// Classify `text` as a single value: `Some` only when one match covers the
/// whole text apart from surrounding whitespace.
pub fn classify_value(text: &str) -> Option<Match> {
    let trimmed = text.trim();
    let offset = text.len() - text.trim_start().len();
    let mut found = classify(trimmed);
    if found.len() != 1 || found[0].range != (0..trimmed.len()) {
        return None;
    }
    let mut only = found.pop()?;
    only.range = offset..offset + trimmed.len();
    only.extent_end = only.range.end;
    Some(only)
}

/// Whether a normalized value of a network kind is, or names a host in, a
/// reserved or documentation range: RFC 1918, 5737, 6598, 1122 (`0/8`,
/// loopback), 3927 (link-local), 2544 (`198.18/15`), and multicast and class
/// E for IPv4; RFC 3849, 4193, 4291 (loopback, unspecified, link-local,
/// multicast), and IPv4-mapped reserved addresses for IPv6; RFC 2606 names
/// (`.test`, `.example`, `.invalid`, `.localhost`, and `example.com`,
/// `example.net`, `example.org` with their subdomains). Other kinds are never
/// reserved.
pub fn is_reserved(kind: IocKind, value: &str) -> bool {
    match kind {
        IocKind::Ipv4 => value.parse().is_ok_and(reserved_ipv4),
        IocKind::Ipv6 => value.parse().is_ok_and(reserved_ipv6),
        IocKind::Domain => reserved_domain(value),
        IocKind::Email => value
            .rsplit_once('@')
            .is_some_and(|(_, domain)| reserved_domain(domain)),
        IocKind::Url => url_host(value).is_some_and(|host| reserved_host(&host)),
        _ => false,
    }
}

/// Display form that a viewer will not follow or resolve by accident:
/// `hxxp`/`hxxps`/`fxp` schemes (`[://]` for other schemes) and `[.]` in
/// hosts, domains, and IPv4; `[:]` in IPv6; `[@]` and `[.]` in email
/// addresses. Other kinds are not live and are returned unchanged.
pub fn defang(kind: IocKind, value: &str) -> String {
    match kind {
        IocKind::Domain | IocKind::Ipv4 => value.replace('.', "[.]"),
        IocKind::Ipv6 => value.replace(':', "[:]"),
        IocKind::Email => match value.rsplit_once('@') {
            Some((local, domain)) => format!("{local}[@]{}", domain.replace('.', "[.]")),
            None => value.to_owned(),
        },
        IocKind::Url => defang_url(value),
        _ => value.to_owned(),
    }
}

fn defang_url(value: &str) -> String {
    let Some((scheme, rest)) = value.split_once("://") else {
        return value.to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let separator = match scheme {
        "http" => "hxxp://",
        "https" => "hxxps://",
        "ftp" => "fxp://",
        _ => "",
    };
    let prefix = if separator.is_empty() {
        format!("{scheme}[://]")
    } else {
        separator.to_owned()
    };
    let host_start = authority.rfind('@').map_or(0, |at| at + 1);
    let (userinfo, host) = authority.split_at(host_start);
    format!("{prefix}{userinfo}{}{tail}", host.replace('.', "[.]"))
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'_' | b'-' | b'.' | b'\\' | b'/' | b'%' | b'$' | b'@' | b'?'
        )
}

/// A path-like value starts at the beginning of the text or after a byte
/// that cannot continue a name, so `x\Device\y` does not start at `\Device`.
fn path_boundary(bytes: &[u8], index: usize) -> bool {
    index == 0 || !is_name_byte(bytes[index - 1])
}

fn starts_with_ci(bytes: &[u8], prefix: &str) -> bool {
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Length of `\<digits>\` after a fixed prefix, if present.
fn digits_then_backslash(bytes: &[u8]) -> Option<usize> {
    let digits = bytes
        .iter()
        .take(10)
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    (digits > 0 && bytes.get(digits) == Some(&b'\\')).then_some(digits + 1)
}

fn unc_host(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take(256)
        .take_while(|&&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        .count()
}

const REGISTRY_HIVES: &[(&str, &str)] = &[
    ("HKEY_LOCAL_MACHINE", "HKEY_LOCAL_MACHINE"),
    ("HKEY_CURRENT_USER", "HKEY_CURRENT_USER"),
    ("HKEY_CLASSES_ROOT", "HKEY_CLASSES_ROOT"),
    ("HKEY_CURRENT_CONFIG", "HKEY_CURRENT_CONFIG"),
    ("HKEY_USERS", "HKEY_USERS"),
    ("HKLM", "HKEY_LOCAL_MACHINE"),
    ("HKCU", "HKEY_CURRENT_USER"),
    ("HKCR", "HKEY_CLASSES_ROOT"),
    ("HKCC", "HKEY_CURRENT_CONFIG"),
    ("HKU", "HKEY_USERS"),
    ("\\Registry\\Machine", "HKEY_LOCAL_MACHINE"),
    ("\\Registry\\User", "HKEY_USERS"),
];

/// The kind, prefix length, and path style of a path-like value at the
/// start of `bytes`.
fn path_prefix(bytes: &[u8]) -> Option<(IocKind, usize, Style)> {
    use IocKind::{FilePath, MutexCandidate, NamedPipe, RegistryKey};
    let windows = |kind, len| Some((kind, len, Style::Windows));
    let first = *bytes.first()?;
    if first == b'\\' {
        for prefix in ["\\\\.\\pipe\\", "\\\\?\\pipe\\", "\\Device\\NamedPipe\\"] {
            if starts_with_ci(bytes, prefix) {
                return windows(NamedPipe, prefix.len());
            }
        }
        if bytes.get(1) == Some(&b'\\') {
            let host = unc_host(&bytes[2..]);
            if host > 0 && bytes[2] != b'.' && starts_with_ci(&bytes[2 + host..], "\\pipe\\") {
                return windows(NamedPipe, 2 + host + "\\pipe\\".len());
            }
        }
        for (prefix, _) in REGISTRY_HIVES
            .iter()
            .filter(|(name, _)| name.starts_with('\\'))
        {
            if starts_with_ci(bytes, prefix) && bytes.get(prefix.len()) == Some(&b'\\') {
                return windows(RegistryKey, prefix.len() + 1);
            }
        }
        if starts_with_ci(bytes, "\\BaseNamedObjects\\") {
            return windows(MutexCandidate, "\\BaseNamedObjects\\".len());
        }
        if starts_with_ci(bytes, "\\Sessions\\") {
            let after = "\\Sessions\\".len();
            if let Some(digits) = digits_then_backslash(&bytes[after..])
                && starts_with_ci(&bytes[after + digits..], "BaseNamedObjects\\")
            {
                return windows(MutexCandidate, after + digits + "BaseNamedObjects\\".len());
            }
        }
        for prefix in [
            "\\Device\\",
            "\\??\\",
            "\\DosDevices\\",
            "\\GLOBAL??\\",
            "\\SystemRoot\\",
            "\\\\?\\",
            "\\\\.\\",
        ] {
            if starts_with_ci(bytes, prefix) {
                return windows(FilePath, prefix.len());
            }
        }
        if bytes.get(1) == Some(&b'\\') && unc_host(&bytes[2..]) > 0 && bytes[2] != b'.' {
            return windows(FilePath, 2);
        }
        return None;
    }
    if first == b'/' {
        let root_len = bytes[1..]
            .iter()
            .take(8)
            .take_while(|byte| byte.is_ascii_lowercase())
            .count();
        let root = std::str::from_utf8(&bytes[1..1 + root_len]).ok()?;
        return (UNIX_ROOTS.contains(&root) && bytes.get(1 + root_len) == Some(&b'/')).then_some((
            FilePath,
            root_len + 2,
            Style::Unix,
        ));
    }
    if first == b'%' {
        let name = bytes[1..]
            .iter()
            .take(64)
            .take_while(|&&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'(' | b')'))
            .count();
        return (name > 0
            && bytes.get(1 + name) == Some(&b'%')
            && matches!(bytes.get(2 + name), Some(b'\\' | b'/')))
        .then_some((FilePath, name + 3, Style::Windows));
    }
    if first.is_ascii_alphabetic() {
        if bytes.get(1) == Some(&b':') && matches!(bytes.get(2), Some(b'\\' | b'/')) {
            return windows(FilePath, 3);
        }
        for (prefix, _) in REGISTRY_HIVES
            .iter()
            .filter(|(name, _)| !name.starts_with('\\'))
        {
            if !starts_with_ci(bytes, prefix) {
                continue;
            }
            let rest = &bytes[prefix.len()..];
            if rest.first() == Some(&b'\\') {
                return windows(RegistryKey, prefix.len() + 1);
            }
            if prefix.len() <= 4 && rest.starts_with(b":\\") {
                return windows(RegistryKey, prefix.len() + 2);
            }
        }
        for prefix in ["SOFTWARE\\", "SYSTEM\\"] {
            if starts_with_ci(bytes, prefix) {
                return windows(RegistryKey, prefix.len());
            }
        }
        for prefix in ["Global\\", "Local\\"] {
            if starts_with_ci(bytes, prefix) {
                return windows(MutexCandidate, prefix.len());
            }
        }
        if starts_with_ci(bytes, "Session\\") {
            let after = "Session\\".len();
            if let Some(digits) = digits_then_backslash(&bytes[after..]) {
                return windows(MutexCandidate, after + digits);
            }
        }
    }
    None
}

fn has_extension(component: &str) -> bool {
    component.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && (1..=4).contains(&extension.len())
            && extension.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

/// Scan a path-like value from `start` (its prefix ends at `body`). Returns
/// where scanning stopped, where the trimmed value ends, and whether the
/// value fit in [`MAX_VALUE_BYTES`]. An oversized value is skipped whole.
fn path_end(
    text: &str,
    start: usize,
    body: usize,
    kind: IocKind,
    style: Style,
) -> (usize, usize, bool) {
    let mut end = body;
    let mut component = body;
    let mut complete = true;
    let mut characters = text[body..].char_indices().peekable();
    while let Some((offset, character)) = characters.next() {
        let position = body + offset;
        if character.is_control() || matches!(character, '"' | '<' | '>' | '|') {
            break;
        }
        if character.is_whitespace() {
            if style == Style::Unix {
                break;
            }
            // Look a few bytes ahead only, so runs of spaces stay linear.
            let next = text.as_bytes()[position..]
                .iter()
                .take(16)
                .find(|byte| !byte.is_ascii_whitespace())
                .copied()
                .unwrap_or(b' ');
            if matches!(next, b'/' | b'-')
                || (kind == IocKind::FilePath && has_extension(&text[component..position]))
            {
                break;
            }
        }
        if matches!(character, '\\' | '/') {
            component = position + 1;
        }
        end = position + character.len_utf8();
        if end - start > MAX_VALUE_BYTES {
            complete = false;
            // Skip the rest of the oversized value without classifying it.
            while let Some(&(_, next)) = characters.peek() {
                if next.is_control()
                    || next.is_whitespace()
                    || matches!(next, '"' | '<' | '>' | '|')
                {
                    break;
                }
                let (offset, next) = characters.next().expect("peeked");
                end = body + offset + next.len_utf8();
            }
            break;
        }
    }
    let trimmed = text[body..end]
        .trim_end_matches(|character: char| {
            character.is_whitespace() || matches!(character, '.' | ',' | ';' | '\'' | ':')
        })
        .len();
    let mut value_end = body + trimmed;
    if kind == IocKind::RegistryKey {
        value_end = body + text[body..value_end].trim_end_matches('\\').len();
    }
    (end.max(start + 1), value_end, complete)
}

/// `range` is the trimmed value; the scan read up to `extent_end`.
fn path_match(kind: IocKind, range: Range<usize>, extent_end: usize, text: &str) -> Option<Match> {
    let raw = &text[range.clone()];
    if raw.len() > MAX_VALUE_BYTES {
        return None;
    }
    let (kind, value) = match kind {
        IocKind::FilePath
            if raw.len() > 4 && raw.as_bytes()[raw.len() - 4..].eq_ignore_ascii_case(b".pdb") =>
        {
            (IocKind::PdbPath, raw.to_owned())
        }
        IocKind::RegistryKey => (kind, normalize_registry(raw)),
        _ => (kind, raw.to_owned()),
    };
    let extent_end = extent_end.max(range.end);
    Some(Match {
        kind,
        range,
        extent_end,
        value,
        reserved: false,
    })
}

/// Network values in the words after the first space of a path-like value.
/// A Windows path runs across spaces, so `HKCU\Run\A then 192.0.2.1` would
/// otherwise hide the address inside the key. A word holding `\` or `/`
/// (but no `://`) is part of the path and is skipped. Other words follow the
/// rules for bare tokens, so `C:\My Files\report final.json` also reports
/// `final.json` as a domain, as the bare string `final.json` would be. The
/// path value itself is unchanged; the network matches lie inside its range.
///
/// The words are read only up to the path's trimmed end, so every value in
/// the last word takes the path's `extent_end`. The text the path scan
/// trimmed (`x.` of `x.php`) follows that word, and so may a `\` past a cut,
/// which would make the whole word part of the path (`app.example.com,v2`
/// of `...,v2\bin` is skipped, but cut after `v2` it would not be).
fn path_tail(text: &str, range: Range<usize>, extent_end: usize, out: &mut Vec<Match>) {
    let bytes = text.as_bytes();
    let Some(space) = bytes[range.clone()]
        .iter()
        .position(u8::is_ascii_whitespace)
    else {
        return;
    };
    let mut found = Vec::new();
    let mut index = range.start + space;
    while index < range.end && out.len() < MAX_MATCHES_PER_TEXT {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        let start = index;
        while index < range.end && !bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let word = &bytes[start..index];
        if memchr::memmem::find(word, b"://").is_none()
            && word.iter().any(|&byte| matches!(byte, b'\\' | b'/'))
        {
            continue;
        }
        let last_word = index == range.end;
        found.clear();
        tokens(text, start..index, &mut found);
        for mut value in found.drain(..) {
            if last_word {
                value.extent_end = value.extent_end.max(extent_end);
            }
            let network = matches!(
                value.kind,
                IocKind::Url | IocKind::Domain | IocKind::Ipv4 | IocKind::Ipv6 | IocKind::Email
            );
            if network && out.len() < MAX_MATCHES_PER_TEXT {
                out.push(value);
            }
        }
    }
}

fn normalize_registry(raw: &str) -> String {
    for (prefix, hive) in REGISTRY_HIVES {
        let bytes = raw.as_bytes();
        if !starts_with_ci(bytes, prefix) {
            continue;
        }
        let rest = &raw[prefix.len()..];
        let rest = rest.strip_prefix(":\\").or_else(|| rest.strip_prefix('\\'));
        if let Some(rest) = rest {
            return format!("{hive}\\{rest}");
        }
    }
    raw.to_owned()
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'@' | b':' | b'%' | b'+' | b'-')
}

/// URLs first, then words, over one range with no path-like value.
fn tokens(text: &str, range: Range<usize>, out: &mut Vec<Match>) {
    let bytes = text.as_bytes();
    let mut cursor = range.start;
    let mut search = range.start;
    let mut open_from = usize::MAX;
    while search < range.end && out.len() < MAX_MATCHES_PER_TEXT {
        let Some(found) = memchr::memmem::find(&bytes[search..range.end], b"://") else {
            break;
        };
        let separator = search + found;
        match url_at(text, cursor, separator, range.end) {
            UrlScan::Url {
                start,
                claimed,
                found,
                open,
            } => {
                // An open URL may be refused past a cut, and then the word
                // that ends at its start would run on into it.
                let word_open_from = if open { start } else { usize::MAX };
                words(text, cursor..start, word_open_from, out);
                if let Some(found) = found
                    && out.len() < MAX_MATCHES_PER_TEXT
                {
                    out.push(found);
                }
                cursor = claimed;
                search = claimed;
            }
            UrlScan::NotUrl => search = separator + 3,
            UrlScan::Open { start } => {
                // The authority holds no `/`, so no later `://` follows it.
                open_from = start;
                break;
            }
        }
    }
    words(text, cursor..range.end, open_from, out);
}

/// What [`url_at`] found around one `://`. The URL is open when its
/// authority runs to the end of the text: a cut may have ended the authority
/// early, so past the cut the host check may reach the other answer
/// (`[2001:db8` is refused and `[2001:db8::1]` accepted; `2` is accepted and
/// `2001:db8::1:` refused). Every value whose bounds depend on that answer
/// then takes the end of the text as its extent.
enum UrlScan {
    /// A URL from `start`, claiming the text up to `claimed`, with its match
    /// (`None` when the URL is too long to report, or when its host fails
    /// the final check).
    Url {
        start: usize,
        claimed: usize,
        found: Option<Match>,
        open: bool,
    },
    /// No URL, whatever text follows.
    NotUrl,
    /// No URL in the text as read, but the URL that would start at `start`
    /// is open.
    Open { start: usize },
}

fn is_scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
}

fn is_url_byte(byte: u8) -> bool {
    byte.is_ascii_graphic()
        && !matches!(
            byte,
            b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}' | b'\''
        )
}

/// The URL around the `://` at `separator`, if any. Each call reads the text
/// up to the authority's end; only a call that claims the run reads past it,
/// so a run of separators is read a bounded number of times.
fn url_at(text: &str, lower: usize, separator: usize, upper: usize) -> UrlScan {
    let bytes = text.as_bytes();
    let mut start = separator;
    while start > lower
        && separator - start < MAX_SCHEME_BYTES + 1
        && is_scheme_byte(bytes[start - 1])
    {
        start -= 1;
    }
    if start > lower && is_scheme_byte(bytes[start - 1]) {
        return UrlScan::NotUrl;
    }
    while start < separator && !bytes[start].is_ascii_alphabetic() {
        start += 1;
    }
    if start == separator {
        return UrlScan::NotUrl;
    }
    // Check the host before scanning the rest, so a run of rejected `://`
    // separators is read once: an authority ends at the next `/`.
    let mut authority_end = separator + 3;
    while authority_end < upper
        && is_url_byte(bytes[authority_end])
        && !matches!(bytes[authority_end], b'/' | b'?' | b'#')
    {
        authority_end += 1;
    }
    url_bytes_read(authority_end - start);
    let mut authority = &text[separator + 3..authority_end];
    // Before a `/` or `#` the trimming below never reaches the authority, so
    // it is checked as written: the host accepted here is the host checked
    // after the scan. Otherwise trailing punctuation may be prose.
    if !(authority_end < upper && matches!(bytes[authority_end], b'/' | b'#')) {
        authority = authority.trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
        if !authority.contains('[') {
            authority = authority.trim_end_matches([']', '.', ',', ';', ':', '!', '?', ')']);
        }
    }
    // An authority that stops at the end of the text, rather than at a byte
    // that ends it, may continue past a cut.
    let open = authority_end == bytes.len();
    if parse_host(&authority[authority.rfind('@').map_or(0, |at| at + 1)..]).is_none() {
        return if open {
            UrlScan::Open { start }
        } else {
            UrlScan::NotUrl
        };
    }
    let mut end = authority_end;
    while end < upper && is_url_byte(bytes[end]) {
        end += 1;
    }
    let claimed = end;
    // The run, then four counting passes over the URL.
    url_bytes_read(end - authority_end + 4 * (end - start));
    // Trailing punctuation and unbalanced closing brackets belong to the prose.
    let count = |byte: u8| bytes[start..end].iter().filter(|&&b| b == byte).count();
    let (open_parens, mut close_parens) = (count(b'('), count(b')'));
    let (open_brackets, mut close_brackets) = (count(b'['), count(b']'));
    while let Some(&last) = bytes[separator + 3..end].last() {
        let trim = match last {
            b'.' | b',' | b';' | b':' | b'!' | b'?' => true,
            b')' => close_parens > open_parens,
            b']' => close_brackets > open_brackets,
            _ => false,
        };
        if !trim {
            break;
        }
        match last {
            b')' => close_parens -= 1,
            b']' => close_brackets -= 1,
            _ => {}
        }
        end -= 1;
    }
    url_bytes_read(claimed - end);
    let rest = &text[separator + 3..end];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_start = authority.rfind('@').map_or(0, |at| at + 1);
    let host_port = &authority[host_start..];
    // Reached only when the authority runs to `?` or to the end of the run
    // and trimming kept a byte the first check dropped (`h)?q`, `h:?q`). The
    // run is claimed without a match, so a later `://` in it is not scanned
    // again and the whole text stays linear.
    let Some(host) = parse_host(host_port) else {
        return UrlScan::Url {
            start,
            claimed,
            found: None,
            open,
        };
    };
    if end - start > MAX_VALUE_BYTES {
        return UrlScan::Url {
            start,
            claimed,
            found: None,
            open,
        };
    }
    let scheme = text[start..separator].to_ascii_lowercase();
    let value = format!(
        "{scheme}://{}{host}{}{}",
        &authority[..host_start],
        &host_port[host_port.len() - port_len(host_port)..],
        &rest[authority_end..]
    );
    let reserved = reserved_host(&host);
    UrlScan::Url {
        start,
        claimed,
        found: Some(Match {
            kind: IocKind::Url,
            range: start..end,
            extent_end: claimed,
            value,
            reserved,
        }),
        open,
    }
}

/// Bytes of a `:port` suffix on a URL authority's host.
fn port_len(host_port: &str) -> usize {
    match host_port.rfind(':') {
        Some(colon) if !host_port[colon..].contains(']') => host_port.len() - colon,
        _ => 0,
    }
}

/// Lowercase host of a URL authority's `host[:port]`, or `None` when it is
/// not a plausible host.
fn parse_host(host_port: &str) -> Option<String> {
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (inner, after) = bracketed.split_once(']')?;
        if !(after.is_empty() || valid_port(after.strip_prefix(':')?)) {
            return None;
        }
        let address: Ipv6Addr = inner.parse().ok()?;
        return Some(format!("[{address}]"));
    }
    let (host, port) = match host_port.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (host_port, None),
    };
    if port.is_some_and(|port| !valid_port(port)) || host.is_empty() || host.len() > 253 {
        return None;
    }
    if !host
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
        || host.starts_with('.')
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn valid_port(port: &str) -> bool {
    (1..=5).contains(&port.len())
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|port| port <= 65_535)
}

/// The host of a normalized URL value, as [`parse_host`] writes it.
fn url_host(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host_port = &authority[authority.rfind('@').map_or(0, |at| at + 1)..];
    parse_host(host_port)
}

fn reserved_host(host: &str) -> bool {
    if let Some(inner) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        return inner.parse().is_ok_and(reserved_ipv6);
    }
    if let Some(address) = parse_ipv4(host) {
        return reserved_ipv4(address);
    }
    reserved_domain(host)
}

/// The values of the words in `range`. A word that ends at or after
/// `open_from` meets an open URL ([`UrlScan`]) that may continue past a cut,
/// so its value takes the end of the text as its extent.
fn words(text: &str, range: Range<usize>, open_from: usize, out: &mut Vec<Match>) {
    let bytes = text.as_bytes();
    let mut index = range.start;
    while index < range.end && out.len() < MAX_MATCHES_PER_TEXT {
        if !is_token_byte(bytes[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < range.end && is_token_byte(bytes[index]) {
            index += 1;
        }
        if index - start <= MAX_VALUE_BYTES
            && let Some(mut found) = token(text, start, index)
        {
            if index >= open_from || separator_runs_to_end(bytes, index, range.end) {
                found.extent_end = bytes.len();
            }
            out.push(found);
        }
    }
}

/// Whether the token ending at `end` stops inside a `://` that the end of
/// the text cuts: the token ends with `:` and one or two `/` follow it up to
/// the end. `com.example.app:/` may be the start of a URL with a dotted
/// scheme (`com.example.app://open`), so the token's value reads into the
/// cut. A separator followed by anything has been read whole.
fn separator_runs_to_end(bytes: &[u8], end: usize, upper: usize) -> bool {
    upper == bytes.len()
        && end > 0
        && bytes[end - 1] == b':'
        && matches!(upper - end, 1 | 2)
        && bytes[end..upper].iter().all(|&byte| byte == b'/')
}

/// The value of the token `text[start..end]`; its extent is the whole token.
fn token(text: &str, start: usize, end: usize) -> Option<Match> {
    let raw = &text[start..end];
    if let Some(found) = ipv6_token(raw, start) {
        return Some(found);
    }
    let leading = raw.len() - raw.trim_start_matches(['.', ':', '-', '+', '@', '%']).len();
    let trimmed = raw[leading..].trim_end_matches(['.', ':', '-', '+', '@', '%', '_']);
    if trimmed.is_empty() {
        return None;
    }
    let start = start + leading;
    if trimmed.contains('@') {
        return email(trimmed, start, end);
    }
    let (body, has_port) = split_port(trimmed);
    if has_port.is_none() && trimmed.contains(':') {
        return None;
    }
    let range = start..start + body.len();
    if let Some(address) = parse_ipv4(body) {
        return Some(Match {
            kind: IocKind::Ipv4,
            range,
            extent_end: end,
            value: address.to_string(),
            reserved: reserved_ipv4(address),
        });
    }
    if has_port.is_none() && is_hash(body) {
        return Some(Match {
            kind: IocKind::HashLiteral,
            range,
            extent_end: end,
            value: body.to_ascii_lowercase(),
            reserved: false,
        });
    }
    let value = domain(body)?;
    let reserved = reserved_domain(&value);
    Some(Match {
        kind: IocKind::Domain,
        range,
        extent_end: end,
        value,
        reserved,
    })
}

/// `(body, Some(port))` for `body:port`, `(token, None)` without a colon.
fn split_port(token: &str) -> (&str, Option<&str>) {
    match token.rsplit_once(':') {
        Some((body, port)) if valid_port(port) && !body.contains(':') => (body, Some(port)),
        _ => (token, None),
    }
}

fn ipv6_token(raw: &str, start: usize) -> Option<Match> {
    let candidate = raw.trim_end_matches('.');
    let candidate = candidate
        .split_once('%')
        .map_or(candidate, |(address, _)| address);
    if candidate.bytes().filter(|&byte| byte == b':').count() < 2
        || !candidate.bytes().any(|byte| byte.is_ascii_digit())
        || !candidate
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.'))
    {
        return None;
    }
    let address: Ipv6Addr = candidate.parse().ok()?;
    Some(Match {
        kind: IocKind::Ipv6,
        range: start..start + candidate.len(),
        extent_end: start + raw.len(),
        value: address.to_string(),
        reserved: reserved_ipv6(address),
    })
}

fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = text.split('.');
    for octet in &mut octets {
        let part = parts.next()?;
        if !(1..=3).contains(&part.len())
            || !part.bytes().all(|byte| byte.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        *octet = part.parse().ok()?;
    }
    parts.next().is_none().then(|| Ipv4Addr::from(octets))
}

fn is_hash(text: &str) -> bool {
    matches!(text.len(), 32 | 40 | 64 | 128)
        && text.bytes().all(|byte| byte.is_ascii_hexdigit())
        && text.bytes().any(|byte| byte.is_ascii_digit())
        && text.bytes().any(|byte| byte.is_ascii_alphabetic())
        && !(text.bytes().any(|byte| byte.is_ascii_uppercase())
            && text.bytes().any(|byte| byte.is_ascii_lowercase()))
}

/// The lowercase domain, or `None` when `text` is not a domain name.
fn domain(text: &str) -> Option<String> {
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.len() > 253 {
        return None;
    }
    let mut labels = 0;
    for label in text.split('.') {
        labels += 1;
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
    }
    let tld = text.rsplit('.').next()?;
    let lower = tld.to_ascii_lowercase();
    let alphabetic = tld.len() >= 2 && tld.bytes().all(|byte| byte.is_ascii_alphabetic());
    let punycode = lower.starts_with("xn--") && tld.len() > 4;
    let mixed_case = tld.bytes().any(|byte| byte.is_ascii_uppercase())
        && tld.bytes().any(|byte| byte.is_ascii_lowercase());
    if labels < 2 || !(alphabetic || punycode) || mixed_case {
        return None;
    }
    if FILE_EXTENSIONS.contains(&lower.as_str()) {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

fn email(text: &str, start: usize, extent_end: usize) -> Option<Match> {
    let (local, domain_part) = text.split_once('@')?;
    if domain_part.contains('@')
        || !(1..=64).contains(&local.len())
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-')
        })
    {
        return None;
    }
    let domain = domain(domain_part)?;
    let reserved = reserved_domain(&domain);
    Some(Match {
        kind: IocKind::Email,
        range: start..start + text.len(),
        extent_end,
        value: format!("{local}@{domain}"),
        reserved,
    })
}

fn reserved_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    matches!(a, 0 | 10 | 127)
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}

fn reserved_ipv6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    address.is_unspecified()
        || address.is_loopback()
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xff00) == 0xff00
        || address.to_ipv4_mapped().is_some_and(reserved_ipv4)
}

fn reserved_domain(domain: &str) -> bool {
    let domain = domain.to_ascii_lowercase();
    let tld = domain.rsplit('.').next().unwrap_or_default();
    matches!(tld, "test" | "example" | "invalid" | "localhost")
        || ["example.com", "example.net", "example.org"]
            .iter()
            .any(|name| {
                domain == *name
                    || domain
                        .strip_suffix(name)
                        .is_some_and(|head| head.ends_with('.'))
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use IocKind::*;

    fn found(text: &str) -> Vec<(IocKind, String)> {
        classify(text)
            .into_iter()
            .map(|found| {
                // Every range must slice the original text at the raw value.
                assert!(text.get(found.range.clone()).is_some(), "{text:?}");
                (found.kind, found.value)
            })
            .collect()
    }

    #[test]
    fn classification_table() {
        let cases: &[(&str, &[(IocKind, &str)])] = &[
            // File names are not domains; TLDs that are also extensions stay domains.
            ("kernel32.dll", &[]),
            ("KERNEL32.DLL", &[]),
            ("ntoskrnl.exe", &[]),
            ("beep.sys", &[]),
            ("symbols.pdb", &[]),
            ("settings.ini", &[]),
            ("a.zip", &[(Domain, "a.zip")]),
            ("trailer.mov", &[(Domain, "trailer.mov")]),
            ("http://x.zip", &[(Url, "http://x.zip")]),
            (
                "https://cdn.example.com/kernel32.dll",
                &[(Url, "https://cdn.example.com/kernel32.dll")],
            ),
            // URLs.
            (
                "HTTP://Example.COM/Path?Q=1",
                &[(Url, "http://example.com/Path?Q=1")],
            ),
            (
                "see https://example.org/a.",
                &[(Url, "https://example.org/a")],
            ),
            ("(https://example.org/a)", &[(Url, "https://example.org/a")]),
            ("[http://example.org]", &[(Url, "http://example.org")]),
            ("(see http://[::1]).", &[(Url, "http://[::1]")]),
            (
                "https://en.example.org/wiki/A_(b)",
                &[(Url, "https://en.example.org/wiki/A_(b)")],
            ),
            (
                "ftp://user@files.example.net:2121/x",
                &[(Url, "ftp://user@files.example.net:2121/x")],
            ),
            (
                "http://[2001:DB8::1]:8080/",
                &[(Url, "http://[2001:db8::1]:8080/")],
            ),
            ("http://192.0.2.1/gate", &[(Url, "http://192.0.2.1/gate")]),
            ("ws://localhost:9000", &[(Url, "ws://localhost:9000")]),
            ("http://", &[]),
            ("http:///path", &[]),
            ("://example.com", &[(Domain, "example.com")]),
            (
                "url=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\"",
                &[(Url, "http://schemas.microsoft.com/SMI/2005/WindowsSettings")],
            ),
            // Domains.
            ("evil.example.com", &[(Domain, "evil.example.com")]),
            ("Mixed.Example.COM", &[(Domain, "mixed.example.com")]),
            ("host=c2.example.net:443", &[(Domain, "c2.example.net")]),
            (
                "xn--bcher-kva.example",
                &[(Domain, "xn--bcher-kva.example")],
            ),
            ("System.Collections.Generic", &[]),
            ("e.g.", &[]),
            ("version 1.2a", &[]),
            ("foo_bar.example.com", &[]),
            ("-bad-.example.com", &[]),
            ("localhost", &[]),
            // IPv4.
            ("192.0.2.44", &[(Ipv4, "192.0.2.44")]),
            ("connect 198.51.100.7:8443 now", &[(Ipv4, "198.51.100.7")]),
            ("8.8.8.8", &[(Ipv4, "8.8.8.8")]),
            ("256.1.1.1", &[]),
            ("010.1.1.1", &[]),
            ("1.2.3.4.5", &[]),
            ("10.0.19041.1", &[]),
            ("1.2.3", &[]),
            // IPv6, written in RFC 5952 form.
            (
                "2001:0db8:0000:0000:0000:0000:0000:0001",
                &[(Ipv6, "2001:db8::1")],
            ),
            ("2001:DB8:0:0:1:0:0:1", &[(Ipv6, "2001:db8::1:0:0:1")]),
            ("fe80::1%eth0", &[(Ipv6, "fe80::1")]),
            ("::1", &[(Ipv6, "::1")]),
            ("::ffff:192.0.2.1", &[(Ipv6, "::ffff:192.0.2.1")]),
            ("add::bad", &[]),
            ("12:34:56", &[]),
            ("std::string", &[]),
            // Email.
            ("ops@example.org", &[(Email, "ops@example.org")]),
            (
                "Mail: First.Last+tag@Example.NET.",
                &[(Email, "First.Last+tag@example.net")],
            ),
            ("?Method@Class@@QEAAXXZ", &[]),
            ("a..b@example.com", &[]),
            // Hash literals.
            (
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                &[(
                    HashLiteral,
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                )],
            ),
            (
                "D41D8CD98F00B204E9800998ECF8427E",
                &[(HashLiteral, "d41d8cd98f00b204e9800998ecf8427e")],
            ),
            (
                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                &[(HashLiteral, "da39a3ee5e6b4b0d3255bfef95601890afd80709")],
            ),
            ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &[]),
            ("d41d8cd98f00b204e9800998ecf8427", &[]),
            ("D41d8cd98f00b204e9800998ecf8427e", &[]),
            // Registry keys.
            (
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                &[(
                    RegistryKey,
                    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                )],
            ),
            (
                "HKCU\\Software\\Example\\",
                &[(RegistryKey, "HKEY_CURRENT_USER\\Software\\Example")],
            ),
            (
                "hklm\\System\\CurrentControlSet\\Services\\x",
                &[(
                    RegistryKey,
                    "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\x",
                )],
            ),
            (
                "HKLM:\\Software\\Example",
                &[(RegistryKey, "HKEY_LOCAL_MACHINE\\Software\\Example")],
            ),
            (
                "\\Registry\\Machine\\Software\\Example",
                &[(RegistryKey, "HKEY_LOCAL_MACHINE\\Software\\Example")],
            ),
            (
                "\\REGISTRY\\USER\\S-1-5-18\\Software",
                &[(RegistryKey, "HKEY_USERS\\S-1-5-18\\Software")],
            ),
            (
                "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                &[(
                    RegistryKey,
                    "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                )],
            ),
            (
                "reg add HKCU\\Software\\Run /v Updater",
                &[(RegistryKey, "HKEY_CURRENT_USER\\Software\\Run")],
            ),
            ("HKLM", &[]),
            // File paths, including NT forms.
            (
                "C:\\Windows\\System32\\cmd.exe",
                &[(FilePath, "C:\\Windows\\System32\\cmd.exe")],
            ),
            ("c:/temp/x.bin", &[(FilePath, "c:/temp/x.bin")]),
            (
                "C:\\Program Files\\Example\\app.exe /S",
                &[(FilePath, "C:\\Program Files\\Example\\app.exe")],
            ),
            (
                "C:\\Windows\\cmd.exe -c 192.0.2.1",
                &[(FilePath, "C:\\Windows\\cmd.exe"), (Ipv4, "192.0.2.1")],
            ),
            ("\"C:\\a b\\c.dll\",Entry", &[(FilePath, "C:\\a b\\c.dll")]),
            (
                "\\Device\\HarddiskVolume2\\Windows\\Temp\\stage.bin",
                &[(
                    FilePath,
                    "\\Device\\HarddiskVolume2\\Windows\\Temp\\stage.bin",
                )],
            ),
            (
                "\\Device\\ExampleDrv",
                &[(FilePath, "\\Device\\ExampleDrv")],
            ),
            (
                "\\??\\C:\\Windows\\x.sys",
                &[(FilePath, "\\??\\C:\\Windows\\x.sys")],
            ),
            (
                "\\DosDevices\\ExampleLink",
                &[(FilePath, "\\DosDevices\\ExampleLink")],
            ),
            (
                "\\SystemRoot\\System32\\drivers\\x.sys",
                &[(FilePath, "\\SystemRoot\\System32\\drivers\\x.sys")],
            ),
            (
                "\\\\.\\PhysicalDrive0",
                &[(FilePath, "\\\\.\\PhysicalDrive0")],
            ),
            (
                "\\\\?\\C:\\long\\path.txt",
                &[(FilePath, "\\\\?\\C:\\long\\path.txt")],
            ),
            (
                "\\\\fileserver\\share\\drop.exe",
                &[(FilePath, "\\\\fileserver\\share\\drop.exe")],
            ),
            (
                "%APPDATA%\\Example\\run.vbs",
                &[(FilePath, "%APPDATA%\\Example\\run.vbs")],
            ),
            (
                "%ProgramFiles(x86)%\\Example",
                &[(FilePath, "%ProgramFiles(x86)%\\Example")],
            ),
            ("/etc/passwd", &[(FilePath, "/etc/passwd")]),
            ("cat /tmp/x.sh now", &[(FilePath, "/tmp/x.sh")]),
            ("/usr", &[]),
            ("%s\\%s", &[]),
            ("C:\\", &[]),
            ("x\\Device\\y", &[]),
            // PDB paths.
            (
                "C:\\build\\Release\\updater.pdb",
                &[(PdbPath, "C:\\build\\Release\\updater.pdb")],
            ),
            ("D:\\a\\b.PDB", &[(PdbPath, "D:\\a\\b.PDB")]),
            // Named pipes.
            (
                "\\\\.\\pipe\\updater_ctl",
                &[(NamedPipe, "\\\\.\\pipe\\updater_ctl")],
            ),
            ("\\\\?\\PIPE\\x", &[(NamedPipe, "\\\\?\\PIPE\\x")]),
            (
                "\\\\server01\\pipe\\spool",
                &[(NamedPipe, "\\\\server01\\pipe\\spool")],
            ),
            (
                "\\Device\\NamedPipe\\example",
                &[(NamedPipe, "\\Device\\NamedPipe\\example")],
            ),
            ("\\\\.\\pipe\\", &[]),
            // Mutex candidates.
            (
                "Global\\UpdaterMutex42",
                &[(MutexCandidate, "Global\\UpdaterMutex42")],
            ),
            ("Local\\{8F6A}", &[(MutexCandidate, "Local\\{8F6A}")]),
            (
                "Session\\1\\Example",
                &[(MutexCandidate, "Session\\1\\Example")],
            ),
            (
                "\\BaseNamedObjects\\Example",
                &[(MutexCandidate, "\\BaseNamedObjects\\Example")],
            ),
            (
                "\\Sessions\\2\\BaseNamedObjects\\Example",
                &[(MutexCandidate, "\\Sessions\\2\\BaseNamedObjects\\Example")],
            ),
            ("Global\\", &[]),
            ("AppData\\Local\\Temp", &[]),
            // Several values in one string.
            (
                "beacon https://c2.example.net/a then ops@example.org via 2001:db8::7",
                &[
                    (Url, "https://c2.example.net/a"),
                    (Email, "ops@example.org"),
                    (Ipv6, "2001:db8::7"),
                ],
            ),
            ("Native text", &[]),
        ];
        assert!(cases.len() > 60, "{} cases", cases.len());
        for (text, expected) in cases {
            let expected = expected
                .iter()
                .map(|(kind, value)| (*kind, (*value).to_owned()))
                .collect::<Vec<_>>();
            assert_eq!(found(text), expected, "{text:?}");
        }
    }

    #[test]
    fn ranges_cover_the_raw_value() {
        let text = "x 2001:0DB8::0001 HKCU\\Run\\A y host.example.com:80";
        let found = classify(text);
        let raw = found
            .iter()
            .map(|found| &text[found.range.clone()])
            .collect::<Vec<_>>();
        assert_eq!(
            raw,
            [
                "2001:0DB8::0001",
                "HKCU\\Run\\A y host.example.com:80",
                "host.example.com"
            ]
        );
        // A registry key keeps spaces, and the domain inside it is reported
        // too; the IPv6 value is canonical.
        assert_eq!(found[0].value, "2001:db8::1");
        assert_eq!(found[1].kind, RegistryKey);
        assert_eq!(found[2].kind, Domain);
    }

    /// The extent covers what trimming dropped, so a caller can tell a value
    /// that ends before a cut from one whose text runs into it.
    #[test]
    fn extents_cover_trimmed_text() {
        let cases: &[(&str, IocKind, Range<usize>, usize)] = &[
            ("http://a.example.com/x.", Url, 0..22, 23),
            ("(http://h.example.com/a) z", Url, 1..23, 24),
            ("see evil.example.test.", Domain, 4..21, 22),
            ("198.51.100.7:8443 z", Ipv4, 0..12, 17),
            ("ops@example.org. z", Email, 0..15, 16),
            ("2001:db8::1. z", Ipv6, 0..11, 12),
            ("C:\\dir\\a.txt;", FilePath, 0..12, 13),
            ("HKCU\\Run\\A\\", RegistryKey, 0..10, 11),
        ];
        for (text, kind, range, extent_end) in cases {
            let found = classify(text);
            assert_eq!(found.len(), 1, "{text:?}: {found:?}");
            assert_eq!(found[0].kind, *kind, "{text:?}");
            assert_eq!(found[0].range, *range, "{text:?}");
            assert_eq!(found[0].extent_end, *extent_end, "{text:?}");
        }
        // A network value in the last word of a path's tail is read only up
        // to the path's trimmed end; it takes the path's extent, so the
        // trimmed `.` follows it too. An earlier word keeps its own extent.
        let tails: &[(&str, IocKind, Range<usize>, usize)] = &[
            (
                "C:\\Program Files\\app evil.example.test.",
                Domain,
                21..38,
                39,
            ),
            (
                "C:\\Temp\\run now http://evil.example.com/x.",
                Url,
                16..41,
                42,
            ),
            ("C:\\Temp\\a ops@example.org.", Email, 10..25, 26),
            ("C:\\Temp\\a 198.51.100.7.", Ipv4, 10..22, 23),
            ("C:\\Temp\\a http://e.example.com/x b.", Url, 10..32, 32),
        ];
        for (text, kind, range, extent_end) in tails {
            let found = classify(text);
            assert_eq!(found.len(), 2, "{text:?}: {found:?}");
            assert_eq!(found[0].kind, FilePath, "{text:?}");
            assert_eq!(found[0].extent_end, text.len(), "{text:?}");
            assert_eq!(found[1].kind, *kind, "{text:?}");
            assert_eq!(found[1].range, *range, "{text:?}");
            assert_eq!(found[1].extent_end, *extent_end, "{text:?}");
        }
        // A single value's extent is its trimmed range.
        let pipe = classify_value("  \\\\.\\pipe\\spool  ").unwrap();
        assert_eq!(pipe.extent_end, pipe.range.end);
    }

    /// Two ways a value could end before a cut although the text it depends
    /// on runs into it.
    #[test]
    fn extents_reach_a_cut_the_value_depends_on() {
        // Every word of a path's last word takes the path's extent, even one
        // that a `,` ends: past the cut, a `\` could make it part of the path.
        let text = "C:\\Program Files\\app evil.example.com,v2";
        let found = classify(text);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!((found[0].kind, found[0].extent_end), (FilePath, 40));
        assert_eq!(found[1].kind, Domain);
        assert_eq!(found[1].range, 21..37);
        assert_eq!(found[1].extent_end, text.len());
        // An earlier word keeps its own extent.
        let found = classify("C:\\Program Files\\app evil.example.com,v2 more");
        assert_eq!((found[1].kind, found[1].extent_end), (Domain, 37));

        // A token that stops inside a `://` at the end of the text may be a
        // dotted URL scheme; anything after the separator settles it.
        let cases: &[(&str, usize)] = &[
            ("go com.example.app:/", 20),
            ("go com.example.app://", 21),
            // The token's own extent covers the `:` it trimmed.
            ("go com.example.app:", 19),
            ("go com.example.app:/x", 19),
            ("go com.example.app:/ x", 19),
            ("go com.example.app:///", 19),
            ("go com.example.app/", 18),
        ];
        for &(text, extent_end) in cases {
            let found = classify(text);
            assert_eq!(found.len(), 1, "{text:?}: {found:?}");
            assert_eq!(found[0].kind, Domain, "{text:?}");
            assert_eq!(found[0].range, 3..18, "{text:?}");
            assert_eq!(found[0].extent_end, extent_end, "{text:?}");
        }
    }

    /// The property a caller relies on: a value read from a text cut at any
    /// byte, whose extent ends before the cut, is also a value of the whole
    /// text, with the same kind, range, and value.
    #[test]
    fn values_ending_before_any_cut_are_values_of_the_whole_text() {
        let texts = [
            "C:\\Program Files\\app evil.example.com,v2\\bin\\x.dll",
            "go com.example.app://open/x",
            "see com.vendor.app://h.example.com/a?b=1 then x.example.org",
            "C:\\Program Files\\app evil.example.test.evil.org",
            "C:\\Temp\\run now http://evil.example.com/x.php",
            "C:\\Temp\\a ops@example.org.b\\c",
            "C:\\Temp\\a 198.51.100.7,x\\y and 203.0.113.9",
            "HKCU\\Software\\Run\\A then 192.0.2.1:8080/z",
            "ops@example.org http://a.example.com/x.php",
            "(http://h.example.com/a) z downloads.example.test.evil.org",
            "x 2001:0DB8::0001 HKCU\\Run\\A y host.example.com:80",
        ];
        for text in texts {
            let whole: Vec<(IocKind, Range<usize>, String)> = classify(text)
                .into_iter()
                .map(|found| (found.kind, found.range, found.value))
                .collect();
            for cut in 1..text.len() {
                let cut_text = &text[..cut];
                for found in classify(cut_text) {
                    if found.extent_end >= cut {
                        continue;
                    }
                    assert!(
                        whole.contains(&(found.kind, found.range.clone(), found.value.clone())),
                        "{cut_text:?} (cut from {text:?}) reports {found:?}, which the \
                         whole text does not: {whole:?}"
                    );
                }
            }
        }
    }

    /// A cut at any byte of a URL's scheme, separator, or authority drops the
    /// partial URL and every value read from it: the dotted scheme as a
    /// domain, words of an authority that the host check refuses only
    /// because the cut ends it early (`[2001:db8`, `user@`, `user:p`), and
    /// the word before a URL that the check accepts only because the cut
    /// ends it early (`2` of `2001:db8::1:`). Every value ending before such
    /// a cut ends before the URL, and at every cut of the text, every value
    /// ending before the cut is a value of the whole text.
    #[test]
    fn cuts_inside_a_url_drop_the_url_and_its_words() {
        // The whole text refuses these URLs, so each cut is checked only
        // against the whole text's values.
        let refused = [
            // Past `://2` the host is `2001:db8::1:`, which has an empty port,
            // so the whole word is an email address.
            "go com.app.ops@example.org://2001:db8::1:/x",
            "go 1.2.3.4x://1.2.3.4h.example.com%41",
            "go com.example.app://%41.example.com/x",
        ];
        for text in refused {
            let whole: Vec<(IocKind, Range<usize>, String)> = classify(text)
                .into_iter()
                .map(|found| (found.kind, found.range, found.value))
                .collect();
            assert!(whole.iter().all(|found| found.0 != Url), "{text:?}");
            for cut in 1..text.len() {
                let cut_text = &text[..cut];
                for found in classify(cut_text) {
                    assert!(
                        found.extent_end >= cut
                            || whole.contains(&(found.kind, found.range.clone(), found.value)),
                        "{cut_text:?} (cut from {text:?}) reports a value the whole text does not"
                    );
                }
            }
        }
        assert_eq!(
            found("go com.app.ops@example.org://2001:db8::1:/x"),
            [(Email, "com.app.ops@example.org".to_owned())]
        );

        let texts = [
            "go com.example.app://[2001:db8::1]/x",
            "go com.example.app://user@h.example.com/x",
            "go com.example.app://user:pw@h.example.com:80/x",
            "see com.vendor.app://admin.example.com:secret@host.example.org/a then x.example.org",
            "x_com.example.app://[2001:db8::1]:8080/a?b=1 and 198.51.100.7",
            "a@com.example.app://u@[2001:db8::2]:1#f",
            "ops@example.org http://[2001:db8::1]:80/x",
            "(a.b-c+dx://h.example.com:8080/x) then 203.0.113.9",
            "C:\\Temp\\a b com.example.app://u@[2001:db8::2]:1/x",
            "HKCU\\Run\\A then x1.y2://192.0.2.1:443/z more",
        ];
        for text in texts {
            let whole = classify(text);
            let url = whole
                .iter()
                .find(|found| found.kind == Url)
                .unwrap_or_else(|| panic!("{text:?} has no URL: {whole:?}"));
            let separator = url.range.start + text[url.range.clone()].find("://").unwrap();
            let rest = &text[separator + 3..url.range.end];
            let authority_end = separator + 3 + rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let whole: Vec<(IocKind, Range<usize>, String)> = whole
                .iter()
                .map(|found| (found.kind, found.range.clone(), found.value.clone()))
                .collect();
            for cut in 1..text.len() {
                let cut_text = &text[..cut];
                for found in classify(cut_text) {
                    if found.extent_end >= cut {
                        continue;
                    }
                    assert!(
                        whole.contains(&(found.kind, found.range.clone(), found.value.clone())),
                        "{cut_text:?} (cut from {text:?}) reports {found:?}, which the \
                         whole text does not: {whole:?}"
                    );
                    if (url.range.start + 1..=authority_end).contains(&cut) {
                        assert!(
                            found.range.end <= url.range.start,
                            "{cut_text:?} (cut from {text:?}) reports {found:?} from the URL"
                        );
                    }
                }
            }
        }
        // The cuts the review found: the scheme is not a domain at any of them.
        for cut_text in [
            "go com.example.app://[",
            "go com.example.app://[2001:db8",
            "go com.example.app://[2001:db8::1",
            "go com.example.app://user@",
            "go com.example.app://user:p",
            "go com.app.ops@example.org://2",
        ] {
            let found = classify(cut_text);
            assert!(
                found.iter().all(|found| found.extent_end == cut_text.len()),
                "{cut_text:?}: {found:?}"
            );
        }
        // An authority that a byte other than the end settles keeps its words'
        // own extents.
        let found = classify("go com.example.app://[2001:db8 x");
        assert_eq!((found[0].kind, found[0].extent_end), (Domain, 19));
    }

    #[test]
    fn network_values_after_a_space_in_a_path_are_kept() {
        let cases: &[(&str, &[(IocKind, &str)])] = &[
            (
                "C:\\Temp\\run now http://evil.example.com/x",
                &[
                    (FilePath, "C:\\Temp\\run now http://evil.example.com/x"),
                    (Url, "http://evil.example.com/x"),
                ],
            ),
            (
                "HKCU\\Software\\X value then 8.8.8.8 and c2.evil.com",
                &[
                    (
                        RegistryKey,
                        "HKEY_CURRENT_USER\\Software\\X value then 8.8.8.8 and c2.evil.com",
                    ),
                    (Ipv4, "8.8.8.8"),
                    (Domain, "c2.evil.com"),
                ],
            ),
            (
                "Global\\M then 8.8.8.8",
                &[
                    (MutexCandidate, "Global\\M then 8.8.8.8"),
                    (Ipv4, "8.8.8.8"),
                ],
            ),
            (
                "\\\\.\\pipe\\x to ops@example.org [2001:db8::5]",
                &[
                    (NamedPipe, "\\\\.\\pipe\\x to ops@example.org [2001:db8::5]"),
                    (Email, "ops@example.org"),
                    (Ipv6, "2001:db8::5"),
                ],
            ),
            // A dotted word ends a file path and is still reported.
            (
                "C:\\Temp\\run c2.example.net now",
                &[
                    (FilePath, "C:\\Temp\\run c2.example.net"),
                    (Domain, "c2.example.net"),
                ],
            ),
            (
                "C:\\My Files\\report final.txt",
                &[(FilePath, "C:\\My Files\\report final.txt")],
            ),
            // Words that continue the path are not searched.
            (
                "C:\\Program Files (x86)\\Microsoft.NET\\x",
                &[(FilePath, "C:\\Program Files (x86)\\Microsoft.NET\\x")],
            ),
            (
                "Software\\Microsoft\\Windows NT\\CurrentVersion",
                &[(
                    RegistryKey,
                    "Software\\Microsoft\\Windows NT\\CurrentVersion",
                )],
            ),
        ];
        for (text, expected) in cases {
            let expected = expected
                .iter()
                .map(|(kind, value)| (*kind, (*value).to_owned()))
                .collect::<Vec<_>>();
            assert_eq!(found(text), expected, "{text:?}");
        }
    }

    #[test]
    fn non_ascii_text_is_safe() {
        assert_eq!(
            found("é https://example.com/é ü@example.org C:\\Users\\Jörg\\a.txt"),
            [
                (Url, "https://example.com/".to_owned()),
                // A non-ASCII local part splits the address; the domain remains.
                (Domain, "example.org".to_owned()),
                (FilePath, "C:\\Users\\Jörg\\a.txt".to_owned()),
            ]
        );
    }

    #[test]
    fn reserved_ranges() {
        for (kind, value, reserved) in [
            (Ipv4, "10.1.2.3", true),
            (Ipv4, "172.16.0.1", true),
            (Ipv4, "172.32.0.1", false),
            (Ipv4, "192.168.1.1", true),
            (Ipv4, "192.0.2.1", true),
            (Ipv4, "198.51.100.1", true),
            (Ipv4, "203.0.113.1", true),
            (Ipv4, "127.0.0.1", true),
            (Ipv4, "100.64.0.1", true),
            (Ipv4, "8.8.8.8", false),
            (Ipv6, "2001:db8::1", true),
            (Ipv6, "2001:db9::1", false),
            (Ipv6, "fd00::1", true),
            (Ipv6, "fe80::1", true),
            (Ipv6, "::ffff:10.0.0.1", true),
            (Ipv6, "2606:4700::1", false),
            (Domain, "example.com", true),
            (Domain, "a.b.example.org", true),
            (Domain, "notexample.com", false),
            (Domain, "c2.invalid", true),
            (Domain, "x.test", true),
            (Domain, "example.co", false),
            (Email, "a@example.net", true),
            (Email, "a@mail.example.co", false),
            (Url, "https://user@c2.example.com:443/a", true),
            (Url, "http://[2001:db8::1]/", true),
            (Url, "http://192.168.0.1/", true),
            (Url, "http://203.0.114.1/", false),
            (FilePath, "C:\\example.com", false),
        ] {
            assert_eq!(is_reserved(kind, value), reserved, "{kind:?} {value}");
        }
    }

    #[test]
    fn defanged_values_are_not_live() {
        assert_eq!(
            defang(Url, "https://user@c2.example.com:443/a.b"),
            "hxxps://user@c2[.]example[.]com:443/a.b"
        );
        assert_eq!(defang(Url, "ws://example.com"), "ws[://]example[.]com");
        assert_eq!(defang(Domain, "c2.example.net"), "c2[.]example[.]net");
        assert_eq!(defang(Ipv4, "192.0.2.1"), "192[.]0[.]2[.]1");
        assert_eq!(defang(Ipv6, "2001:db8::1"), "2001[:]db8[:][:]1");
        assert_eq!(defang(Email, "ops@example.org"), "ops[@]example[.]org");
        assert_eq!(defang(FilePath, "C:\\a.exe"), "C:\\a.exe");
    }

    #[test]
    fn single_values_for_other_inventories() {
        let pipe = classify_value("  \\\\.\\pipe\\spool  ").unwrap();
        assert_eq!(pipe.kind, NamedPipe);
        assert_eq!(pipe.range, 2..2 + r"\\.\pipe\spool".len());
        assert!(classify_value("see \\\\.\\pipe\\spool").is_none());
        assert!(classify_value("a.example.com b.example.com").is_none());
        assert_eq!(classify_value("\\Device\\Beep").unwrap().kind, FilePath);
    }

    #[test]
    fn bounds_hold_on_long_and_dense_text() {
        let long_path = format!("C:\\{}", "a".repeat(MAX_VALUE_BYTES));
        assert!(classify(&long_path).is_empty());
        let long_url = format!(
            "http://example.com/{} 192.0.2.1",
            "a".repeat(MAX_VALUE_BYTES)
        );
        assert_eq!(found(&long_url), [(Ipv4, "192.0.2.1".to_owned())]);
        let dense = "1.2.3.4 ".repeat(1000);
        assert_eq!(classify(&dense).len(), MAX_MATCHES_PER_TEXT);
        let separators = ":// ".repeat(10_000);
        assert!(classify(&separators).is_empty());
        // A single-letter scheme is a drive path, not a URL.
        let drives = "x://".repeat(16_000);
        assert!(classify(&drives).is_empty());
        let closing = format!("http://example.com/{}", ")".repeat(60_000));
        assert_eq!(found(&closing), [(Url, "http://example.com/".to_owned())]);
        let backslashes = "\\\\".repeat(10_000);
        assert!(classify(&backslashes).is_empty());
    }

    /// Runs of `://` separators whose host is rejected, accepted, or accepted
    /// only after trailing punctuation is trimmed: the URL scanner reads each
    /// byte a bounded number of times, however many separators there are.
    #[test]
    fn url_separator_runs_are_read_a_bounded_number_of_times() {
        const LENGTH: usize = 64 * 1024;
        for unit in [
            "xx://h:/",
            "xx://h)/(",
            "xx://h:#",
            "xx://h:?",
            "xx://h)?a",
            "xx://h/",
            "xx://h:",
            "xx://h)",
            "xx://:/",
            "xx://h",
            "ab://[::1/",
        ] {
            let text = unit.repeat(LENGTH / unit.len());
            URL_BYTES_READ.with(|read| read.set(0));
            let matches = classify(&text);
            let read = URL_BYTES_READ.with(std::cell::Cell::get);
            assert!(read <= 16 * text.len(), "{unit:?}: {read} bytes read");
            assert!(matches.len() <= MAX_MATCHES_PER_TEXT, "{unit:?}");
        }
        // The host checked before the scan is the host checked after it.
        assert_eq!(found("xx://h:/"), []);
        assert_eq!(found("xx://h)/("), []);
        assert_eq!(
            found("xx://h:/ http://c2.example.net/a"),
            [(Url, "http://c2.example.net/a".to_owned())]
        );
        assert_eq!(
            found("xx://h)/http://c2.example.net/a"),
            [(Url, "http://c2.example.net/a".to_owned())]
        );
        assert_eq!(
            found("ab://h.example.com:/x"),
            [(Domain, "h.example.com".to_owned())]
        );
        assert_eq!(
            found("see ab://h.example.com:."),
            [(Url, "ab://h.example.com".to_owned())]
        );
    }
}
