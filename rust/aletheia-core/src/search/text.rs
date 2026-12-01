use super::{Control, Encoding, Match, StopReason};
use memchr::{memchr, memchr2, memmem::Finder};

const MAX_NEEDLE_BYTES: usize = 1_024;
const CHECK_CANDIDATES: usize = 256;

pub(super) struct Pattern {
    pub(super) encoding: Encoding,
    mode: Mode,
}

enum Mode {
    Exact(Box<Finder<'static>>),
    AsciiInsensitive(Vec<u8>),
    Utf16Folded(Vec<char>),
}

pub(super) fn compile(
    needle: &str,
    encodings: &[Encoding],
    case_insensitive: bool,
) -> Result<Vec<Pattern>, &'static str> {
    if needle.is_empty() || needle.len() > MAX_NEEDLE_BYTES {
        return Err("Text needles must contain 1 to 1,024 UTF-8 bytes.");
    }
    if encodings.is_empty() {
        return Err("Select at least one text encoding.");
    }
    let mut patterns = Vec::new();
    if encodings.contains(&Encoding::Ascii) && needle.is_ascii() {
        let mode = if case_insensitive {
            Mode::AsciiInsensitive(needle.as_bytes().to_vec())
        } else {
            Mode::Exact(Box::new(Finder::new(needle.as_bytes()).into_owned()))
        };
        patterns.push(Pattern {
            encoding: Encoding::Ascii,
            mode,
        });
    }
    if encodings.contains(&Encoding::Utf16Le) {
        let mode = if case_insensitive {
            let mut folded = Vec::new();
            for scalar in needle.chars() {
                case_fold(scalar, |scalar| {
                    folded.push(scalar);
                    true
                });
            }
            Mode::Utf16Folded(folded)
        } else {
            let bytes: Vec<_> = needle.encode_utf16().flat_map(u16::to_le_bytes).collect();
            Mode::Exact(Box::new(Finder::new(&bytes).into_owned()))
        };
        patterns.push(Pattern {
            encoding: Encoding::Utf16Le,
            mode,
        });
    }
    if patterns.is_empty() {
        return Err("The text needle cannot be represented in the selected encoding.");
    }
    Ok(patterns)
}

impl Pattern {
    pub(super) fn max_length(&self) -> usize {
        match &self.mode {
            Mode::Exact(finder) => finder.needle().len(),
            Mode::AsciiInsensitive(needle) => needle.len(),
            // Each input scalar consumes at most four bytes, and contributes
            // at least one folded scalar to the comparison.
            Mode::Utf16Folded(needle) => needle.len() * 4,
        }
    }

    pub(super) fn find(
        &self,
        window: &[u8],
        from: usize,
        starts: usize,
        control: &Control<'_>,
    ) -> Result<Option<Match>, StopReason> {
        match &self.mode {
            Mode::Exact(finder) => {
                let length = finder.needle().len();
                let starts = starts.min(window.len().saturating_sub(length - 1));
                if from >= starts {
                    return Ok(None);
                }
                Ok(finder
                    .find(&window[from..starts - 1 + length])
                    .map(|relative| Match {
                        start: from + relative,
                        length,
                    }))
            }
            Mode::AsciiInsensitive(needle) => {
                ascii_insensitive(window, needle, from, starts, control)
            }
            Mode::Utf16Folded(needle) => utf16_insensitive(window, needle, from, starts, control),
        }
    }
}

fn ascii_insensitive(
    window: &[u8],
    needle: &[u8],
    mut from: usize,
    starts: usize,
    control: &Control<'_>,
) -> Result<Option<Match>, StopReason> {
    let length = needle.len();
    let starts = starts.min(window.len().saturating_sub(length - 1));
    let first = needle[0];
    let mut candidates = 0;
    while from < starts {
        let possible = &window[from..starts];
        let relative = if first.is_ascii_alphabetic() {
            memchr2(
                first.to_ascii_lowercase(),
                first.to_ascii_uppercase(),
                possible,
            )
        } else {
            memchr(first, possible)
        };
        let Some(relative) = relative else {
            return Ok(None);
        };
        let start = from + relative;
        if window[start..start + length].eq_ignore_ascii_case(needle) {
            return Ok(Some(Match { start, length }));
        }
        from = start + 1;
        candidates += 1;
        if candidates == CHECK_CANDIDATES {
            control.check()?;
            candidates = 0;
        }
    }
    Ok(None)
}

fn utf16_insensitive(
    window: &[u8],
    needle: &[char],
    from: usize,
    starts: usize,
    control: &Control<'_>,
) -> Result<Option<Match>, StopReason> {
    let starts = starts.min(window.len().saturating_sub(1));
    for start in from..starts {
        if (start - from).is_multiple_of(CHECK_CANDIDATES) {
            control.check()?;
        }
        if let Some(length) = folded_prefix_length(&window[start..], needle) {
            return Ok(Some(Match { start, length }));
        }
    }
    Ok(None)
}

fn folded_prefix_length(window: &[u8], mut needle: &[char]) -> Option<usize> {
    let units = window
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes);
    let mut length = 0;
    for scalar in char::decode_utf16(units) {
        let scalar = scalar.ok()?;
        if !case_fold(scalar, |folded| {
            if let Some((&expected, rest)) = needle.split_first()
                && folded == expected
            {
                needle = rest;
                return true;
            }
            false
        }) {
            return None;
        }
        length += scalar.len_utf16() * 2;
        if needle.is_empty() {
            return Some(length);
        }
    }
    None
}

/// Default Unicode case folding uses the scalar's uppercase-to-lowercase
/// expansion, with uppercase Cherokee and the two exceptional scalars.
fn case_fold(scalar: char, mut emit: impl FnMut(char) -> bool) -> bool {
    match scalar {
        '\0'..='\u{7f}' => emit(scalar.to_ascii_lowercase()),
        '\u{131}' => emit(scalar), // Dotless i stays distinct under the default fold.
        '\u{1e9e}' => ['s', 's'].into_iter().all(emit),
        '\u{13a0}'..='\u{13ff}' | '\u{ab70}'..='\u{abbf}' => scalar.to_uppercase().all(emit),
        _ => scalar.to_uppercase().flat_map(char::to_lowercase).all(emit),
    }
}
