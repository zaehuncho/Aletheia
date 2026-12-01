use super::{Control, Match, StopReason};
use memchr::memmem::Finder;

const MAX_PATTERN_BYTES: usize = 256;
const MAX_PATTERN_TEXT: usize = 4_096;
const CHECK_CANDIDATES: usize = 256;

pub(super) struct Pattern {
    bytes: Vec<(u8, u8)>,
    anchor: usize,
    finder: Box<Finder<'static>>,
}

impl Pattern {
    pub(super) fn parse(text: &str) -> Result<Self, &'static str> {
        if text.len() > MAX_PATTERN_TEXT {
            return Err("Byte pattern text exceeds 4 KiB.");
        }
        let mut bytes = Vec::new();
        let mut best = (0, 0);
        let mut run = 0;
        for token in text.split_ascii_whitespace() {
            if bytes.len() == MAX_PATTERN_BYTES {
                return Err("Byte patterns are limited to 256 bytes.");
            }
            let &[high, low] = token.as_bytes() else {
                return Err(
                    "Each byte pattern token must contain two hex digits or wildcard nibbles.",
                );
            };
            let (high, upper_mask) = nibble(high)?;
            let (low, lower_mask) = nibble(low)?;
            let mask = (upper_mask << 4) | lower_mask;
            bytes.push(((high << 4) | low, mask));
            run = if mask == 0xff { run + 1 } else { 0 };
            if run > best.1 {
                best = (bytes.len() - run, run);
            }
        }
        let (anchor, length) = best;
        if length == 0 {
            return Err("A byte pattern needs at least one fully specified byte.");
        }
        let fixed: Vec<_> = bytes[anchor..anchor + length]
            .iter()
            .map(|&(value, _)| value)
            .collect();
        Ok(Self {
            bytes,
            anchor,
            finder: Box::new(Finder::new(&fixed).into_owned()),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(super) fn find(
        &self,
        window: &[u8],
        mut from: usize,
        starts: usize,
        control: &Control<'_>,
    ) -> Result<Option<Match>, StopReason> {
        let starts = starts.min(window.len().saturating_sub(self.len() - 1));
        if from >= starts {
            return Ok(None);
        }
        let end = starts - 1 + self.anchor + self.finder.needle().len();
        let mut candidates = 0;
        while from < starts {
            let Some(relative) = self.finder.find(&window[from + self.anchor..end]) else {
                return Ok(None);
            };
            let start = from + relative;
            if window[start..start + self.len()]
                .iter()
                .zip(&self.bytes)
                .all(|(&actual, &(expected, mask))| actual & mask == expected)
            {
                return Ok(Some(Match {
                    start,
                    length: self.len(),
                }));
            }
            // Advance by one even when the anchor overlaps its next occurrence.
            from = start + 1;
            candidates += 1;
            if candidates == CHECK_CANDIDATES {
                control.check()?;
                candidates = 0;
            }
        }
        Ok(None)
    }
}

fn nibble(byte: u8) -> Result<(u8, u8), &'static str> {
    match byte {
        b'?' => Ok((0, 0)),
        b'0'..=b'9' => Ok((byte - b'0', 0xf)),
        b'a'..=b'f' => Ok((byte - b'a' + 10, 0xf)),
        b'A'..=b'F' => Ok((byte - b'A' + 10, 0xf)),
        _ => Err("Byte pattern tokens may contain only hexadecimal digits and ?."),
    }
}
