use super::evidence::{Index, References};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::metadata::Span;
use serde::{Deserialize, Serialize};
use std::ops::Range;

const MIN_LENGTH: usize = 4;
const MAX_STRINGS: usize = 8192;
const PREVIEW_CHARACTERS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Ascii,
    Utf16Le,
}

impl Encoding {
    fn width(self) -> usize {
        match self {
            Self::Ascii => 1,
            Self::Utf16Le => 2,
        }
    }

    fn valid_at(self, data: &[u8], start: usize) -> bool {
        matches!(data.get(start), Some(0x20..=0x7e))
            && (self == Self::Ascii || data.get(start + 1) == Some(&0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundString {
    pub encoding: Encoding,
    pub span: Span,
    pub text: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub preview_truncated: bool,
    #[serde(flatten)]
    pub evidence: References,
}

pub(super) fn scan(
    data: &[u8],
    evidence: &Index<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<FoundString>, Cancelled> {
    let mut ascii = Runs {
        data,
        encoding: Encoding::Ascii,
        cursor: 0,
    };
    let mut wide = Runs {
        data,
        encoding: Encoding::Utf16Le,
        cursor: 0,
    };
    let mut ascii_next = ascii.next(cancel)?;
    let mut wide_next = wide.next(cancel)?;
    let mut strings = Vec::new();
    while ascii_next.is_some() || wide_next.is_some() {
        cancel.check()?;
        if strings.len() == MAX_STRINGS {
            warnings.push(format!(
                "String recovery reached its {MAX_STRINGS}-result limit."
            ));
            break;
        }
        let use_ascii = ascii_next.as_ref().is_some_and(|ascii| {
            wide_next
                .as_ref()
                .is_none_or(|wide| ascii.start <= wide.start)
        });
        let (range, encoding) = if use_ascii {
            let range = ascii_next.take().expect("the ASCII run was selected");
            ascii_next = ascii.next(cancel)?;
            (range, Encoding::Ascii)
        } else {
            let range = wide_next.take().expect("the wide run was selected");
            wide_next = wide.next(cancel)?;
            (range, Encoding::Utf16Le)
        };
        let preview_size = PREVIEW_CHARACTERS * encoding.width();
        let end = range.start + range.len().min(preview_size);
        let text = data[range.start..end]
            .iter()
            .step_by(encoding.width())
            .map(|&byte| char::from(byte))
            .collect();
        strings.push(FoundString {
            encoding,
            span: evidence.span(range.clone()),
            preview_truncated: end < range.end,
            text,
            evidence: evidence.references(range),
        });
    }
    Ok(strings)
}

struct Runs<'a> {
    data: &'a [u8],
    encoding: Encoding,
    cursor: usize,
}

impl Runs<'_> {
    fn next(&mut self, cancel: Cancellation<'_>) -> Result<Option<Range<usize>>, Cancelled> {
        let width = self.encoding.width();
        while self.cursor < self.data.len() {
            if self.cursor % 4096 < width {
                cancel.check()?;
            }
            if !self.encoding.valid_at(self.data, self.cursor) {
                self.cursor += 1;
                continue;
            }
            let start = self.cursor;
            while self.encoding.valid_at(self.data, self.cursor) {
                self.cursor += width;
                if self.cursor % 4096 < width {
                    cancel.check()?;
                }
            }
            if self.cursor - start >= MIN_LENGTH * width {
                return Ok(Some(start..self.cursor));
            }
        }
        Ok(None)
    }
}
