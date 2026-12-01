use super::evidence::{Index, References};
use crate::cancellation::{Cancellation, Cancelled};
use crate::pe::{entropy_from_counts, metadata::Span};
use serde::{Deserialize, Serialize};

const MIN_STEP_BYTES: usize = 128;
const MAX_WINDOWS: usize = 8192;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyMap {
    pub window_bytes: usize,
    pub step_bytes: usize,
    pub windows: Vec<EntropyWindow>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyWindow {
    pub span: Span,
    pub entropy: f64,
    #[serde(flatten)]
    pub evidence: References,
}

pub(super) fn scan(
    data: &[u8],
    evidence: &Index<'_>,
    cancel: Cancellation<'_>,
) -> Result<EntropyMap, Cancelled> {
    let step_bytes = data
        .len()
        .div_ceil(MAX_WINDOWS)
        .max(MIN_STEP_BYTES)
        .next_multiple_of(MIN_STEP_BYTES);
    let window_bytes = step_bytes * 2;
    let mut map = EntropyMap {
        step_bytes,
        window_bytes,
        windows: Vec::with_capacity(data.len().div_ceil(step_bytes)),
    };
    let mut counts = [0u64; 256];
    let mut previous = 0..0;
    for start in (0..data.len()).step_by(step_bytes) {
        cancel.check()?;
        let end = (start + window_bytes).min(data.len());
        for chunk in data[previous.start..start].chunks(64 * 1024) {
            cancel.check()?;
            for &byte in chunk {
                counts[byte as usize] -= 1;
            }
        }
        for chunk in data[previous.end..end].chunks(64 * 1024) {
            cancel.check()?;
            for &byte in chunk {
                counts[byte as usize] += 1;
            }
        }
        let span = evidence.span(start..end);
        map.windows.push(EntropyWindow {
            span,
            entropy: entropy_from_counts(&counts, span.size),
            evidence: evidence.references(start..end),
        });
        previous = start..end;
    }
    Ok(map)
}
