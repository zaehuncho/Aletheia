//! Check whether a closed single-pointer callee needs existing object bytes.

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::frame::{AccessKind, ArgumentAccess};

pub(super) fn writes_before_reads(
    layout: &Layout<'_>,
    accesses: &[Option<ArgumentAccess>],
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(false);
    };
    let mut visited = vec![false; accesses.len()];
    let mut pending = Vec::new();
    for (at, &access) in accesses.iter().enumerate() {
        cancel.check()?;
        let Some(ArgumentAccess { field: read, .. }) = access else {
            continue;
        };
        if !matches!(read.kind, AccessKind::Read | AccessKind::ReadWrite) {
            continue;
        }
        if at == entry {
            return Ok(false);
        }
        for offset in read.offset..read.offset + read.width.bits() / 8 {
            visited.fill(false);
            pending.extend_from_slice(&layout.predecessors[at]);
            while let Some(previous) = pending.pop() {
                cancel.check()?;
                if std::mem::replace(&mut visited[previous], true) {
                    continue;
                }
                if accesses[previous].is_some_and(|ArgumentAccess { field: write, .. }| {
                    matches!(write.kind, AccessKind::Write | AccessKind::ReadWrite)
                        && (write.offset..write.offset + write.width.bits() / 8).contains(&offset)
                }) {
                    continue;
                }
                if previous == entry {
                    return Ok(false);
                }
                pending.extend_from_slice(&layout.predecessors[previous]);
            }
        }
    }
    Ok(true)
}
