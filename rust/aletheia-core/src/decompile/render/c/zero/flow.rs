use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use std::collections::VecDeque;

#[derive(Clone, Copy)]
pub(super) enum Op {
    Keep,
    Zero(u8),
    Kill(u8),
    Barrier,
}

/// A bit certifies all 128 bits of the corresponding XMM register before an
/// instruction. The implicit entry edge provides an empty mask even at a loop.
pub(super) fn prove_zero_before(
    operations: &[Op],
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<Option<u16>>>, Cancelled> {
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(None);
    };
    let mut before = vec![None; operations.len()];
    let mut pending = VecDeque::from([entry]);
    let mut queued = vec![false; operations.len()];
    before[entry] = Some(0);
    queued[entry] = true;
    let mut budget = 65_536_usize;
    while let Some(at) = pending.pop_front() {
        cancel.check()?;
        queued[at] = false;
        let successors = layout.successors(at);
        let Some(remaining) = budget.checked_sub(1 + successors.len()) else {
            return Ok(None);
        };
        budget = remaining;
        let bits = before[at].expect("only reached instructions are queued");
        let outgoing = match operations[at] {
            Op::Keep => bits,
            Op::Barrier => 0,
            Op::Zero(register) | Op::Kill(register) => {
                let Some(bit) = 1u16.checked_shl(u32::from(register)) else {
                    return Ok(None);
                };
                if matches!(operations[at], Op::Zero(_)) {
                    bits | bit
                } else {
                    bits & !bit
                }
            }
        };
        for &next in successors {
            let incoming = before[next];
            let joined = incoming.map_or(outgoing, |old| old & outgoing);
            if incoming != Some(joined) {
                before[next] = Some(joined);
                if !std::mem::replace(&mut queued[next], true) {
                    pending.push_back(next);
                }
            }
        }
    }
    Ok(Some(before))
}
