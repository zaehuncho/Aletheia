use super::super::frame::{self, Analysis, IncomingBits, confirmed_scalar_argument};
use super::super::{Gpr, Operation, PackedLocation, ScalarLocation, ScalarWidth, Source, Xmm};
use super::{Layout, MAX_DEFINITION_EDGES, Ssa};
use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalarArgument {
    pub position: u8,
    pub register: Xmm,
    pub width: ScalarWidth,
    pub value: ScalarValueOrigin,
    pub callee_uses: Vec<frame::ScalarArgument>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScalarValueOrigin {
    Forwarded,
    ForwardedRegister { input: Xmm, definition: Source },
    Computed { definition: Source },
    CallResult { definition: Source },
    Merged,
    Unknown,
}

pub(super) fn arguments(
    layout: &Layout<'_>,
    ssa: &Ssa,
    site: usize,
    callee: &Analysis,
    call_results: Option<&BTreeMap<u64, ScalarWidth>>,
    cancel: Cancellation<'_>,
) -> Result<Vec<ScalarArgument>, Cancelled> {
    let mut arguments = Vec::new();
    for position in 1..=4 {
        let Some(input) = confirmed_scalar_argument(callee, position) else {
            continue;
        };
        let value = match call_results {
            Some(results) => value_origin(
                layout,
                ssa,
                site,
                input.register,
                input.width,
                results,
                cancel,
            )?,
            None => ScalarValueOrigin::Unknown,
        };
        arguments.push(ScalarArgument {
            position,
            register: input.register,
            width: input.width,
            value,
            callee_uses: callee
                .scalar_arguments
                .iter()
                .copied()
                .filter(|argument| argument.position == position)
                .collect(),
        });
    }
    Ok(arguments)
}

pub(super) fn add_forwarded_uses(
    caller: &mut Analysis,
    source: Source,
    arguments: &[ScalarArgument],
) {
    for argument in arguments {
        let register = match argument.value {
            ScalarValueOrigin::Forwarded => argument.register,
            ScalarValueOrigin::ForwardedRegister { input, .. } => input,
            _ => continue,
        };
        let use_ = frame::ScalarArgument {
            position: register as u8 + 1,
            register,
            width: argument.width,
            source,
            incoming: IncomingBits::All,
        };
        if !caller.scalar_arguments.contains(&use_) {
            caller.scalar_arguments.push(use_);
        }
    }
}

fn value_origin(
    layout: &Layout<'_>,
    ssa: &Ssa,
    site: usize,
    register: Xmm,
    width: ScalarWidth,
    call_results: &BTreeMap<u64, ScalarWidth>,
    cancel: Cancellation<'_>,
) -> Result<ScalarValueOrigin, Cancelled> {
    use ScalarValueOrigin::*;
    let instructions = &layout.function.instructions;
    let mut pending = vec![(site, register, None::<usize>)];
    let mut visited = BTreeSet::new();
    let mut origin = None;
    let mut remaining = MAX_DEFINITION_EDGES;
    while let Some((index, register, copy)) = pending.pop() {
        cancel.check()?;
        if !visited.insert((index, register as usize, copy)) {
            continue;
        }
        let predecessors = &layout.predecessors[index];
        let Some(budget) = remaining.checked_sub(predecessors.len() + 1) else {
            return Ok(Unknown);
        };
        remaining = budget;
        if layout.va(index) == layout.function.entry_va {
            if register as usize > Xmm::Xmm3 as usize {
                return Ok(Unknown);
            }
            let value = copy.map_or(Forwarded, |copy| ForwardedRegister {
                input: register,
                definition: instructions[copy].source,
            });
            merge(&mut origin, value);
        }
        for &previous in predecessors {
            if ssa.register_after(previous, Gpr::Rsp).is_none() {
                continue;
            }
            let instruction = &instructions[previous];
            match instruction.operation {
                Operation::ScalarMove {
                    destination:
                        ScalarLocation::Xmm {
                            register: destination,
                        },
                    source,
                    width: written,
                } if destination == register => match source {
                    ScalarLocation::Xmm { register: input } if input != register => {
                        if width == ScalarWidth::W64 && written == ScalarWidth::W32 {
                            // The requested bits come from two registers.
                            return Ok(Unknown);
                        }
                        pending.push((previous, input, copy.or(Some(previous))));
                    }
                    ScalarLocation::Xmm { .. } => pending.push((previous, register, copy)),
                    ScalarLocation::Memory { .. } => merge(
                        &mut origin,
                        Computed {
                            definition: instruction.source,
                        },
                    ),
                },
                Operation::MergeAvxScalar {
                    destination,
                    merge: upper,
                    source,
                    width: written,
                } if destination == register => {
                    if width == ScalarWidth::W64 && written == ScalarWidth::W32 && upper != source {
                        return Ok(Unknown);
                    }
                    let copy = if source != register {
                        copy.or(Some(previous))
                    } else {
                        copy
                    };
                    pending.push((previous, source, copy));
                }
                Operation::ScalarArithmetic {
                    destination,
                    width: written,
                    ..
                }
                | Operation::AvxScalarArithmetic {
                    destination,
                    width: written,
                    ..
                }
                | Operation::ScalarSqrt {
                    destination,
                    width: written,
                    ..
                }
                | Operation::AvxScalarSqrt {
                    destination,
                    width: written,
                    ..
                }
                | Operation::FusedMultiplyAdd {
                    destination,
                    element_width: written,
                    vector_width: None,
                    ..
                }
                | Operation::FloatMaskCompare {
                    destination,
                    element_width: written,
                    vector_width: None,
                    ..
                }
                | Operation::SignedToScalar {
                    destination,
                    width: written,
                    ..
                }
                | Operation::UnsignedToScalar {
                    destination,
                    width: written,
                    ..
                }
                | Operation::ConvertScalar {
                    destination,
                    to: written,
                    ..
                } if destination == register => {
                    if width == ScalarWidth::W64 && written == ScalarWidth::W32 {
                        return Ok(Unknown);
                    }
                    merge(
                        &mut origin,
                        Computed {
                            definition: instruction.source,
                        },
                    );
                }
                Operation::EstimateFloat {
                    destination,
                    vector_width: None,
                    ..
                } if destination == register && width == ScalarWidth::W64 => return Ok(Unknown),
                Operation::IntegerToHalf { destination, .. } if destination == register => {
                    // A wider argument would combine the half result and merge bits.
                    return Ok(Unknown);
                }
                Operation::ZeroXmm { destination }
                | Operation::ZeroVector { destination }
                | Operation::BitsToXmm { destination, .. }
                | Operation::LoadXmm { destination, .. }
                | Operation::PackedDword { destination, .. }
                | Operation::ShiftXmmBytesRight { destination, .. }
                | Operation::LoadAvxScalar { destination, .. }
                | Operation::LoadVector { destination, .. }
                | Operation::AvxPackedArithmetic { destination, .. }
                | Operation::AvxPackedSqrt { destination, .. }
                | Operation::FusedMultiplyAdd {
                    destination,
                    vector_width: Some(_),
                    ..
                }
                | Operation::FloatMaskCompare {
                    destination,
                    vector_width: Some(_),
                    ..
                }
                | Operation::PackedConvert { destination, .. }
                | Operation::EstimateFloat { destination, .. }
                | Operation::WidenF16 { destination, .. }
                | Operation::NarrowF16 {
                    destination:
                        PackedLocation::Register {
                            register: destination,
                        },
                    ..
                } if destination == register => merge(
                    &mut origin,
                    Computed {
                        definition: instruction.source,
                    },
                ),
                Operation::EvexFusedMultiplyAdd {
                    destination,
                    element_width: ScalarWidth::W32,
                    lanes: 1,
                    ..
                } if destination == register && width == ScalarWidth::W64 => return Ok(Unknown),
                Operation::EvexFusedMultiplyAdd {
                    destination, mask, ..
                }
                | Operation::EvexPackedUnsigned {
                    destination, mask, ..
                } if destination == register => {
                    merge(
                        &mut origin,
                        Computed {
                            definition: instruction.source,
                        },
                    );
                    if mask.is_some_and(|mask| !mask.zeroing) {
                        pending.push((previous, register, copy));
                    }
                }
                Operation::PackedHalfInteger {
                    destination,
                    conversion,
                    lanes,
                    mask,
                    ..
                } if destination == register => {
                    merge(
                        &mut origin,
                        Computed {
                            definition: instruction.source,
                        },
                    );
                    let result_bits = conversion.widths().1.bits() * u32::from(lanes);
                    if result_bits >= width.width().bits() && mask.is_some_and(|mask| !mask.zeroing)
                    {
                        pending.push((previous, register, copy));
                    }
                }
                Operation::ZeroVectors if (register as usize) < Xmm::LEGACY.len() => merge(
                    &mut origin,
                    Computed {
                        definition: instruction.source,
                    },
                ),
                Operation::CopyXmm {
                    destination,
                    source,
                }
                | Operation::CopyLow64BitsXmm {
                    destination,
                    source,
                    ..
                }
                | Operation::CopyVector {
                    destination,
                    source,
                    ..
                } if destination == register && source != destination => {
                    pending.push((previous, source, copy.or(Some(previous))));
                }
                Operation::Call { .. }
                    if register as usize <= Xmm::Xmm5 as usize
                        || register as usize >= Xmm::LEGACY.len() =>
                {
                    if register != Xmm::Xmm0
                        || call_results.get(&instruction.source.va) != Some(&width)
                    {
                        return Ok(Unknown);
                    }
                    merge(
                        &mut origin,
                        CallResult {
                            definition: instruction.source,
                        },
                    );
                }
                Operation::Unknown { .. } => return Ok(Unknown),
                _ => pending.push((previous, register, copy)),
            }
        }
    }
    Ok(origin.unwrap_or(Unknown))
}

fn merge(origin: &mut Option<ScalarValueOrigin>, value: ScalarValueOrigin) {
    *origin = Some(match *origin {
        Some(previous) if previous != value => ScalarValueOrigin::Merged,
        _ => value,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::lift_function;

    fn origin(code: &[u8], register: Xmm, width: ScalarWidth) -> ScalarValueOrigin {
        let cancel = Cancellation::NEVER;
        let entry = 0x1400_01000;
        let decoded = crate::disasm::disassemble_linear(code, entry, 64);
        let function = lift_function(None, entry, &decoded, Vec::new(), cancel).unwrap();
        let layout = Layout::new(&function, cancel).unwrap();
        let ssa = Ssa::build(&layout, cancel).unwrap();
        let modeled_results = BTreeMap::from([(entry, ScalarWidth::W32)]);
        value_origin(
            &layout,
            &ssa,
            function.instructions.len() - 1,
            register,
            width,
            &modeled_results,
            cancel,
        )
        .unwrap()
    }

    #[test]
    fn wide_arguments_do_not_inherit_narrow_register_copies_or_call_results() {
        let code = [0xf3, 0x0f, 0x10, 0xc8, 0xc3]; // movss xmm1, xmm0; ret
        assert_eq!(
            origin(&code, Xmm::Xmm1, ScalarWidth::W64),
            ScalarValueOrigin::Unknown
        );
        let code = [0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3]; // call callee; ret
        assert_eq!(
            origin(&code, Xmm::Xmm0, ScalarWidth::W64),
            ScalarValueOrigin::Unknown
        );
        assert_eq!(
            origin(&code, Xmm::Xmm1, ScalarWidth::W32),
            ScalarValueOrigin::Unknown
        );
    }

    #[test]
    fn avx_scalar_call_provenance_follows_the_low_source_at_the_requested_width() {
        let code = [0xc5, 0xfa, 0x11, 0xca, 0xc3]; // vmovss xmm2, xmm0, xmm1; ret
        assert!(matches!(
            origin(&code, Xmm::Xmm2, ScalarWidth::W32),
            ScalarValueOrigin::ForwardedRegister {
                input: Xmm::Xmm1,
                ..
            }
        ));
        assert_eq!(
            origin(&code, Xmm::Xmm2, ScalarWidth::W64),
            ScalarValueOrigin::Unknown
        );
        let code = [0xc5, 0xfb, 0x11, 0xca, 0xc3]; // vmovsd xmm2, xmm0, xmm1; ret
        assert!(matches!(
            origin(&code, Xmm::Xmm2, ScalarWidth::W64),
            ScalarValueOrigin::ForwardedRegister {
                input: Xmm::Xmm1,
                ..
            }
        ));
    }
}
