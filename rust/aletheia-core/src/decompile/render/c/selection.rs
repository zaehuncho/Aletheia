//! Prove integer selection idioms at their reaching comparison or negation.

use super::{Builder, idioms::Display};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{ExprId, ExprKind};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::liveness::Liveness;
use crate::ir::{Alu, Condition, Extend, FlagEffects, Location, Operation, Register, Value, Width};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Selections {
    ends: BTreeMap<u64, Fold>,
    removed: BTreeSet<u64>,
}

#[derive(Clone, Copy)]
enum Selection {
    Ordered {
        other: Register,
        signed: bool,
        minimum: bool,
    },
    Absolute,
}

#[derive(Clone, Copy)]
struct Fold {
    destination: Register,
    input: Register,
    selection: Selection,
    producer: u64,
    copy: Option<u64>,
}

impl Selections {
    pub(super) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        liveness: &Liveness,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut result = Self::default();
        if layout.overlapping {
            return Ok(result);
        }
        for (at, instruction) in layout.function.instructions.iter().enumerate() {
            cancel.check()?;
            let Operation::ConditionalMove {
                destination,
                source: Location::Register { register: input },
                condition,
            } = instruction.operation
            else {
                continue;
            };
            if destination == input || destination.part != input.part {
                continue;
            }
            let Some(producer) = at.checked_sub(1) else {
                continue;
            };
            if ssa.flags(at) != Some(Definition::Write(producer))
                || !layout.has_incoming(at, &[producer])
            {
                continue;
            }
            let proof = if condition == Condition::Sign {
                absolute(layout, ssa, liveness, at, producer, destination, input)
                    .map(|copy| (Selection::Absolute, Some(copy)))
            } else {
                ordered(layout, producer, destination, input, condition)
                    .map(|selection| (selection, None))
            };
            if let Some((selection, copy)) = proof {
                let producer = layout.va(producer);
                if copy.is_some() {
                    result.removed.insert(producer);
                }
                result.ends.insert(
                    layout.va(at),
                    Fold {
                        destination,
                        input,
                        selection,
                        producer,
                        copy,
                    },
                );
            }
        }
        Ok(result)
    }

    pub(super) fn removes(&self, va: u64) -> bool {
        self.removed.contains(&va)
    }

    pub(super) fn complete(&self, displays: &[Display]) -> bool {
        let emitted: BTreeSet<_> = displays.iter().map(|display| display.address).collect();
        self.ends.keys().all(|address| emitted.contains(address))
    }
}

fn ordered(
    layout: &Layout<'_>,
    compare: usize,
    destination: Register,
    input: Register,
    condition: Condition,
) -> Option<Selection> {
    if destination.part.width() == Width::W8 {
        return None;
    }
    let Operation::Compare {
        left,
        operator: Alu::Subtract,
        right,
        flags: FlagEffects::Arithmetic,
    } = layout.function.instructions[compare].operation
    else {
        return None;
    };
    // The single preceding CMP does not write either operand.
    let left = register(left);
    let right = register(right);
    let source_is_left = match (left, right) {
        (Some(left), Some(right)) if left == input && right == destination => true,
        (Some(left), Some(right)) if left == destination && right == input => false,
        _ => return None,
    };
    let (signed, less) = match condition {
        Condition::Less | Condition::LessOrEqual => (true, true),
        Condition::Greater | Condition::GreaterOrEqual => (true, false),
        Condition::Below | Condition::BelowOrEqual => (false, true),
        Condition::Above | Condition::AboveOrEqual => (false, false),
        _ => return None,
    };
    Some(Selection::Ordered {
        other: destination,
        signed,
        minimum: less == source_is_left,
    })
}

fn absolute(
    layout: &Layout<'_>,
    ssa: &Ssa,
    liveness: &Liveness,
    at: usize,
    negate: usize,
    destination: Register,
    input: Register,
) -> Option<u64> {
    if !matches!(destination.part.width(), Width::W32 | Width::W64)
        || liveness.live_out(at).has_flags()
        || ssa.register(at, destination.parent) != Some(Definition::Write(negate))
    {
        return None;
    }
    let location = Location::Register {
        register: destination,
    };
    let instructions = &layout.function.instructions;
    if !matches!(instructions[negate].operation,
        Operation::Negate { destination } if destination == location)
    {
        return None;
    }
    let copy = negate.checked_sub(1)?;
    if !layout.has_incoming(negate, &[copy])
        || ssa.register(negate, destination.parent) != Some(Definition::Write(copy))
    {
        return None;
    }
    match instructions[copy].operation {
        Operation::Move {
            destination,
            source,
            extend: Extend::None,
        } if destination == location && register(source) == Some(input) => Some(layout.va(copy)),
        _ => None,
    }
}

fn register(value: Value) -> Option<Register> {
    if let Value::Read {
        location: Location::Register { register },
    } = value
    {
        Some(register)
    } else {
        None
    }
}

impl Builder<'_> {
    pub(super) fn selection_assignment(&mut self, id: ExprId, va: u64) -> Option<Option<String>> {
        let Some(fold) = self.selections.ends.get(&va).copied() else {
            return Some(None);
        };
        let width = fold.input.part.width();
        let input = self.value(
            va,
            Value::Read {
                location: Location::Register {
                    register: fold.input,
                },
            },
        )?;
        let mut operands = vec![ExprKind::Var(self.access(va, fold.input.parent)?.read?)];
        let (value, rule, proof) = match fold.selection {
            Selection::Ordered {
                other,
                signed,
                minimum,
            } => {
                let other_value = self.value(
                    va,
                    Value::Read {
                        location: Location::Register { register: other },
                    },
                )?;
                operands.push(ExprKind::Var(self.access(va, other.parent)?.read?));
                let sign = if signed { "" } else { "u" };
                let ty = format!("{sign}int{}_t", width.bits());
                let (operator, label, rule) = if minimum {
                    ("<", "min", "minimum")
                } else {
                    (">", "max", "maximum")
                };
                (
                    format!(
                        "(({ty})({input}) {operator} ({ty})({other_value}) ? ({input}) : ({other_value})) /* {label} */"
                    ),
                    rule,
                    if signed {
                        "signed_order"
                    } else {
                        "unsigned_order"
                    },
                )
            }
            Selection::Absolute => (
                format!(
                    "((int{}_t)({input}) < 0 ? (0ULL - (uint64_t)({input})) : ({input})) /* abs */",
                    width.bits()
                ),
                "absolute_value",
                "twos_complement_abs",
            ),
        };
        self.references.folded.push(fold.producer);
        self.references.folded.extend(fold.copy);
        self.idiom_displays.push(Display {
            expression: id,
            address: va,
            rule,
            proof,
            width,
            operands,
        });
        self.assign(va, fold.destination, value).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{disasm, ir};

    const VA: u64 = 0x1_4000_1000;
    const ABS: &[u8] = &[
        0x8b, 0xc1, // mov eax, ecx
        0xf7, 0xd8, // neg eax
        0x0f, 0x48, 0xc1, // cmovs eax, ecx
    ];

    fn plan(bytes: &[u8]) -> Selections {
        let cancel = Cancellation::NEVER;
        let decoded = disasm::disassemble_recursive(bytes, VA, &[VA], 32);
        let ir = ir::lift_function(None, VA, &decoded, Vec::new(), cancel).unwrap();
        let layout = Layout::new(&ir, cancel).unwrap();
        let ssa = Ssa::build(&layout, cancel).unwrap();
        let liveness = Liveness::compute(&layout, cancel).unwrap();
        Selections::collect(&layout, &ssa, &liveness, cancel).unwrap()
    }

    #[test]
    fn ordered_selection_needs_both_comparison_operands() {
        for (cmp, minimum) in [(0xd1, true), (0xca, false)] {
            let bytes = [
                0x39, cmp, // cmp ecx, edx or cmp edx, ecx
                0x0f, 0x4c, 0xd1, // cmovl edx, ecx
                0x8b, 0xc2, 0xc3, // mov eax, edx; ret
            ];
            assert!(matches!(plan(&bytes).ends[&(VA + 2)].selection,
                Selection::Ordered { signed: true, minimum: picked, .. } if picked == minimum));
        }
        let wrong_cmp = [
            0x39, 0xc1, // cmp ecx, eax
            0x0f, 0x4c, 0xd1, // cmovl edx, ecx
            0x8b, 0xc2, 0xc3,
        ];
        assert!(plan(&wrong_cmp).ends.is_empty());
    }

    #[test]
    fn absolute_value_requires_the_copy_and_dead_negation_flags() {
        let accepted = plan(&[ABS, &[0xc3]].concat());
        assert!(matches!(
            accepted.ends[&(VA + 4)].selection,
            Selection::Absolute
        ));
        assert!(accepted.removes(VA + 2));
        assert!(!accepted.removes(VA));

        let mut wrong_copy = ABS.to_vec();
        wrong_copy[1] = 0xc2; // mov eax, edx

        let live_flags = [
            ABS,
            &[0x0f, 0x90, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3], // seto al; movzx eax, al; ret
        ]
        .concat();
        for bytes in [&[wrong_copy.as_slice(), &[0xc3]].concat(), &live_flags] {
            let refused = plan(bytes);
            assert!(refused.ends.is_empty());
            assert!(!refused.removes(VA + 2));
        }
    }
}
