//! Render proved quotient and remainder effects with the native operand widths.

use super::{Builder, Projection, idioms::Display};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{
    ElisionReason, ExprId, ExprKind, FunctionAst, NativeIntrinsic, Presentation, RegisterFlow,
};
use crate::decompile::idioms::division::{
    DivisionIdiom, match_division, match_power_of_two, match_remainder, match_terminal_remainder,
    power_of_two_candidate,
};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::hardware_divide::{self, Divisor as HardwareDivisor, HighHalf, Proofs, StackGuard};
use crate::ir::liveness::{self, Liveness, RegSet};
use crate::ir::{AddressWidth, Gpr, Location, Operation, Register, RegisterPart, Value, Width};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(in crate::decompile) struct Divisions {
    ends: BTreeMap<u64, Fold>,
    removed: BTreeSet<u64>,
}

struct Fold {
    dividend_at: u64,
    dividend: Register,
    high: Option<Register>,
    result: Option<Register>,
    paired_remainder: Option<Register>,
    divisor: Divisor,
    signed: bool,
    remainder: bool,
    checked: bool,
    proof: &'static str,
    stack_guard: Option<StackGuard>,
    removed: Vec<u64>,
    operand_origins: [Option<u64>; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Divisor {
    Constant(i128),
    Register(Register),
    Stack,
    Memory(Location),
}

impl Divisions {
    pub(super) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        call_liveness: Option<&Liveness>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut result = Self::default();
        let instructions = &layout.function.instructions;
        let reciprocal = instructions
            .iter()
            .any(|i| matches!(i.operation, Operation::WideMultiply { .. }));
        let power = instructions
            .iter()
            .any(|i| power_of_two_candidate(&i.operation));
        let hardware = instructions
            .iter()
            .any(|i| hardware_divide::is_division(&i.operation));
        if !reciprocal && !power && !hardware {
            return Ok(result);
        }
        let live = Liveness::compute(layout, cancel)?;
        let hardware_proofs = Proofs::collect(layout, ssa, cancel)?;
        let mut before = instructions.len();
        for at in (0..instructions.len()).rev() {
            cancel.check()?;
            if at >= before {
                continue;
            }
            let matched = if reciprocal {
                match_remainder(layout, ssa, at).or_else(|| match_division(layout, ssa, at))
            } else {
                None
            };
            let idiom = matched.or_else(|| match_power_of_two(layout, ssa, at));
            let planned = if let Some(idiom) = idiom {
                Fold::qualify(layout, ssa, &live, at, &idiom).map(|fold| (idiom.sources[0], fold))
            } else {
                // The ordinary call barrier makes all state live. A proved
                // call supplies the ABI inputs and clobbers for a retry.
                Fold::qualify_hardware(layout, ssa, &live, &hardware_proofs, at).or_else(|| {
                    Fold::qualify_hardware(layout, ssa, call_liveness?, &hardware_proofs, at)
                })
            };
            let Some((start, fold)) = planned else {
                continue;
            };
            before = start;
            result.removed.extend(fold.removed.iter().copied());
            result.ends.insert(layout.va(at), fold);
        }
        Ok(result)
    }

    pub(super) fn represents(&self, va: u64) -> bool {
        self.ends.contains_key(&va) || self.removed.contains(&va)
    }

    pub(super) fn removes(&self, va: u64) -> bool {
        self.removed.contains(&va)
    }

    pub(super) fn complete(&self, displays: &[Display]) -> bool {
        let emitted: BTreeSet<_> = displays.iter().map(|display| display.address).collect();
        self.ends.keys().all(|address| emitted.contains(address))
    }
}

impl Fold {
    fn qualify_hardware(
        layout: &Layout<'_>,
        ssa: &Ssa,
        live: &Liveness,
        proofs: &Proofs,
        at: usize,
    ) -> Option<(usize, Self)> {
        let live_after = live.live_out(at);
        if live_after.intersects(RegSet::FLAGS) {
            return None;
        }
        let (operands, divisor_proof) = match proofs.prove_at(layout, ssa, at) {
            Some(division) => (division.operands, Some(division.divisor)),
            None => (hardware_divide::checked_operands_at(layout, ssa, at)?, None),
        };
        let hardware_divide::Operands {
            signed,
            low,
            high,
            location,
            high_half,
        } = operands;
        let checked = divisor_proof.is_none();
        let (divisor, divisor_source, stack_guard, proof) = match divisor_proof {
            Some(HardwareDivisor::Constant { value, source }) => (
                Divisor::Constant(value),
                Some(source.va),
                None,
                "constant_divisor_and_proved_high_half",
            ),
            Some(HardwareDivisor::Guarded { location, stack }) => (
                match location {
                    Location::Register { register } => Divisor::Register(register),
                    Location::Memory { .. } => Divisor::Stack,
                },
                None,
                stack,
                match stack {
                    Some(_) => "guarded_stack_divisor_and_proved_high_half",
                    None => "guarded_divisor_and_proved_high_half",
                },
            ),
            None => {
                let divisor = match location {
                    Location::Register { register } => Divisor::Register(register),
                    Location::Memory { address, .. }
                        if address.width == AddressWidth::W64
                            && address.base == Some(Gpr::Rsp)
                            && address.index.is_none() =>
                    {
                        Divisor::Stack
                    }
                    Location::Memory { address, .. } if super::valid_address(address) => {
                        Divisor::Memory(location)
                    }
                    _ => return None,
                };
                (divisor, None, None, "checked_divisor_and_proved_high_half")
            }
        };
        let quotient = live_after.intersects(RegSet::register_write(low));
        let remainder = live_after.intersects(RegSet::register_write(high));
        let result = match (quotient, remainder) {
            (true, _) => Some(low),
            (false, true) => Some(high),
            (false, false) if checked => None,
            _ => return None,
        };
        let (start, high_source) = match high_half {
            HighHalf::Zero(source) => (at, Some(source.va)),
            HighHalf::Explicit => (at, None),
            HighHalf::SignExtended(start) => {
                // C can elide CDQ/CQO only if no effect between it and the
                // division observes the high half.
                if layout.function.instructions[start + 1..at]
                    .iter()
                    .any(|instruction| {
                        liveness::effects(&instruction.operation)
                            .uses
                            .intersects(RegSet::gpr(high.parent))
                    })
                {
                    return None;
                }
                (start, None)
            }
        };
        let dividend_at = if signed && low.part == RegisterPart::Low8 {
            // CBW writes AH in the same SSA register that carries AL.
            start
        } else {
            at
        };
        let explicit_high = matches!(high_half, HighHalf::Explicit);
        Some((
            start,
            Self {
                dividend_at: layout.va(dividend_at),
                dividend: low,
                high: explicit_high.then_some(high),
                result,
                paired_remainder: (quotient && remainder).then_some(high),
                divisor,
                signed,
                remainder: remainder && !quotient,
                checked,
                proof: if explicit_high {
                    "checked_double_width_dividend"
                } else {
                    proof
                },
                stack_guard,
                removed: (start != at)
                    .then(|| layout.va(start))
                    .into_iter()
                    .collect(),
                operand_origins: [divisor_source, high_source],
            },
        ))
    }

    fn qualify(
        layout: &Layout<'_>,
        ssa: &Ssa,
        live: &Liveness,
        end: usize,
        idiom: &DivisionIdiom,
    ) -> Option<Self> {
        let &start = idiom.sources.first()?;
        let instructions = &layout.function.instructions;
        let dividend = idiom.dividend.register;
        let result = idiom.result.register;
        // The matcher identifies where the dividend must be available. A
        // separately retained multiply can produce it inside the recipe.
        if idiom.divisor == 0
            || idiom.signed && idiom.divisor == -1
            || dividend.part.width() != result.part.width()
            || !(start..=end).contains(&idiom.dividend_at)
            || !(start..=idiom.dividend_at).contains(&idiom.dividend_available_at)
            || ssa.register(idiom.dividend_at, dividend.parent) != Some(idiom.dividend.definition)
            || ssa.register(idiom.dividend_available_at, dividend.parent)
                != Some(idiom.dividend.definition)
        {
            return None;
        }
        let mut changed = RegSet::EMPTY;
        for &at in &idiom.sources {
            let operation = &instructions[at].operation;
            let effect = liveness::effects(operation);
            if effect.untracked || effect.reads_memory || effect.writes_memory {
                return None;
            }
            changed = changed.union(effect.defs);
        }
        if changed
            .difference(RegSet::register_write(result))
            .intersects(live.live_out(end))
        {
            return None;
        }
        Some(Self {
            dividend_at: layout.va(idiom.dividend_at),
            dividend,
            high: None,
            result: Some(result),
            paired_remainder: None,
            divisor: Divisor::Constant(idiom.divisor),
            signed: idiom.signed,
            remainder: idiom.remainder,
            proof: idiom.proof,
            checked: false,
            stack_guard: None,
            removed: idiom
                .sources
                .iter()
                .copied()
                .filter(|&at| at != end)
                .map(|at| layout.va(at))
                .collect(),
            operand_origins: [None, None],
        })
    }
}

impl Projection {
    pub(super) fn fold_terminal_remainder(
        &mut self,
        ast: &FunctionAst,
        layout: &Layout<'_>,
        flow: &RegisterFlow,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let Some((dividend, divisor)) = match_terminal_remainder(layout) else {
            return Ok(false);
        };
        let [parameter] = ast.signature.parameters.as_slice() else {
            return Ok(false);
        };
        let parameter_var = &ast.variables[parameter.0 as usize];
        let width = dividend.part.width();
        if parameter_var.width != Some(width)
            || ast.signature.integer_result != Some(width)
            || !flow.inputs.iter().any(|input| {
                input.register == dividend.parent && input.parameter == Some(*parameter)
            })
        {
            return Ok(false);
        }

        let entry = layout.function.entry_va;
        let mut anchor = None;
        for (index, expression) in ast.exprs.iter().enumerate() {
            cancel.check()?;
            if matches!(&expression.kind, ExprKind::Intrinsic {
                native: Some(NativeIntrinsic::IntegerEffect { source, operation }),
                ..
            } if source.va == entry && **operation == layout.function.instructions[0].operation)
            {
                anchor = Some(ExprId(index as u32));
                break;
            }
        }
        let Some(expression) = anchor else {
            return Ok(false);
        };
        self.text[expression.0 as usize] = Some(format!(
            "return (uint32_t)((int32_t){} % {divisor});",
            parameter_var.name
        ));
        self.folded_body = Some(expression);
        let other_sites: Vec<_> = layout.function.instructions[1..]
            .iter()
            .map(|instruction| instruction.source.va)
            .collect();
        self.elided
            .extend(other_sites.iter().map(|&va| (va, ElisionReason::Folded)));
        self.folded_origins.push((expression, other_sites));
        self.idiom_displays.push(Display {
            expression,
            address: entry,
            rule: "signed_remainder",
            proof: "power_of_two_signed_branch",
            width: Width::W32,
            operands: vec![
                ExprKind::Var(*parameter),
                ExprKind::Const {
                    bits: divisor as u64,
                    present: Presentation::SignedDecimal,
                },
            ],
        });
        Ok(true)
    }
}

impl Builder<'_> {
    pub(super) fn division_assignment(&mut self, id: ExprId, va: u64) -> Option<Option<String>> {
        let Some(fold) = self.divisions.ends.get(&va) else {
            return Some(None);
        };
        let dividend = fold.dividend;
        let width = dividend.part.width();
        let mut operands = Vec::with_capacity(3);
        let high = if let Some(register) = fold.high {
            operands.push(ExprKind::Var(self.access(va, register.parent)?.read?));
            Some(self.value(
                va,
                Value::Read {
                    location: Location::Register { register },
                },
            )?)
        } else {
            None
        };
        let binding = self.access(fold.dividend_at, dividend.parent)?.read?;
        let mut value = self.value(
            fold.dividend_at,
            Value::Read {
                location: Location::Register { register: dividend },
            },
        )?;
        if fold.signed {
            value = format!("(int{}_t)({value})", width.bits());
        }
        let stack_slot = if let Some(proof) = fold.stack_guard {
            let slot = self
                .stack
                .same_private_read(proof.compare, proof.read, proof.width)?;
            self.references.folded.extend(
                [proof.compare, proof.branch, proof.read]
                    .map(|at| self.layout.va(at))
                    .into_iter()
                    .filter(|address| *address != va),
            );
            Some(slot)
        } else {
            None
        };
        let (divisor, operand) = match fold.divisor {
            Divisor::Constant(value) => (
                divisor_literal(width, value, fold.signed),
                ExprKind::Const {
                    bits: value as u64 & width.mask(),
                    present: if fold.signed {
                        Presentation::SignedDecimal
                    } else {
                        Presentation::UnsignedDecimal
                    },
                },
            ),
            Divisor::Register(register) => {
                let binding = self.access(va, register.parent)?.read?;
                let mut divisor = self.value(
                    va,
                    Value::Read {
                        location: Location::Register { register },
                    },
                )?;
                if fold.signed {
                    divisor = format!("(int{}_t)({divisor})", width.bits());
                }
                (divisor, ExprKind::Var(binding))
            }
            Divisor::Stack => {
                let slot = match stack_slot {
                    Some(slot) => slot,
                    None => self.stack.private_read(self.layout.index(va)?, width)?,
                };
                let divisor = if fold.signed {
                    format!("(int{}_t)({slot})", width.bits())
                } else {
                    slot.to_owned()
                };
                (
                    divisor,
                    ExprKind::Intrinsic {
                        name: "win64_stack_slot".into(),
                        args: Vec::new(),
                        evidence: Some(slot.into()),
                        native: Some(NativeIntrinsic::Annotation),
                    },
                )
            }
            Divisor::Memory(location) => {
                let value = self.value(va, Value::Read { location })?;
                let divisor = if fold.signed {
                    format!("(int{}_t)({value})", width.bits())
                } else {
                    value
                };
                (
                    divisor,
                    ExprKind::Intrinsic {
                        name: "memory_divisor".into(),
                        args: Vec::new(),
                        evidence: None,
                        native: Some(NativeIntrinsic::Annotation),
                    },
                )
            }
        };
        self.references.folded.extend(fold.removed.iter().copied());
        self.references
            .folded
            .extend(fold.operand_origins.into_iter().flatten());
        operands.insert(0, ExprKind::Var(binding));
        operands.push(operand);
        self.idiom_displays.push(Display {
            expression: id,
            address: va,
            rule: match (fold.signed, fold.remainder, fold.paired_remainder.is_some()) {
                _ if fold.result.is_none() => "checked_division_effect",
                (true, _, true) => "signed_division_and_remainder",
                (false, _, true) => "unsigned_division_and_remainder",
                (true, true, false) => "signed_remainder",
                (false, true, false) => "unsigned_remainder",
                (true, false, false) => "signed_division",
                (false, false, false) => "unsigned_division",
            },
            proof: fold.proof,
            width,
            operands,
        });
        let operator = if fold.remainder { "%" } else { "/" };
        if fold.checked || fold.paired_remainder.is_some() {
            let prefix = format!("div_{va:x}");
            let left = format!("{prefix}_dividend");
            let right = format!("{prefix}_divisor");
            let mut operations = vec![format!("{left} = {value}"), format!("{right} = {divisor}")];
            let upper = format!("{prefix}_high");
            let explicit_high = if let Some(high) = high {
                operations.push(format!("{upper} = {high}"));
                true
            } else {
                false
            };
            let wide = explicit_high && width == Width::W64;
            let numerator = if explicit_high && !wide {
                format!("(((uint64_t){upper} << {}) | {left})", width.bits())
            } else {
                left.clone()
            };
            let result = |op| {
                if wide {
                    let remainder = u32::from(op == "%");
                    format!("aletheia_x64_udiv128({left}, {upper}, {right}, {remainder}u)")
                } else {
                    format!("{numerator} {op} {right}")
                }
            };
            // The quotient can reuse the dividend's register variable.
            // Snapshot both inputs before either result changes a binding.
            let mut results = Vec::new();
            let writes = if width == Width::W8 && fold.paired_remainder.is_some() {
                // AL and AH share one SSA definition. Commit both bytes at once.
                let ax = Register {
                    part: RegisterPart::Low16,
                    ..dividend
                };
                let (quotient, remainder) = (result("/"), result("%"));
                [
                    Some((
                        ax,
                        format!("(uint8_t)({quotient}) | ((uint16_t)(uint8_t)({remainder}) << 8)"),
                    )),
                    None,
                ]
            } else {
                [
                    fold.result.map(|register| (register, result(operator))),
                    fold.paired_remainder
                        .map(|register| (register, result("%"))),
                ]
            };
            self.uses_udiv128 |= wide && fold.result.is_some();
            for (register, value) in writes.into_iter().flatten() {
                let statement = self.assign(va, register, value)?;
                let (destination, _) = self.references.assignment.take()?;
                self.references.variables.push(destination);
                results.push(statement.strip_suffix(';')?.to_owned());
            }
            if fold.checked {
                let mut fault = format!("{right} == 0");
                if fold.signed {
                    let min = divisor_literal(width, -(1_i128 << (width.bits() - 1)), true);
                    fault.push_str(&format!(" || ({left} == {min} && {right} == -1)"));
                } else if explicit_high {
                    fault.push_str(&format!(" || {upper} >= {right}"));
                }
                let success = if results.is_empty() {
                    "(void)0".into()
                } else {
                    format!("(void)({})", results.join(", "))
                };
                let overflow = if fold.signed || explicit_high {
                    format!("{right} != 0")
                } else {
                    "0u".into()
                };
                operations.push(format!(
                    "({fault} ? aletheia_x64_divide_error({overflow}) : {success})"
                ));
                self.uses_divide_error = true;
            } else {
                operations.extend(results);
            }
            self.captured_divisions
                .insert(va, (width, fold.signed, explicit_high));
            return Some(Some(operations.join(", ") + ";"));
        }
        self.assign(va, fold.result?, format!("{value} {operator} {divisor}"))
            .map(Some)
    }
}

fn divisor_literal(width: Width, divisor: i128, signed: bool) -> String {
    match divisor {
        -9223372036854775808 => "(-9223372036854775807LL - 1)".into(),
        -2147483648 if width == Width::W32 => "(-2147483647 - 1)".into(),
        // MSVC can type the magnitude of a large unsuffixed decimal as unsigned.
        divisor if signed && divisor < -i128::from(i32::MAX) => format!("{divisor}LL"),
        divisor if divisor > i128::from(i64::MAX) => format!("{divisor}ULL"),
        divisor => divisor.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{disasm, ir};

    const VA: u64 = 0x1_4000_1000;
    const QUOTIENT: &[u8] = &[
        0x48, 0xb8, 0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0x48, 0xf7,
        0xe1, // mul rcx
        0x48, 0xc1, 0xea, 0x03, // shr rdx, 3
    ];
    const SCHEDULED_SIGNED: [u8; 37] = [
        0x48, 0xb8, 0x01, 0x01, 0x08, 0x40, 0x00, 0x02, 0x10, 0x80, // mov rax, magic
        0x4c, 0x69, 0xc1, 0xff, 0x7f, 0, 0, // imul r8, rcx, 32767
        0x49, 0xf7, 0xe8, // imul r8
        0x4c, 0x01, 0xc2, // add rdx, r8
        0x48, 0xc1, 0xfa, 10, // sar rdx, 10
        0x48, 0x89, 0xd0, // mov rax, rdx
        0x48, 0xc1, 0xe8, 63, // shr rax, 63
        0x48, 0x01, 0xc2, // add rdx, rax
    ];
    const RETURN_RDX: &[u8] = &[0x48, 0x89, 0xd0, 0xc3]; // mov rax, rdx; ret

    fn plan(prefix: &[u8], suffix: &[u8]) -> Divisions {
        let bytes = [prefix, suffix].concat();
        plan_lifted(&lift(&bytes))
    }

    fn lift(bytes: &[u8]) -> ir::Function {
        let decoded = disasm::disassemble_recursive(bytes, VA, &[VA], 64);
        ir::lift_function(None, VA, &decoded, Vec::new(), Cancellation::NEVER).unwrap()
    }

    fn plan_lifted(function: &ir::Function) -> Divisions {
        let cancel = Cancellation::NEVER;
        let layout = Layout::new(function, cancel).unwrap();
        let ssa = Ssa::build(&layout, cancel).unwrap();
        Divisions::collect(&layout, &ssa, None, cancel).unwrap()
    }

    #[test]
    fn a_proved_quotient_elides_only_dead_outputs() {
        let plain_return = [0x48, 0x89, 0xd0, 0xc3]; // mov rax, rdx; ret
        let accepted = plan(QUOTIENT, &plain_return);
        let quotient = &accepted.ends[&(VA + 13)];
        assert_eq!(quotient.divisor, Divisor::Constant(10));
        assert_eq!(quotient.removed, [VA, VA + 10]);

        // The quotient proof still holds, but RAX's low product is live.
        assert!(plan(QUOTIENT, &[0x48, 0x01, 0xd0, 0xc3]).ends.is_empty());

        // SETB also consumes the final shift's carry flag.
        assert!(
            plan(
                QUOTIENT,
                &[0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0x48, 0x01, 0xd0, 0xc3]
            )
            .ends
            .is_empty()
        );

        let mut near_miss = QUOTIENT.to_vec();
        near_miss[2] = 0xcc;
        // The last shift still has its own unsigned /8 meaning.
        assert!(!plan(&near_miss, &plain_return).represents(VA + 10));
    }

    #[test]
    fn reciprocal_fold_retains_an_interleaved_dividend_multiply() {
        let accepted = plan(&SCHEDULED_SIGNED, RETURN_RDX);
        let quotient = &accepted.ends[&(VA + 34)];
        assert_eq!(quotient.divisor, Divisor::Constant(2047));
        assert!(quotient.signed);
        assert_eq!(quotient.dividend.parent, Gpr::R8);
        assert_eq!(quotient.dividend_at, VA + 17);
        assert!(quotient.removed.contains(&VA));
        assert!(quotient.removed.contains(&(VA + 17)));
        assert!(!accepted.represents(VA + 10));

        for (offset, replacement) in [
            (12, 0xc0), // imul reads the magic register
            (12, 0xc9), // imul writes r9 instead of r8
            (10, 0x44), // imul writes r8d instead of r8
        ] {
            let mut refused = SCHEDULED_SIGNED;
            refused[offset] = replacement;
            assert!(!plan(&refused, RETURN_RDX).represents(VA + 17));
        }
        for target in [10, 17] {
            let bypass = [&[0x74, target][..], &SCHEDULED_SIGNED].concat();
            assert!(!plan(&bypass, RETURN_RDX).represents(VA + 19));
        }
        let live_rax = [0x48, 0x31, 0xd0, 0xc3]; // xor rax, rdx; ret
        assert!(!plan(&SCHEDULED_SIGNED, &live_rax).represents(VA + 17));
        let live_flag = [0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0x48, 0x01, 0xd0, 0xc3];
        assert!(!plan(&SCHEDULED_SIGNED, &live_flag).represents(VA + 17));

        let mut from_rdx = SCHEDULED_SIGNED;
        from_rdx[12] = 0xc2; // imul r8, rdx, 32767
        assert_eq!(
            plan(&from_rdx, RETURN_RDX).ends[&(VA + 34)].divisor,
            Divisor::Constant(2047)
        );
    }

    #[test]
    fn scheduled_remainder_requires_the_multiplied_dividend() {
        let suffix = [
            0x48, 0x69, 0xc2, 0xff, 0x07, 0, 0, // imul rax, rdx, 2047
            0x49, 0x29, 0xc0, // sub r8, rax
            0x4c, 0x89, 0xc0, // mov rax, r8
            0x48, 0x01, 0xc8, 0xc3, // add rax, rcx; ret
        ];
        let accepted = plan(&SCHEDULED_SIGNED, &suffix);
        let remainder = &accepted.ends[&(VA + 44)];
        assert_eq!(remainder.divisor, Divisor::Constant(2047));
        assert!(remainder.remainder && remainder.signed);
        assert!(!accepted.represents(VA + 10));

        let from_input = [
            &suffix[..7],
            &[0x48, 0x29, 0xc1, 0x48, 0x89, 0xc8, 0xc3], // sub rcx, rax; mov rax, rcx; ret
        ]
        .concat();
        let quotient = plan(&SCHEDULED_SIGNED, &from_input);
        assert_eq!(quotient.ends.len(), 1);
        assert!(!quotient.ends[&(VA + 34)].remainder);
    }

    #[test]
    fn scheduled_unsigned_quotients_cover_direct_and_corrected_products() {
        let accumulator = [
            0x49, 0xb9, 0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // mov r9, magic
            0x48, 0x69, 0xc1, 0xff, 0x7f, 0, 0, // imul rax, rcx, 32767
            0x49, 0xf7, 0xe1, // mul r9
            0x48, 0xc1, 0xea, 3, // shr rdx, 3
        ];
        let high_register = [
            0x48, 0xb8, 0xcd, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // mov rax, magic
            0x48, 0x69, 0xd1, 0xff, 0x7f, 0, 0, // imul rdx, rcx, 32767
            0x48, 0xf7, 0xe2, // mul rdx
            0x48, 0xc1, 0xea, 3, // shr rdx, 3
        ];
        let add_fixup = [
            0x48, 0xb8, 0x93, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, // mov rax, magic
            0x4c, 0x69, 0xc1, 0xff, 0x7f, 0, 0, // imul r8, rcx, 32767
            0x49, 0xf7, 0xe0, // mul r8
            0x4c, 0x89, 0xc0, // mov rax, r8
            0x48, 0x29, 0xd0, // sub rax, rdx
            0x48, 0xd1, 0xe8, // shr rax, 1
            0x48, 0x01, 0xd0, // add rax, rdx
            0x48, 0xc1, 0xe8, 2, 0xc3, // shr rax, 2; ret
        ];
        for (bytes, suffix, dividend, divisor, end) in [
            (&accumulator[..], RETURN_RDX, Gpr::Rax, 10, 20),
            (&high_register[..], RETURN_RDX, Gpr::Rdx, 10, 20),
            (&add_fixup[..], &[][..], Gpr::R8, 7, 32),
        ] {
            let accepted = plan(bytes, suffix);
            let fold = &accepted.ends[&(VA + end)];
            assert_eq!(fold.divisor, Divisor::Constant(divisor));
            assert_eq!(fold.dividend.parent, dividend);
            assert!(!fold.signed && !fold.remainder);
            assert!(!accepted.represents(VA + 10));
        }
        let signed_accumulator = [
            0x49, 0xb9, 0x01, 0x01, 0x08, 0x40, 0, 0x02, 0x10, 0x80, // mov r9, magic
            0x48, 0x69, 0xc1, 0xff, 0x7f, 0, 0, // imul rax, rcx, 32767
            0x49, 0xf7, 0xe9, // imul r9 overwrites the accumulator
            0x48, 0x01, 0xc2, // add rdx, rax reads the low product
        ];
        let wrong_correction = [&signed_accumulator[..], &SCHEDULED_SIGNED[23..]].concat();
        assert!(!plan(&wrong_correction, RETURN_RDX).represents(VA + 17));
    }

    #[test]
    fn scheduled_signed_quotients_keep_narrow_writes_and_their_later_uses() {
        let w32 = [
            0xb8, 0x93, 0x24, 0x49, 0x92, // mov eax, magic
            0x44, 0x69, 0xc1, 0xff, 0x7f, 0, 0, // imul r8d, ecx, 32767
            0x41, 0xf7, 0xe8, // imul r8d
            0x44, 0x01, 0xc2, // add edx, r8d
            0xc1, 0xfa, 2, // sar edx, 2
            0x89, 0xd0, // mov eax, edx
            0xc1, 0xe8, 31, // shr eax, 31
            0x01, 0xc2, // add edx, eax
            0x89, 0xd0, 0x4c, 0x01, 0xc0, 0xc3, // mov eax, edx; add rax, r8; ret
        ];
        let w16 = [
            0x66, 0xb8, 0x4a, 0x92, // mov ax, magic
            0x66, 0x44, 0x69, 0xc1, 0xff, 0x7f, // imul r8w, cx, 32767
            0x66, 0x41, 0xf7, 0xe8, // imul r8w
            0x66, 0x44, 0x01, 0xc2, // add dx, r8w
            0x66, 0xc1, 0xfa, 2, // sar dx, 2
            0x66, 0x89, 0xd0, // mov ax, dx
            0x66, 0xc1, 0xe8, 15, // shr ax, 15
            0x66, 0x01, 0xc2, // add dx, ax
            0x0f, 0xb7, 0xc2, 0x4c, 0x01, 0xc0, 0xc3, // movzx eax, dx; add rax, r8; ret
        ];
        for (bytes, width, imul, end) in
            [(&w32[..], Width::W32, 5, 26), (&w16[..], Width::W16, 4, 29)]
        {
            let accepted = plan(bytes, &[]);
            let fold = &accepted.ends[&(VA + end)];
            assert_eq!(fold.divisor, Divisor::Constant(7));
            assert_eq!(fold.dividend.parent, Gpr::R8);
            assert_eq!(fold.dividend.part.width(), width);
            assert!(fold.signed);
            assert!(!accepted.represents(VA + imul));
        }
    }

    #[test]
    fn scheduled_reciprocals_refuse_other_interleavings() {
        let initialize_r8 = &[0x49, 0x89, 0xc8][..]; // mov r8, rcx
        let magic = &SCHEDULED_SIGNED[..10];
        let dividend = &SCHEDULED_SIGNED[10..17];
        let tail = &SCHEDULED_SIGNED[17..];
        for (before, first, second) in [
            (&[][..], dividend, &[0x90][..]), // nop after the dividend
            (&[][..], &[0x90][..], dividend), // nop before the dividend
            (&[][..], &[0x4c, 0x69, 0xca, 3, 0, 0, 0][..], dividend), // second multiply
            (&[][..], &[0x49, 0x89, 0xc9][..], dividend), // mov r9, rcx
            (initialize_r8, &[0x4c, 0x0f, 0xaf, 0xc1][..], &[][..]), // imul r8, rcx
            (initialize_r8, &[0x49, 0x01, 0xc8][..], &[][..]), // add r8, rcx
            (&[][..], &[0x4c, 0x8d, 0x04, 0x49][..], &[][..]), // lea r8, [rcx+rcx*2]
        ] {
            let prefix = [before, magic, first, second].concat();
            let wide = VA + prefix.len() as u64;
            let code = [prefix.as_slice(), tail].concat();
            assert!(!plan(&code, RETURN_RDX).represents(wide));
        }
    }

    #[test]
    fn remainder_requires_the_same_dividend_and_the_proved_divisor() {
        let remainder = [
            0x48, 0x8d, 0x04, 0x92, // lea rax, [rdx+rdx*4]
            0x48, 0x01, 0xc0, // add rax, rax
            0x48, 0x29, 0xc1, // sub rcx, rax
            0x48, 0x89, 0xc8, 0xc3, // mov rax, rcx; ret
        ];
        let accepted = plan(QUOTIENT, &remainder);
        let result = &accepted.ends[&(VA + QUOTIENT.len() as u64 + 7)];
        assert_eq!(result.divisor, Divisor::Constant(10));
        assert!(result.remainder);

        let mut wrong_scale = remainder;
        wrong_scale[3] = 0x52; // lea rax, [rdx+rdx*2]
        let mut wrong_dividend = remainder;
        wrong_dividend[7] = 0x49; // sub r8, rax
        wrong_dividend[9] = 0xc0;
        let live_quotient = [
            &remainder[..10],
            &[0x48, 0x01, 0xd1], // add rcx, rdx
            &remainder[10..],
        ]
        .concat();
        for code in [
            wrong_scale.as_slice(),
            wrong_dividend.as_slice(),
            &live_quotient,
        ] {
            let folds = plan(QUOTIENT, code);
            assert_eq!(folds.ends.len(), 1);
            assert!(!folds.ends.values().next().unwrap().remainder);
        }
    }

    #[test]
    fn bit_reset_is_remainder_only_for_the_top_bit_and_dead_carry() {
        let top_bit = [0x0f, 0xba, 0xf0, 31]; // btr eax, 31
        let result = plan(&top_bit, &[0xc3]);
        let fold = &result.ends[&VA];
        assert_eq!(fold.divisor, Divisor::Constant(1 << 31));
        assert!(!fold.signed && fold.remainder);

        let carry = [0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]; // setb al; movzx eax, al; ret
        assert!(plan(&top_bit, &carry).ends.is_empty());
        assert!(plan(&[0x0f, 0xba, 0xf0, 30], &[0xc3]).ends.is_empty());
    }

    #[test]
    fn power_of_two_folds_check_signed_bias_and_live_flags() {
        let quotient = [
            0x8b, 0xc1, // mov eax, ecx
            0x99, // cdq
            0x83, 0xe2, 7, // and edx, 7
            0x03, 0xc2, // add eax, edx
            0xc1, 0xf8, 3, // sar eax, 3
            0xc3,
        ];
        let full = plan(&quotient, &[]);
        let fold = &full.ends[&(VA + 8)];
        assert_eq!(fold.proof, "power_of_two");
        assert_eq!(fold.divisor, Divisor::Constant(8));
        assert!(fold.signed && !fold.remainder);

        let mut wrong_mask = quotient;
        wrong_mask[5] = 3;
        let wrong_sign_source = [
            &quotient[..3],
            &[0x41, 0x8b, 0xc0], // mov eax, r8d
            &quotient[3..],
        ]
        .concat();
        for bytes in [
            wrong_mask.as_slice(),
            &wrong_sign_source,
            &[0x8b, 0xc1, 0xc1, 0xf8, 3, 0xc3], // uncorrected signed shift
        ] {
            assert!(plan(bytes, &[]).ends.values().all(|fold| !fold.signed));
        }

        let shift = [0x48, 0xc1, 0xe9, 3]; // shr rcx, 3
        let uses_carry = [0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]; // setb al; movzx eax, al; ret
        assert!(plan(&shift, &uses_carry).ends.is_empty());
        let plain_return = [0x48, 0x8b, 0xc1, 0xc3];
        assert_eq!(
            plan(&shift, &plain_return).ends[&VA].divisor,
            Divisor::Constant(8)
        );
        assert!(plan(&[0x83, 0xe1, 0x05], &plain_return).ends.is_empty());
    }

    #[test]
    fn hardware_divides_use_only_the_live_half_of_a_proved_dividend() {
        let unsigned = [
            0x8b, 0xc1, // mov eax, ecx
            0x31, 0xd2, // xor edx, edx
            0xb9, 7, 0, 0, 0, // mov ecx, 7
            0xf7, 0xf1, // div ecx
        ];
        let quotient = plan(&unsigned, &[0xc3]);
        let fold = &quotient.ends[&(VA + 9)];
        assert_eq!(fold.proof, "constant_divisor_and_proved_high_half");
        assert_eq!(fold.divisor, Divisor::Constant(7));
        assert_eq!((fold.signed, fold.remainder), (false, false));
        assert_eq!(fold.operand_origins, [Some(VA + 4), Some(VA + 2)]);

        let signed = [
            0x48, 0x89, 0xc8, // mov rax, rcx
            0x48, 0x99, // cqo
            0x48, 0xc7, 0xc1, 0xfb, 0xff, 0xff, 0xff, // mov rcx, -5
            0x48, 0xf7, 0xf9, // idiv rcx
        ];
        let remainder = plan(&signed, &[0x48, 0x89, 0xd0, 0xc3]); // mov rax, rdx; ret
        let fold = &remainder.ends[&(VA + 12)];
        assert_eq!(fold.divisor, Divisor::Constant(-5));
        assert_eq!(fold.removed, [VA + 3]);
        assert_eq!((fold.signed, fold.remainder), (true, true));
        assert_eq!(fold.operand_origins, [Some(VA + 5), None]);
    }

    #[test]
    fn signed_divisor_literals_keep_a_signed_type_at_integer_boundaries() {
        assert_eq!(
            divisor_literal(Width::W32, i128::from(i32::MIN), true),
            "(-2147483647 - 1)"
        );
        assert_eq!(
            divisor_literal(Width::W64, i128::from(i32::MIN), true),
            "-2147483648LL"
        );
        assert_eq!(
            divisor_literal(Width::W64, -3000000000, true),
            "-3000000000LL"
        );
        assert_eq!(
            divisor_literal(Width::W64, i128::from(i64::MIN), true),
            "(-9223372036854775807LL - 1)"
        );
    }

    #[test]
    fn hardware_divides_preserve_possible_faults_and_other_outputs() {
        let setup = [0x8b, 0xc1, 0x99, 0xb9, 3, 0, 0, 0]; // mov eax, ecx; cdq; mov ecx, 3
        let divide = [0xf7, 0xf9]; // idiv ecx
        let both = plan(&setup, &[0xf7, 0xf9, 0x01, 0xd0, 0xc3]); // add eax, edx; ret
        let (quotient, remainder) = ir::accumulator_halves(Width::W32);
        assert_eq!(both.ends[&(VA + 8)].result, Some(quotient));
        assert_eq!(both.ends[&(VA + 8)].paired_remainder, Some(remainder));
        for (divide_offset, end) in [
            (8, [divide.as_slice(), &[0x0f, 0x92, 0xc0, 0xc3]].concat()), // setb al
            (10, [&[0x8b, 0xc1], divide.as_slice(), &[0xc3]].concat()),   // rewrite the low half
        ] {
            let refused = plan(&setup, &end);
            assert!(!refused.represents(VA + divide_offset));
            assert!(!refused.removes(VA + 2));
        }
        let mut unsafe_setup = setup;
        for divisor in [0_i32, -1] {
            unsafe_setup[4..8].copy_from_slice(&divisor.to_le_bytes());
            assert!(plan(&unsafe_setup, &[0xf7, 0xf9, 0xc3]).ends[&(VA + 8)].checked);
        }
        // With a proved zero high half, only the runtime divisor can fault.
        let explicit = plan(&setup, &[0xf7, 0xf1, 0xc3]);
        assert!(explicit.ends[&(VA + 8)].checked);
        assert_eq!(explicit.ends[&(VA + 8)].high, Some(remainder));
        assert!(plan(&[0x8b, 0xc1, 0x31, 0xd2], &[0xf7, 0xf1, 0xc3]).ends[&(VA + 4)].checked);
        let dead = plan(&unsafe_setup, &[0xf7, 0xf9, 0x33, 0xc0, 0xc3]);
        assert!(dead.ends[&(VA + 8)].checked);
        assert!(dead.ends[&(VA + 8)].result.is_none());
    }

    #[test]
    fn guarded_unsigned_remainder_requires_both_edges_into_the_loop() {
        let gcd = [
            0x4c, 0x8b, 0xc2, // mov r8, rdx
            0x48, 0x85, 0xd2, // test rdx, rdx
            0x74, 0x1b, // je exit
            0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0, // nop
            0x33, 0xd2, // loop: xor edx, edx
            0x48, 0x8b, 0xc1, // mov rax, rcx
            0x49, 0xf7, 0xf0, // div r8
            0x49, 0x8b, 0xc8, // mov rcx, r8
            0x4c, 0x8b, 0xc2, // mov r8, rdx
            0x48, 0x85, 0xd2, // test rdx, rdx
            0x75, 0xed, // jne loop
            0x48, 0x8b, 0xc1, 0xc3, // exit: mov rax, rcx; ret
        ];
        let fold = &plan(&gcd, &[]).ends[&(VA + 0x15)];
        assert_eq!(fold.proof, "guarded_divisor_and_proved_high_half");
        assert!(fold.remainder && !fold.signed);
        assert!(matches!(fold.divisor, Divisor::Register(register) if register.parent == Gpr::R8));

        for (byte, replacement) in [
            (0x06, 0x75), // allow a zero divisor on the first iteration
            (0x21, 0x74), // allow one on the back edge
            (0x1d, 0xc7), // copy unrelated RDI while testing RDX
            (0x15, 0x41), // a nonzero full register may have a zero low half
        ] {
            let mut changed = gcd;
            changed[byte] = replacement;
            assert!(plan(&changed, &[]).ends[&(VA + 0x15)].checked, "{byte:#x}");
        }
    }

    #[test]
    fn nonzero_guard_checks_the_value_before_the_divisor_copy() {
        let guarded = [
            0x85, 0xd2, // test edx, edx
            0x74, 0x0b, // je zero
            0x44, 0x8b, 0xc2, // mov r8d, edx
            0x8b, 0xc1, // mov eax, ecx
            0x33, 0xd2, // xor edx, edx
            0x41, 0xf7, 0xf0, 0xc3, // div r8d; ret
            0x33, 0xc0, 0xc3, // zero: xor eax, eax; ret
        ];
        assert!(!plan(&guarded, &[]).ends[&(VA + 11)].checked);
        let changed = [
            &guarded[..2],
            &[0x41, 0x8b, 0xd1], // mov edx, r9d; flags still describe old EDX
            &guarded[2..],
        ]
        .concat();
        assert!(plan(&changed, &[]).ends[&(VA + 14)].checked);
    }

    #[test]
    fn guarded_signed_division_requires_a_dividend_that_cannot_be_the_minimum() {
        let product = [
            0x45, 0x85, 0xc0, // test r8d, r8d
            0x74, 0x13, // je zero
            0x48, 0x63, 0xc1, // movsxd rax, ecx
            0x48, 0x63, 0xca, // movsxd rcx, edx
            0x48, 0x0f, 0xaf, 0xc1, // imul rax, rcx
            0x49, 0x63, 0xc8, // movsxd rcx, r8d
            0x48, 0x99, // cqo
            0x48, 0xf7, 0xf9, 0xc3, // idiv rcx; ret
            0x33, 0xc0, 0xc3, // zero: xor eax, eax; ret
        ];
        let fold = &plan(&product, &[]).ends[&(VA + 20)];
        assert!(fold.signed && !fold.remainder);
        assert!(matches!(fold.divisor, Divisor::Register(register) if register.parent == Gpr::Rcx));

        let mut wide = product;
        wide[5..8].copy_from_slice(&[0x48, 0x89, 0xc8]); // mov rax, rcx
        assert!(plan(&wide, &[]).ends[&(VA + 20)].checked);
        let mut unguarded = product;
        unguarded[3] = 0x75;
        assert!(plan(&unguarded, &[]).ends[&(VA + 20)].checked);
    }

    #[test]
    fn stack_divisor_requires_the_same_unchanged_slot_on_the_nonzero_edge() {
        let guarded = [
            0x89, 0x54, 0x24, 0x10, // mov [rsp+16], edx
            0x83, 0x7c, 0x24, 0x10, 0, // cmp dword ptr [rsp+16], 0
            0x74, 0x09, // je zero
            0x8b, 0xc1, // mov eax, ecx
            0x33, 0xd2, // xor edx, edx
            0xf7, 0x74, 0x24, 0x10, 0xc3, // div dword ptr [rsp+16]; ret
            0x33, 0xc0, 0xc3, // zero: xor eax, eax; ret
        ];
        let fold = &plan(&guarded, &[]).ends[&(VA + 0xf)];
        assert_eq!(fold.divisor, Divisor::Stack);
        let proof = fold.stack_guard.unwrap();
        assert_eq!((proof.compare, proof.branch, proof.read), (1, 2, 5));
        assert_eq!(proof.width, Width::W32);

        for (at, replacement) in [
            (0x08, 1),    // comparison to a value other than zero
            (0x09, 0x75), // the divide can be reached on the zero edge
            (0x12, 0x18), // reload from a different slot
        ] {
            let mut changed = guarded;
            changed[at] = replacement;
            assert!(plan(&changed, &[]).ends[&(VA + 0xf)].checked, "{at:#x}");
        }

        // A direct edge bypasses the instruction that zeroes the high half.
        let mut unknown_high_half = guarded;
        unknown_high_half[0x0a] = 0x04;
        let fallback = &plan(&unknown_high_half, &[]).ends[&(VA + 0xf)];
        assert!(fallback.checked && fallback.high.is_some() && fallback.stack_guard.is_none());

        let mut unknown_store = guarded;
        unknown_store[0x0b..0x0d].copy_from_slice(&[0x89, 0x08]); // mov [rax], ecx
        assert!(plan(&unknown_store, &[]).ends[&(VA + 0xf)].checked);
    }

    #[test]
    fn stack_guard_proves_the_exact_signed_reload() {
        let mut guarded = [
            0x44, 0x89, 0x44, 0x24, 0x18, // mov [rsp+24], r8d
            0x83, 0x7c, 0x24, 0x18, 0, // cmp dword ptr [rsp+24], 0
            0x74, 0x15, // je zero
            0x48, 0x63, 0xc1, // movsxd rax, ecx
            0x48, 0x63, 0xca, // movsxd rcx, edx
            0x48, 0x0f, 0xaf, 0xc1, // imul rax, rcx
            0x48, 0x63, 0x4c, 0x24, 0x18, // movsxd rcx, dword ptr [rsp+24]
            0x48, 0x99, // cqo
            0x48, 0xf7, 0xf9, 0xc3, // idiv rcx; ret
            0x33, 0xc0, 0xc3, // zero: xor eax, eax; ret
        ];
        let fold = &plan(&guarded, &[]).ends[&(VA + 0x1d)];
        let proof = fold.stack_guard.unwrap();
        assert!(fold.signed);
        assert_eq!((proof.compare, proof.branch, proof.read), (1, 2, 6));
        assert_eq!(proof.width, Width::W32);
        assert!(matches!(fold.divisor, Divisor::Register(register) if register.parent == Gpr::Rcx));

        guarded[0x1a] = 0x10;
        assert!(plan(&guarded, &[]).ends[&(VA + 0x1d)].checked);
    }

    #[test]
    fn hardware_divides_only_elide_a_proved_high_half() {
        let cases: &[(&str, &[u8], Option<bool>)] = &[
            (
                "sign extension replaced on one path",
                &[
                    0x8b, 0xc1, 0x99, 0x85, 0xc9, 0x74, 0x02, 0x33, 0xd2, 0xb9, 3, 0, 0, 0, 0xf7,
                    0xf9, 0xc3,
                ],
                None,
            ),
            (
                "zero high half on only one path",
                &[
                    0x8b, 0xc1, 0x85, 0xc9, 0x74, 0x02, 0x33, 0xd2, 0xb9, 3, 0, 0, 0, 0xf7, 0xf1,
                    0xc3,
                ],
                Some(true),
            ),
            (
                "partial low-half write after sign extension",
                &[
                    0x8b, 0xc1, 0x99, 0xb0, 3, 0xb9, 3, 0, 0, 0, 0xf7, 0xf9, 0xc3,
                ],
                None,
            ),
            (
                "partial high-half write after sign extension",
                &[
                    0x8b, 0xc1, 0x99, 0xb2, 0, 0xb9, 3, 0, 0, 0, 0xf7, 0xf9, 0xc3,
                ],
                None,
            ),
            (
                "partial nonzero high-half write after zero",
                &[
                    0x8b, 0xc1, 0x33, 0xd2, 0xb2, 1, 0xb9, 3, 0, 0, 0, 0xf7, 0xf1, 0xc3,
                ],
                Some(true),
            ),
            (
                "conditional write into the high half",
                &[
                    0x8b, 0xc1, 0x33, 0xd2, 0x85, 0xc9, 0x0f, 0x45, 0xd1, 0xb9, 3, 0, 0, 0, 0xf7,
                    0xf1, 0xc3,
                ],
                Some(true),
            ),
            (
                "another instruction reads the sign half",
                &[
                    0x8b, 0xc1, 0x99, 0xb9, 3, 0, 0, 0, 0x41, 0x89, 0xd0, 0xf7, 0xf9, 0x44, 0x01,
                    0xc0, 0xc3,
                ],
                None,
            ),
            (
                "sign extension computed before the actual dividend",
                &[0x99, 0x8b, 0xc1, 0xb9, 3, 0, 0, 0, 0xf7, 0xf9, 0xc3],
                None,
            ),
            (
                "divisor loaded from memory",
                &[0x8b, 0xc2, 0x33, 0xd2, 0xf7, 0x31, 0xc3],
                Some(false),
            ),
            (
                "CBW followed by a new AL",
                &[0x8a, 0xc1, 0x66, 0x98, 0xb0, 3, 0xf6, 0xfa, 0xc3],
                None,
            ),
            (
                "CBW changes the divisor's effective address",
                &[0x8a, 0xc1, 0x66, 0x98, 0xf6, 0x38, 0xc3],
                None,
            ),
        ];
        for &(case, bytes, explicit_high) in cases {
            let function = lift(bytes);
            let mut divides = function.instructions.iter().filter(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::SignedDivide { .. } | Operation::UnsignedDivide { .. }
                )
            });
            let divide = divides
                .next()
                .unwrap_or_else(|| panic!("missing divide: {case}"));
            assert!(divides.next().is_none(), "multiple divides: {case}");
            let planned = plan_lifted(&function);
            assert_eq!(
                planned.ends.get(&divide.source.va).map(|fold| {
                    assert!(fold.checked, "{case}");
                    fold.high.is_some()
                }),
                explicit_high,
                "{case}"
            );
            assert!(planned.removed.is_empty(), "{case}");
        }
    }
}
