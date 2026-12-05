//! Solve scalar type constraints on exact register definitions.

use super::facts::{SubjectKey, key};
use super::{Evidence, FactKind, FactReport, ScalarKind, Shape, Strength, Subject};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{RegisterFlow, VarAnchor};
use crate::ir::flow::{Definition, Layout, Ssa, written_register};
use crate::ir::{Gpr, Operation, RegisterPart, Source, Width};
use crate::types::{Sign, print::integer_spelling};
use crate::win32_api::ImportCall;
use std::collections::{BTreeMap, BTreeSet};

const ARG_REGS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueType {
    Signed,
    Unsigned,
    Pointer,
}

impl ValueType {
    pub(crate) fn spelling(self, width: Width) -> Option<&'static str> {
        match self {
            Self::Pointer => (width == Width::W64).then_some("void *"),
            Self::Signed => integer_spelling((width.bits() / 8) as u8, Sign::Signed),
            Self::Unsigned => integer_spelling((width.bits() / 8) as u8, Sign::Unsigned),
        }
    }

    fn prototype(name: &str) -> Option<(Width, Self)> {
        use ValueType::{Pointer, Signed, Unsigned};
        use Width::{W8, W16, W32, W64};
        Some(match name {
            "int8_t" => (W8, Signed),
            "uint8_t" => (W8, Unsigned),
            "int16_t" => (W16, Signed),
            "uint16_t" => (W16, Unsigned),
            "int32_t" | "BOOL" | "HRESULT" => (W32, Signed),
            "uint32_t" | "WIN32_ERROR" => (W32, Unsigned),
            "int64_t" | "intptr_t" => (W64, Signed),
            "uint64_t" | "uintptr_t" => (W64, Unsigned),
            "PSTR" | "PCSTR" | "PWSTR" | "PCWSTR" => (W64, Pointer),
            _ if name.ends_with('*') => (W64, Pointer),
            _ => return None,
        })
    }

    fn bit(self) -> u8 {
        match self {
            Self::Signed => 1,
            Self::Unsigned => 2,
            Self::Pointer => 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DeclaredValue {
    pub(crate) width: Width,
    pub(crate) ty: ValueType,
}

/// A matched prototype for an ordinary Win64 procedure. Unknown parameter
/// types retain their positions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeclaredSignature {
    pub(crate) parameters: Vec<Option<DeclaredValue>>,
    pub(crate) result: Option<DeclaredValue>,
}

type Node = (SubjectKey, u16);

fn node(subject: Subject, width: Width) -> Node {
    (key(subject), width.bits() as u16)
}

#[derive(Clone, Copy, Default)]
struct Constraint {
    prototype: u8,
    observed: u8,
}

impl Constraint {
    fn merge(&mut self, other: Self) {
        self.prototype |= other.prototype;
        self.observed |= other.observed;
    }

    fn resolved(self, include_observed: bool) -> Option<ValueType> {
        let bits = if self.prototype == 0 && include_observed {
            self.observed
        } else {
            self.prototype
        };
        match bits {
            1 => Some(ValueType::Signed),
            2 => Some(ValueType::Unsigned),
            4 => Some(ValueType::Pointer),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(crate) struct Types {
    hints: BTreeMap<Node, Constraint>,
    returns: Vec<Subject>,
}

impl Types {
    pub(crate) fn get(
        &self,
        subject: Subject,
        width: Width,
        include_observed: bool,
    ) -> Option<ValueType> {
        self.hints
            .get(&node(subject, width))?
            .resolved(include_observed)
    }

    pub(crate) fn result(&self, width: Width, include_observed: bool) -> Option<ValueType> {
        let (&first, rest) = self.returns.split_first()?;
        let ty = self.get(first, width, include_observed)?;
        rest.iter()
            .all(|&subject| self.get(subject, width, include_observed) == Some(ty))
            .then_some(ty)
    }
}

fn exact_register(subject: Subject) -> bool {
    matches!(
        subject,
        Subject::Variable {
            anchor: VarAnchor::Argument { .. } | VarAnchor::Register { .. }
        } | Subject::RegisterVa { .. }
    )
}

pub(crate) fn recover(
    report: &FactReport,
    layout: &Layout<'_>,
    ssa: &Ssa,
    imports: &BTreeMap<u64, ImportCall>,
    declared: Option<&DeclaredSignature>,
    cancel: Cancellation<'_>,
) -> Result<Types, Cancelled> {
    cancel.check()?;
    if report.partial || report.budget_exhausted || layout.overlapping {
        return Ok(Types::default());
    }
    let mut seeds = Vec::new();
    for (index, parameter) in declared
        .into_iter()
        .flat_map(|signature| signature.parameters.iter())
        .take(ARG_REGS.len())
        .enumerate()
    {
        if let Some(parameter) = parameter {
            seeds.push((
                VarAnchor::Argument {
                    position: index as u8 + 1,
                }
                .into(),
                parameter.width,
                parameter.ty,
            ));
        }
    }
    for (&va, import) in imports {
        cancel.check()?;
        if import.prototype.variadic
            || !matches!(
                import.prototype.calling_convention.as_str(),
                "winapi" | "cdecl"
            )
        {
            continue;
        }
        let Some(at) = layout.index(va) else {
            continue;
        };
        for (register, parameter) in ARG_REGS.into_iter().zip(&import.prototype.parameters) {
            let Some((width, ty)) = ValueType::prototype(&parameter.ty) else {
                continue;
            };
            if parameter.enum_key.is_some() {
                continue;
            }
            let Some(definition) = ssa.register(at, register) else {
                continue;
            };
            let subject = match definition {
                Definition::Entry => {
                    let position = ARG_REGS.iter().position(|&arg| arg == register);
                    position.map(|index| {
                        VarAnchor::Argument {
                            position: index as u8 + 1,
                        }
                        .into()
                    })
                }
                Definition::Write(write) => {
                    let instruction = &layout.function.instructions[write];
                    written_register(&instruction.operation, register)
                        .filter(|written| {
                            matches!(written.part, RegisterPart::Low32 | RegisterPart::Full64)
                                && written.part.width() == width
                        })
                        .map(|_| register_definition(register, instruction.source))
                }
                Definition::Phi(_) => None,
            };
            if let Some(subject) = subject {
                seeds.push((subject, width, ty));
            }
        }
        if matches!(
            layout.function.instructions[at].operation,
            Operation::Call { .. }
        ) && let Some((width, ty)) = ValueType::prototype(&import.prototype.return_type)
            && matches!(width, Width::W32 | Width::W64)
        {
            seeds.push((register_definition(Gpr::Rax, import.source), width, ty));
        }
    }
    let mut types = solve(report, &seeds, cancel)?;
    let mut returns = 0;
    for (at, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        if matches!(instruction.operation, Operation::Return { .. }) && ssa.flags(at).is_some() {
            returns += 1;
        }
    }
    if types.returns.len() != returns {
        types.returns.clear();
    }
    Ok(types)
}

fn register_definition(gpr: Gpr, source: Source) -> Subject {
    source.rva.map_or(
        Subject::RegisterVa {
            register: gpr,
            va: source.va,
        },
        |rva| {
            VarAnchor::Register {
                gpr,
                first_def_rva: rva,
            }
            .into()
        },
    )
}

fn solve(
    report: &FactReport,
    seeds: &[(Subject, Width, ValueType)],
    cancel: Cancellation<'_>,
) -> Result<Types, Cancelled> {
    cancel.check()?;
    if report.partial || report.budget_exhausted {
        return Ok(Types::default());
    }
    let mut hints = BTreeMap::<Node, Constraint>::new();
    let mut copies = BTreeMap::<Node, Vec<Node>>::new();
    let mut returns = Vec::new();
    for &(subject, width, ty) in seeds {
        cancel.check()?;
        hints.entry(node(subject, width)).or_default().prototype |= ty.bit();
    }
    for fact in &report.facts {
        cancel.check()?;
        if fact.subject == Subject::Return
            && let FactKind::ReturnValue { from } = fact.kind
        {
            returns.push(from);
        }
        if !exact_register(fact.subject) {
            continue;
        }
        let to = key(fact.subject);
        match (fact.kind, fact.evidence) {
            (FactKind::Copy { from, bits }, Evidence::Op { .. })
                if exact_register(from) && matches!(bits, 8 | 16 | 32 | 64) =>
            {
                let from = (key(from), bits);
                let to = (to, bits);
                copies.entry(from).or_default().push(to);
                copies.entry(to).or_default().push(from);
            }
            (
                FactKind::Shape {
                    shape: Shape::Scalar { value },
                    strength: Strength::Observed,
                },
                Evidence::Op { .. },
            ) => {
                let ty = match value.kind {
                    ScalarKind::Signed => ValueType::Signed,
                    ScalarKind::Unsigned => ValueType::Unsigned,
                    _ => continue,
                };
                hints.entry((to, value.bits)).or_default().observed |= ty.bit();
            }
            (FactKind::AddressOf { .. } | FactKind::Field { .. }, _) => {
                hints.entry((to, 64)).or_default().observed |= ValueType::Pointer.bit();
            }
            _ => {}
        }
    }
    let mut visited = BTreeSet::new();
    for &start in copies.keys() {
        if !visited.insert(start) {
            continue;
        }
        let mut component = vec![start];
        let mut merged = Constraint::default();
        let mut at = 0;
        while let Some(&current) = component.get(at) {
            cancel.check()?;
            at += 1;
            merged.merge(hints.get(&current).copied().unwrap_or_default());
            for &next in &copies[&current] {
                if visited.insert(next) {
                    component.push(next);
                }
            }
        }
        for item in component {
            cancel.check()?;
            hints.insert(item, merged);
        }
    }
    Ok(Types { hints, returns })
}

/// A local can use a 32-bit carrier only when all of its definitions
/// explicitly zero the high half and no entry or phi value can reach it.
pub(crate) fn low32_locals(
    layout: &Layout<'_>,
    flow: &RegisterFlow,
    variables: usize,
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    let mut defined = vec![false; variables];
    let mut wide = vec![false; variables];
    for access in &flow.accesses {
        cancel.check()?;
        let Some(write) = access.write else {
            continue;
        };
        let id = write.0 as usize;
        let narrow = layout.index(access.va).is_some_and(|at| {
            let instruction = &layout.function.instructions[at];
            matches!(
                instruction.operation,
                Operation::Move { destination: crate::ir::Location::Register { register }, .. }
                    if register.parent == access.register && register.part == RegisterPart::Low32
            )
        });
        defined[id] |= narrow;
        wide[id] |= !narrow;
    }
    for input in &flow.inputs {
        cancel.check()?;
        wide[input.variable.0 as usize] = true;
    }
    for phi in &flow.phis {
        cancel.check()?;
        wide[phi.variable.0 as usize] = true;
    }
    for (defined, wide) in defined.iter_mut().zip(wide) {
        *defined &= !wide;
    }
    Ok(defined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::types::{Fact, Rule, Scalar};

    const ARGUMENT: Subject = Subject::Variable {
        anchor: VarAnchor::Argument { position: 1 },
    };
    const LOCAL: Subject = Subject::RegisterVa {
        register: Gpr::Rax,
        va: 42,
    };
    const SOURCE: Source = Source {
        va: 42,
        rva: None,
        byte_len: 1,
    };

    fn fact_report(bits: u16) -> FactReport {
        FactReport {
            facts: vec![
                Fact {
                    subject: LOCAL,
                    kind: FactKind::Copy {
                        from: ARGUMENT,
                        bits,
                    },
                    evidence: Evidence::Op {
                        source: SOURCE,
                        rule: Rule::Move,
                    },
                },
                Fact {
                    subject: LOCAL,
                    kind: FactKind::Shape {
                        shape: Shape::Scalar {
                            value: Scalar {
                                kind: ScalarKind::Signed,
                                bits: 32,
                            },
                        },
                        strength: Strength::Observed,
                    },
                    evidence: Evidence::Op {
                        source: SOURCE,
                        rule: Rule::Compare,
                    },
                },
            ],
            partial: false,
            budget_exhausted: false,
        }
    }

    #[test]
    fn exact_copy_propagates_but_different_width_and_phi_do_not() {
        let mut report = fact_report(32);
        let hints = solve(&report, &[], Cancellation::NEVER).unwrap();
        assert_eq!(
            hints.get(ARGUMENT, Width::W32, true),
            Some(ValueType::Signed)
        );
        assert_eq!(hints.get(ARGUMENT, Width::W32, false), None);

        report.facts[0].kind = FactKind::Copy {
            from: ARGUMENT,
            bits: 64,
        };
        let hints = solve(&report, &[], Cancellation::NEVER).unwrap();
        assert_eq!(hints.get(ARGUMENT, Width::W32, true), None);

        report.facts[0].kind = FactKind::PhiInput {
            from: ARGUMENT,
            predecessor: None,
        };
        let hints = solve(&report, &[], Cancellation::NEVER).unwrap();
        assert_eq!(hints.get(ARGUMENT, Width::W32, true), None);
    }

    #[test]
    fn conflicting_prototypes_fail_closed_and_budget_discards_hints() {
        let mut report = fact_report(32);
        let seeds = [(ARGUMENT, Width::W32, ValueType::Unsigned)];
        let hints = solve(&report, &seeds, Cancellation::NEVER).unwrap();
        assert_eq!(
            hints.get(LOCAL, Width::W32, true),
            Some(ValueType::Unsigned)
        );

        let conflict = [seeds[0], (LOCAL, Width::W32, ValueType::Signed)];
        let hints = solve(&report, &conflict, Cancellation::NEVER).unwrap();
        assert_eq!(hints.get(ARGUMENT, Width::W32, true), None);

        report.budget_exhausted = true;
        let hints = solve(&report, &seeds, Cancellation::NEVER).unwrap();
        assert_eq!(hints.get(LOCAL, Width::W32, true), None);
        assert!(solve(&report, &seeds, Cancellation::new(&|| true)).is_err());
    }
}
