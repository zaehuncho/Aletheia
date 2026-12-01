//! Bind confirmed Win64 integer calls to typed C hooks.

use super::unsigned_type;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::CRefusal;
use crate::decompile::native::import_targets;
use crate::indirect::Kind;
use crate::ir::calls::{CallSite, INTEGER_CALL_CLOBBERS as CLOBBERED, PointerMemory, ValueOrigin};
use crate::ir::flow::Layout;
use crate::ir::frame::StackState;
use crate::ir::liveness::{Control, Effects, Liveness, RegSet};
use crate::ir::{Gpr, Operation, Register, RegisterPart, Target, Width};
use crate::win32_api::ImportCall;
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::decompile) const ARGUMENT_REGISTERS: [Gpr; 4] =
    [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];
pub(super) const MAX_PARAMETERS: usize = 16;
pub(super) const HOME_BYTES: i64 = 32;

#[derive(Clone, Copy)]
pub(super) enum Argument {
    Hole,
    Register(Register),
    Pointer {
        register: Register,
        relocatable_size: Option<u32>,
        nul_terminated_unit: Option<Width>,
        writes_before_read: bool,
    },
    Stack {
        offset: i64,
        width: Width,
    },
}

impl Argument {
    fn width(self) -> Width {
        match self {
            Self::Hole => Width::W64,
            Self::Register(register) | Self::Pointer { register, .. } => register.part.width(),
            Self::Stack { width, .. } => width,
        }
    }
}

pub(super) struct Call {
    pub(super) name: String,
    pub(super) result: Option<RegisterPart>,
    pub(super) arguments: Vec<Argument>,
    pub(super) imported: bool,
    pub(super) pointer_memory: Option<PointerMemory>,
    pub(super) target_setup: Vec<u64>,
    pub(super) tail: bool,
}

impl Call {
    fn recover(site: &CallSite, target: u64) -> Option<Self> {
        if !site.has_closed_integer_proof()
            || site.target_va != target
            || !site.scalar_arguments.is_empty()
            || site.observed_scalar_result.is_some()
        {
            return None;
        }
        let result = match site.observed_result.as_ref()?.width {
            Width::W32 => RegisterPart::Low32,
            Width::W64 => RegisterPart::Full64,
            _ => return None,
        };
        let mut positions = [Argument::Hole; MAX_PARAMETERS];
        let mut arity = 0;
        for input in &site.arguments {
            let index = usize::from(input.position.checked_sub(1)?);
            if ARGUMENT_REGISTERS.get(index) != Some(&input.register.parent)
                || input.register.part == RegisterPart::High8
                || !matches!(positions[index], Argument::Hole)
            {
                return None;
            }
            positions[index] = if input.minimum_object_size.is_some() {
                if input.register.part != RegisterPart::Full64 {
                    return None;
                }
                Argument::Pointer {
                    register: input.register,
                    relocatable_size: input
                        .minimum_object_size
                        .filter(|_| input.relocatable_pointer),
                    nul_terminated_unit: input.nul_terminated_unit,
                    writes_before_read: input.writes_before_read,
                }
            } else {
                Argument::Register(input.register)
            };
            arity = arity.max(index + 1);
        }
        for input in &site.stack_arguments {
            let index = usize::try_from(input.position.checked_sub(1)?).ok()?;
            if !(ARGUMENT_REGISTERS.len()..MAX_PARAMETERS).contains(&index)
                || input.callee_entry_offset != i64::from(input.position as u8) * 8
                || matches!(input.value, ValueOrigin::Unknown)
                || !matches!(positions[index], Argument::Hole)
            {
                return None;
            }
            positions[index] = Argument::Stack {
                offset: input.caller_entry_offset?,
                width: input.width,
            };
            arity = arity.max(index + 1);
        }
        if site.pointer_memory.is_some()
            && !positions
                .iter()
                .any(|argument| matches!(argument, Argument::Pointer { .. }))
        {
            return None;
        }
        Some(Self {
            name: format!("aletheia_call_{:x}", site.target_rva),
            result: Some(result),
            arguments: positions[..arity].to_vec(),
            imported: false,
            pointer_memory: site.pointer_memory,
            target_setup: Vec::new(),
            tail: site.tail,
        })
    }

    fn imported(
        signature: &super::imports::Signature,
        rsp: i64,
        target_setup: Vec<u64>,
        tail: bool,
    ) -> Option<Self> {
        let mut arguments = Vec::with_capacity(signature.parameters.len());
        for (index, &part) in signature.parameters.iter().enumerate() {
            arguments.push(match ARGUMENT_REGISTERS.get(index) {
                Some(&parent) => Argument::Register(Register { parent, part }),
                None => Argument::Stack {
                    offset: rsp.checked_add(stack_argument_offset(index, tail))?,
                    width: part.width(),
                },
            });
        }
        Some(Self {
            name: signature.hook.clone(),
            result: signature.result,
            arguments,
            imported: true,
            pointer_memory: None,
            target_setup,
            tail,
        })
    }

    fn unavailable_result(&self) -> RegSet {
        match self.result {
            Some(part) if self.imported => {
                RegSet::gpr(Gpr::Rax).difference(RegSet::register(Register {
                    parent: Gpr::Rax,
                    part,
                }))
            }
            Some(_) => RegSet::EMPTY,
            None => RegSet::gpr(Gpr::Rax),
        }
    }

    fn effects(&self) -> Effects {
        // A proved indirect target is emitted as a direct call. Its machine
        // target setup has separate checks and is not a projected argument.
        let mut uses = RegSet::gpr(Gpr::Rsp);
        for argument in &self.arguments {
            if let Argument::Register(register) | Argument::Pointer { register, .. } = argument {
                uses = uses.union(RegSet::register(*register));
            }
        }
        let clobbers = CLOBBERED.union(RegSet::gpr(Gpr::Rax));
        Effects {
            uses,
            defs: clobbers,
            kills: clobbers,
            reads_memory: true,
            writes_memory: true,
            untracked: false,
            control: if self.tail {
                Control::Return
            } else {
                Control::Next
            },
        }
    }

    pub(super) fn reserved_bytes(&self) -> i64 {
        HOME_BYTES
            + self
                .arguments
                .len()
                .saturating_sub(ARGUMENT_REGISTERS.len()) as i64
                * 8
    }
}

pub(in crate::decompile) fn local_tail_signature(site: &CallSite) -> Option<(RegSet, Width)> {
    if !site.tail {
        return None;
    }
    let call = Call::recover(site, site.target_va)?;
    let uses = call.effects().uses.difference(RegSet::gpr(Gpr::Rsp));
    Some((uses, call.result?.width()))
}

#[derive(Default)]
pub(super) struct Calls {
    sites: BTreeMap<u64, Call>,
    declarations: BTreeMap<String, String>,
    target_setup: BTreeSet<u64>,
    pointer_loads: BTreeMap<u64, u64>,
}

impl Calls {
    pub(super) fn collect(
        layout: &Layout<'_>,
        sites: &[CallSite],
        imports: &BTreeMap<u64, ImportCall>,
        signatures: &BTreeMap<u64, super::imports::Signature>,
        states: &[StackState],
        tail_arguments: &BTreeMap<u64, RegSet>,
        cancel: Cancellation<'_>,
    ) -> Result<Result<Self, CRefusal>, Cancelled> {
        let mut out = Self::default();
        for (at, instruction) in layout.function.instructions.iter().enumerate() {
            cancel.check()?;
            let address = instruction.source.va;
            let tail = tail_arguments.contains_key(&address);
            let target = match instruction.operation {
                Operation::Call { target, .. } => target,
                Operation::Jump { target } if tail => target,
                _ => continue,
            };
            let import = imports.get(&address);
            let local = |va| {
                sites
                    .iter()
                    .find(|site| site.source == instruction.source && site.tail == tail)
                    .and_then(|site| Call::recover(site, va))
            };
            let proof = if matches!(target, Target::Indirect { .. }) && !tail && import.is_none() {
                layout
                    .function
                    .indirect_target(address)
                    .filter(|proof| proof.kind == Kind::Call)
            } else {
                None
            };
            let call = match target {
                Target::Direct { va } => local(va).or_else(|| {
                    let import = import?;
                    let signature = signatures.get(&address)?;
                    if tail || import.source != instruction.source || import.thunk?.va != va {
                        return None;
                    }
                    Call::imported(signature, states.get(at)?.rsp?, Vec::new(), false)
                }),
                Target::Indirect { .. } if proof.is_some() => {
                    proof.and_then(|proof| local(proof.target_va))
                }
                Target::Indirect { .. } => {
                    import
                        .zip(signatures.get(&address))
                        .and_then(|(import, signature)| {
                            let target = if tail {
                                import_targets::at_tail(layout, at)?
                            } else {
                                import_targets::at_call(layout, at)?
                            };
                            if import.source != instruction.source
                                || import.slot_va != target.slot_va
                            {
                                return None;
                            }
                            Call::imported(signature, states.get(at)?.rsp?, target.setup, tail)
                        })
                }
            };
            let Some(call) = call else {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            };
            if let Some(proof) = proof
                && !proof.record_pointer_loads(layout, &mut out.pointer_loads, cancel)?
            {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            }
            let parameters = if call.arguments.is_empty() {
                "void".to_owned()
            } else {
                call.arguments
                    .iter()
                    .enumerate()
                    .map(|(index, argument)| {
                        let ty = if matches!(argument, Argument::Pointer { .. }) {
                            "void *"
                        } else {
                            unsigned_type(argument.width())
                        };
                        match import {
                            Some(import) if call.imported => {
                                let name = &import.prototype.parameters[index].name;
                                if super::imports::identifier(name) {
                                    format!("{ty} p_{name}")
                                } else {
                                    format!("{ty} p_arg{}", index + 1)
                                }
                            }
                            _ => ty.to_owned(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let declaration = format!(
                "extern {} {}({parameters});",
                call.result
                    .map_or("void", |part| unsigned_type(part.width())),
                call.name
            );
            if out
                .declarations
                .insert(call.name.clone(), declaration.clone())
                .is_some_and(|previous| previous != declaration)
            {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            }
            out.target_setup.extend(call.target_setup.iter().copied());
            out.sites.insert(address, call);
        }
        Ok(Ok(out))
    }

    pub(super) fn get(&self, address: u64) -> Option<&Call> {
        self.sites.get(&address)
    }

    pub(super) fn sites(&self) -> impl Iterator<Item = (u64, &Call)> {
        self.sites.iter().map(|(&address, call)| (address, call))
    }

    pub(super) fn folds_target_setup(&self, address: u64) -> bool {
        self.target_setup.contains(&address)
    }

    pub(super) fn pointer_load(&self, address: u64) -> Option<u64> {
        self.pointer_loads.get(&address).copied()
    }

    pub(super) fn liveness(
        &self,
        layout: &Layout<'_>,
        result: Option<Width>,
        cancel: Cancellation<'_>,
    ) -> Result<Liveness, Cancelled> {
        let mut exit = RegSet::WIN64_RETURN.difference(RegSet::gpr(Gpr::Rax));
        if let Some(result) = result {
            let part = match result {
                Width::W8 => RegisterPart::Low8,
                Width::W16 => RegisterPart::Low16,
                Width::W32 => RegisterPart::Low32,
                Width::W64 => RegisterPart::Full64,
            };
            exit = exit.union(RegSet::register(Register {
                parent: Gpr::Rax,
                part,
            }));
        }
        Liveness::compute_with_effects(
            layout,
            exit,
            |instruction| self.get(instruction.source.va).map(Call::effects),
            cancel,
        )
    }

    pub(super) fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }

    pub(super) fn unsafe_live_state(&self, layout: &Layout<'_>, live: &Liveness) -> Option<u64> {
        self.sites.iter().find_map(|(&va, call)| {
            if call.tail {
                return None;
            }
            let unavailable = CLOBBERED.union(call.unavailable_result());
            layout
                .index(va)
                .is_none_or(|at| live.live_out(at).intersects(unavailable))
                .then_some(va)
        })
    }

    pub(super) fn declarations(&self) -> impl Iterator<Item = String> + '_ {
        self.declarations.values().cloned()
    }

    pub(super) fn clobbers_register(&self, address: u64, register: Gpr) -> bool {
        CLOBBERED.contains_gpr(register) && self.get(address).is_some()
    }
}

pub(super) fn stack_argument_offset(index: usize, tail: bool) -> i64 {
    // A tail jump keeps the return address already pushed by the original caller.
    (index as i64 + i64::from(tail)) * 8
}
