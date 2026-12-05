//! Bind confirmed Win64 integer calls to typed C hooks.

use super::{imports::MemoryEffect, unsigned_type};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::CRefusal;
use crate::decompile::native::import_targets;
use crate::indirect::Kind;
use crate::ir::calls::{
    ByteFill, ByteResult, CallSite, INTEGER_CALL_CLOBBERS as CLOBBERED, MappedCopy, PointerMemory,
    TaggedOutput, ValueOrigin, constant_argument_index,
};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{StackState, closed_call_cursor_roots, closed_call_pointer_sizes};
use crate::ir::liveness::{self, Control, Effects, Liveness, RegSet};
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
        minimum_size: u32,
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
    imported: Option<MemoryEffect>,
    pub(super) pointer_memory: Option<PointerMemory>,
    pub(super) tagged_output: Option<TaggedOutput>,
    pub(super) byte_fill: Option<ByteFill>,
    pub(super) byte_length_register: Option<Gpr>,
    pub(super) byte_result: Option<(ByteResult, Gpr)>,
    cursor_writer: bool,
    pub(super) writes_image: bool,
    mapped_copy: bool,
    entry_fill: bool,
    pub(super) requires_guarded_frame: bool,
    stable_read: bool,
    stable_frame: bool,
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
        let result = match site.result_width()? {
            Width::W8 if !site.tail => RegisterPart::Low8,
            Width::W16 if !site.tail => RegisterPart::Low16,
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
            positions[index] = if let Some(minimum_size) = input.minimum_object_size {
                if input.register.part != RegisterPart::Full64 {
                    return None;
                }
                Argument::Pointer {
                    register: input.register,
                    minimum_size,
                    relocatable_size: input.relocatable_pointer.then_some(minimum_size),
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
            imported: None,
            pointer_memory: site.pointer_memory,
            tagged_output: site.tagged_output.clone(),
            byte_fill: site.byte_fill,
            byte_length_register: site.byte_length_register(),
            byte_result: site.byte_result_register(),
            cursor_writer: site.pointer_memory.is_some_and(|memory| memory.writes)
                && positions[..arity].iter().any(|argument| {
                    matches!(
                        argument,
                        Argument::Pointer {
                            minimum_size: 0,
                            ..
                        }
                    )
                }),
            writes_image: site.image_memory.is_some_and(|memory| memory.writes),
            mapped_copy: false,
            entry_fill: false,
            requires_guarded_frame: false,
            stable_read: false,
            stable_frame: false,
            target_setup: Vec::new(),
            tail: site.tail,
        })
    }

    fn from_import(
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
            imported: Some(signature.memory),
            pointer_memory: None,
            tagged_output: None,
            byte_fill: None,
            byte_length_register: None,
            byte_result: None,
            cursor_writer: false,
            writes_image: false,
            mapped_copy: false,
            entry_fill: false,
            requires_guarded_frame: false,
            stable_read: false,
            stable_frame: signature.memory == (MemoryEffect::FrameConfined { wrapper: true }),
            target_setup,
            tail,
        })
    }

    pub(super) fn imported(&self) -> bool {
        self.imported.is_some()
    }

    pub(super) fn scalar_import(&self) -> bool {
        self.imported == Some(MemoryEffect::Scalar)
    }

    pub(super) fn maps_byte(&self) -> bool {
        self.stable_read
            && self.scalar_import()
            && self.result == Some(RegisterPart::Low32)
            && matches!(
                self.arguments.as_slice(),
                [Argument::Register(Register {
                    parent: Gpr::Rcx,
                    part: RegisterPart::Low32
                })]
            )
    }

    pub(super) fn copies_memory(&self) -> bool {
        self.imported == Some(MemoryEffect::Copy)
    }

    pub(super) fn clobbers_all_frame(&self) -> bool {
        (self.imported() && !self.frame_preserving_import())
            || self.pointer_memory.is_some_and(|memory| memory.writes)
    }

    fn writes_through_cursor(&self) -> bool {
        self.cursor_writer
    }

    pub(super) fn frame_preserving_import(&self) -> bool {
        self.scalar_import() || self.mapped_copy || self.entry_fill || self.stable_read
    }

    pub(super) fn preserves_private_vector_slots(&self) -> bool {
        self.stable_frame || self.stable_read || self.mapped_copy || self.entry_fill
    }

    pub(super) fn preserves_cleanup_frame(&self) -> bool {
        self.stable_frame
            || self.stable_read
            || !self.imported()
                && !self.writes_image
                && self.pointer_memory.is_none_or(|memory| !memory.writes)
    }

    pub(super) fn preserves_argument_bounds(&self) -> bool {
        // Cataloguing an import supplies a signature. Spill preservation
        // also needs a checked binding and a confined memory effect.
        !self.imported() || self.stable_read || self.mapped_copy || self.entry_fill
    }

    pub(super) fn returns_with_abi_frame(
        &self,
        layout: &Layout<'_>,
        states: &[StackState],
        at: usize,
    ) -> bool {
        let (Some(rsp), [next]) = (
            states.get(at).and_then(|state| state.rsp),
            layout.successors(at),
        ) else {
            return false;
        };
        !self.tail
            && matches!(layout.function.instructions[at].operation,
                Operation::Call { return_va, .. } if return_va == layout.va(*next))
            && rsp.rem_euclid(16) == 8
            && rsp
                .checked_add(self.reserved_bytes())
                .is_some_and(|end| end <= 0)
            && states.get(*next).and_then(|state| state.rsp) == Some(rsp)
    }

    pub(super) fn spill_boundary(
        &self,
        layout: &Layout<'_>,
        states: &[StackState],
        at: usize,
    ) -> Option<i64> {
        if !self.returns_with_abi_frame(layout, states, at) {
            return None;
        }
        states[at].rsp?.checked_add(self.reserved_bytes())
    }

    fn unavailable_result(&self) -> RegSet {
        match self.result {
            Some(part)
                if self.imported() || matches!(part, RegisterPart::Low8 | RegisterPart::Low16) =>
            {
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
pub(in crate::decompile) struct Calls {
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
            let site = sites
                .iter()
                .find(|site| site.source == instruction.source && site.tail == tail);
            let local = |va| site.and_then(|site| Call::recover(site, va));
            let proof = if matches!(target, Target::Indirect { .. }) && !tail && import.is_none() {
                layout
                    .function
                    .indirect_target(address)
                    .filter(|proof| proof.kind == Kind::Call)
            } else {
                None
            };
            let call = match target {
                Target::Direct { va } => {
                    let imported = || {
                        let signature = signatures.get(&address)?;
                        if tail {
                            return None;
                        }
                        if signature.forwarder != Some(va) {
                            let import = import?;
                            if import.source != instruction.source || import.thunk?.va != va {
                                return None;
                            }
                        }
                        Call::from_import(signature, states.get(at)?.rsp?, Vec::new(), false)
                    };
                    let local = local(va);
                    if local.as_ref().is_some_and(Call::writes_through_cursor)
                        && signatures.get(&address).is_some_and(|signature| {
                            signature.forwarder == Some(va)
                                && signature.memory == MemoryEffect::Copy
                        })
                    {
                        // Keep the existing precise copy contract when it can
                        // bind this forwarder, including fixed private buffers.
                        imported()
                            .map(|mut call| {
                                call.cursor_writer = true;
                                call
                            })
                            .or(local)
                    } else {
                        local.or_else(imported)
                    }
                }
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
                            Call::from_import(signature, states.get(at)?.rsp?, target.setup, tail)
                        })
                }
            };
            let Some(call) = call else {
                // Evidence retains the transfer and its source. C liveness
                // needs the complete call interface before discarding setup.
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            };
            if call.writes_through_cursor() && !matches!(target, Target::Direct { .. }) {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            }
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
                            Some(import) if call.imported() => {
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
                call.name,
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

    pub(super) fn cursor_binding_refusal(
        &self,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<u64>, Cancelled> {
        if !self.sites.values().any(Call::writes_through_cursor) {
            return Ok(None);
        }
        // A cursor store can reach an import slot. Other calls may depend
        // on those bindings, including through an intervening local summary.
        // Walk backward from those calls. Direct cursor writers already
        // prove that their own local chains have no mutable import dependencies.
        let mut pending: Vec<_> = self
            .sites
            .iter()
            .filter(|&(_, call)| !call.writes_through_cursor())
            .filter_map(|(&va, _)| layout.index(va))
            .collect();
        let mut visited = vec![false; layout.function.instructions.len()];
        while let Some(at) = pending.pop() {
            cancel.check()?;
            if std::mem::replace(&mut visited[at], true) {
                continue;
            }
            let address = layout.va(at);
            if self
                .sites
                .get(&address)
                .is_some_and(Call::writes_through_cursor)
            {
                return Ok(Some(address));
            }
            pending.extend(layout.predecessors[at].iter().copied());
        }
        Ok(None)
    }

    pub(super) fn get(&self, address: u64) -> Option<&Call> {
        self.sites.get(&address)
    }

    pub(super) fn prove_stable_read_calls(
        &mut self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        image: super::image::Image<'_>,
        states: &[StackState],
        imports: &BTreeMap<u64, ImportCall>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let candidates: Vec<_> = self
            .sites()
            .filter_map(|(va, call)| {
                let pointers = match call.imported {
                    Some(MemoryEffect::Scalar | MemoryEffect::FrameConfined { wrapper: false }) => {
                        0
                    }
                    Some(MemoryEffect::ReadOnly { pointers }) => pointers,
                    _ => return None,
                };
                Some((va, pointers))
            })
            .collect();
        if candidates.is_empty() || !image.has_read_only_code(cancel)? {
            return Ok(());
        }
        for (va, pointers) in candidates {
            cancel.check()?;
            let Some(at) = layout.index(va) else { continue };
            let Some(import) = imports.get(&va) else {
                continue;
            };
            let instruction = &layout.function.instructions[at];
            let exact_binding = match instruction.operation {
                Operation::Call {
                    target: Target::Direct { va },
                    ..
                } => import.thunk.is_some_and(|source| source.va == va),
                Operation::Call {
                    target: Target::Indirect { .. },
                    ..
                } => import_targets::at_call(layout, at)
                    .is_some_and(|target| target.slot_va == import.slot_va),
                _ => false,
            };
            if !exact_binding
                || import.source != instruction.source
                || !self.sites[&va].returns_with_abi_frame(layout, states, at)
            {
                continue;
            }
            let Some(slot) = import
                .slot_va
                .checked_sub(image.1.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
            else {
                continue;
            };
            if !crate::pe::metadata::read_only_import_slot(image.0, image.1, slot, cancel)? {
                continue;
            }
            let reads: Vec<_> = ARGUMENT_REGISTERS[..pointers]
                .iter()
                .map(|&register| (at, register))
                .collect();
            let preserves_spills = |va| {
                layout
                    .index(va)
                    .zip(self.get(va))
                    .is_some_and(|(at, call)| {
                        call.frame_preserving_import()
                            && call.returns_with_abi_frame(layout, states, at)
                    })
            };
            if closed_call_cursor_roots(
                layout.function,
                ssa,
                &reads,
                &BTreeMap::new(),
                &preserves_spills,
                cancel,
            )?
            .is_some()
            {
                let call = self.sites.get_mut(&va).unwrap();
                if call.imported == Some(MemoryEffect::FrameConfined { wrapper: false }) {
                    call.stable_frame = true;
                } else {
                    // The exact CRT binding has no pointer writes. Its
                    // explicit reads, if any, stay in entry objects under A1.
                    call.stable_read = true;
                }
            }
        }
        Ok(())
    }

    pub(super) fn prove_entry_fills(
        &mut self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        image: super::image::Image<'_>,
        states: &[StackState],
        imports: &BTreeMap<u64, ImportCall>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let candidates: Vec<_> = self
            .sites()
            .filter_map(|(va, call)| (call.imported == Some(MemoryEffect::Fill)).then_some(va))
            .collect();
        for va in candidates {
            cancel.check()?;
            let Some(at) = layout.index(va) else { continue };
            let Some(import) = imports.get(&va) else {
                continue;
            };
            let Operation::Call {
                target: Target::Direct { va: thunk },
                ..
            } = layout.function.instructions[at].operation
            else {
                continue;
            };
            let Some(slot) = import
                .slot_va
                .checked_sub(image.1.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
            else {
                continue;
            };
            if !import.thunk.is_some_and(|source| source.va == thunk)
                || !self.sites[&va].returns_with_abi_frame(layout, states, at)
            {
                continue;
            }
            let clamped = super::fill::clamped_padding(layout, ssa, at).is_some();
            let aligned = super::fill::within_entry_object(layout, ssa, at);
            let stable_boundary = |address| {
                let call = self.get(address).filter(|call| call.stable_read)?;
                let at = layout.index(address)?;
                call.spill_boundary(layout, states, at)
            };
            let spilled = !clamped
                && !aligned
                && super::fill::spilled_padding(layout, ssa, states, at, &stable_boundary, cancel)?;
            let preserves_binding =
                |va| (clamped || spilled) && self.get(va).is_some_and(|call| call.stable_read);
            if (clamped || aligned || spilled)
                && !earlier_call(layout, at, preserves_binding, cancel)?
                && image.has_read_only_code(cancel)?
                && crate::pe::metadata::read_only_import_slot(image.0, image.1, slot, cancel)?
            {
                let call = self.sites.get_mut(&va).unwrap();
                // The complete write remains an effect through the entry
                // buffer. A1 protects the caller's private slots and saves.
                call.entry_fill = true;
                call.requires_guarded_frame = spilled;
                call.cursor_writer = true;
                call.pointer_memory = Some(PointerMemory {
                    reads: false,
                    writes: true,
                });
            }
        }
        Ok(())
    }

    pub(super) fn prove_mapped_copies(
        &mut self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        image: super::image::Image<'_>,
        states: &[StackState],
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let candidates = self.sites().filter_map(|(va, call)| {
            if !call.copies_memory() {
                return None;
            }
            let at = layout.index(va)?;
            call.returns_with_abi_frame(layout, states, at)
                .then_some(at)
        });
        let mapped = image.mapped_copies(layout, ssa, candidates, cancel)?;
        if mapped.is_empty()
            || !self.copy_bindings_preserved(layout, ssa, image, states, &mapped, cancel)?
        {
            return Ok(());
        }
        let entry_sources: Vec<_> = mapped
            .iter()
            .filter_map(|(&at, copy)| copy.source.is_none().then_some((at, Gpr::Rdx, copy.bytes)))
            .collect();
        let preserves_spills = |va| {
            layout.index(va).is_some_and(|at| {
                // A proved image destination confines writes even while we
                // are determining whether the source reads an entry object.
                mapped.contains_key(&at)
                    || self.get(va).is_some_and(|call| {
                        call.scalar_import() && call.returns_with_abi_frame(layout, states, at)
                    })
            })
        };
        let entry_sources_proved = closed_call_pointer_sizes(
            layout.function,
            &entry_sources,
            &|index| constant_argument_index(layout, ssa, index),
            &preserves_spills,
            cancel,
        )?
        .is_some();
        for (at, effect) in mapped {
            cancel.check()?;
            if (effect.source.is_some() || entry_sources_proved)
                && let Some(call) = self.sites.get_mut(&layout.va(at))
            {
                call.mapped_copy = true;
                call.writes_image = true;
            }
        }
        Ok(())
    }

    fn copy_bindings_preserved(
        &self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        image: super::image::Image<'_>,
        states: &[StackState],
        mapped: &BTreeMap<usize, MappedCopy>,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        // The typed CRT contract requires the original IAT binding. Follow
        // every path to a copy and rule out writes that could change it.
        let image_accesses = image.call_accesses(layout.function, cancel)?;
        let mut pending: Vec<_> = mapped.keys().copied().collect();
        let mut seen = vec![false; layout.function.instructions.len()];
        while let Some(at) = pending.pop() {
            cancel.check()?;
            if std::mem::replace(&mut seen[at], true) || ssa.register(at, Gpr::Rsp).is_none() {
                continue;
            }
            pending.extend(layout.predecessors[at].iter().copied());
            let instruction = &layout.function.instructions[at];
            if matches!(instruction.operation, Operation::Call { .. }) {
                if !mapped.contains_key(&at)
                    && !self.get(instruction.source.va).is_some_and(|call| {
                        call.returns_with_abi_frame(layout, states, at)
                            && (call.scalar_import()
                                || !call.imported() && !call.clobbers_all_frame())
                    })
                {
                    return Ok(false);
                }
            } else {
                let effects = liveness::effects(&instruction.operation);
                if effects.untracked
                    || effects.writes_memory
                        && !image_accesses.contains_key(&instruction.source.va)
                        && !states.get(at).is_some_and(|&state| {
                            super::stack::private_stack_write(&instruction.operation, state)
                        })
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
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

    pub(super) fn effects_at(&self, address: u64) -> Option<Effects> {
        self.get(address).map(Call::effects)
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
            |instruction| self.effects_at(instruction.source.va),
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

    pub(super) fn declarations(
        &self,
        emits_call: impl Fn(u64) -> bool,
    ) -> impl Iterator<Item = String> + '_ {
        let names: BTreeSet<_> = self
            .sites()
            .filter_map(|(va, call)| emits_call(va).then_some(call.name.as_str()))
            .collect();
        self.declarations
            .iter()
            .filter(move |(name, _)| names.contains(name.as_str()))
            .map(|(_, declaration)| declaration.clone())
    }

    pub(super) fn clobbers_register(&self, address: u64, register: Gpr) -> bool {
        CLOBBERED.contains_gpr(register) && self.get(address).is_some()
    }
}

/// A preceding unproved call may have changed the binding or protection.
fn earlier_call(
    layout: &Layout<'_>,
    site: usize,
    preserves_binding: impl Fn(u64) -> bool,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut pending = layout.predecessors[site].clone();
    let mut seen = vec![false; layout.function.instructions.len()];
    while let Some(at) = pending.pop() {
        cancel.check()?;
        if std::mem::replace(&mut seen[at], true) {
            continue;
        }
        if matches!(
            layout.function.instructions[at].operation,
            Operation::Call { .. }
        ) && !preserves_binding(layout.va(at))
        {
            return Ok(true);
        }
        pending.extend(layout.predecessors[at].iter().copied());
    }
    Ok(false)
}

pub(super) fn stack_argument_offset(index: usize, tail: bool) -> i64 {
    // A tail jump keeps the return address already pushed by the original caller.
    (index as i64 + i64::from(tail)) * 8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_catalog_entry_needs_a_binding_proof_to_preserve_bounds() {
        let signature = super::super::imports::Signature {
            hook: "aletheia_scalar".into(),
            forwarder: None,
            memory: MemoryEffect::Scalar,
            result: Some(RegisterPart::Low32),
            parameters: vec![RegisterPart::Low32],
        };
        let mut call = Call::from_import(&signature, -40, Vec::new(), false).unwrap();
        assert!(call.frame_preserving_import());
        assert!(!call.preserves_argument_bounds());
        call.stable_read = true;
        assert!(call.preserves_argument_bounds());
    }
}
