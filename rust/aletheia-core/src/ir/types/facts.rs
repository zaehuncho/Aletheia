use super::*;
use crate::ir::{calls, frame::*};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) type SubjectKey = (u8, u64, u16, u16);

pub(super) fn key(subject: Subject) -> SubjectKey {
    match subject {
        Subject::Variable { anchor } => match anchor {
            VarAnchor::Argument { position } => (0, u64::from(position), 0, 0),
            VarAnchor::Stack {
                entry_offset,
                width_bits,
            } => (1, entry_offset as u64, width_bits, 0),
            VarAnchor::Register { gpr, first_def_rva } => {
                (2, u64::from(first_def_rva), gpr as u16, 0)
            }
            VarAnchor::Global { rva } => (3, u64::from(rva), 0, 0),
        },
        Subject::RegisterVa { register, va } => (4, va, register as u16, 0),
        Subject::Phi { register, source } => (5, source.va, register as u16, 0),
        Subject::Entry { register } => (6, 0, register as u16, 0),
        Subject::VectorLane {
            register,
            source,
            written,
        } => (7, source.va, register as u16, u16::from(written)),
        Subject::UnmappedMemory { va } => (8, va, 0, 0),
        Subject::Call { source } => (9, source.va, 0, 0),
        Subject::Return => (10, 0, 0, 0),
    }
}

fn scalar(kind: ScalarKind, bits: u16) -> Shape {
    Shape::Scalar {
        value: Scalar { kind, bits },
    }
}

fn vector(kind: ScalarKind, bits: u16, lanes: u8) -> Shape {
    Shape::Array {
        element: Scalar { kind, bits },
        lanes,
    }
}

fn stack_subject(offset: i64, bits: u16) -> Subject {
    VarAnchor::Stack {
        entry_offset: offset,
        width_bits: bits,
    }
    .into()
}

fn argument(position: u8) -> Subject {
    VarAnchor::Argument { position }.into()
}

#[derive(Clone, Copy)]
struct StackReference {
    offset: i64,
    bits: u16,
    access: AccessKind,
    stable: bool,
}

/// The bounded collection surface shared by lifter adapters.
pub struct FactCollector<'a> {
    frame: &'a Analysis,
    stack: BTreeMap<u64, Vec<StackReference>>,
    subjects: BTreeSet<SubjectKey>,
    entries: Vec<Fact>,
    partial: bool,
    budget_exhausted: bool,
}

impl<'a> FactCollector<'a> {
    pub(super) fn new(frame: &'a Analysis) -> Self {
        Self {
            frame,
            stack: BTreeMap::new(),
            subjects: BTreeSet::new(),
            entries: Vec::new(),
            partial: frame.partial,
            budget_exhausted: false,
        }
    }

    pub fn mark_partial(&mut self) {
        self.partial = true;
    }

    pub fn exhausted(&self) -> bool {
        self.budget_exhausted
    }

    fn exhaust(&mut self) {
        self.partial = true;
        self.budget_exhausted = true;
    }

    /// Returns false when the report has reached its fact or subject limit.
    pub fn record(&mut self, fact: Fact) -> bool {
        if self.exhausted() || self.entries.len() == MAX_FACTS {
            self.exhaust();
            return false;
        }
        let other = match fact.kind {
            FactKind::Copy { from, .. }
            | FactKind::Truncate { from, .. }
            | FactKind::PhiInput { from, .. }
            | FactKind::ReturnValue { from } => Some(from),
            FactKind::AddressOf { target } => Some(target),
            FactKind::InteriorPointer { base, .. } | FactKind::PointerArithmetic { base } => {
                Some(base)
            }
            _ => None,
        };
        for subject in [Some(fact.subject), other].into_iter().flatten() {
            let k = key(subject);
            if self.subjects.len() == MAX_SUBJECTS && !self.subjects.contains(&k) {
                self.exhaust();
                return false;
            }
            self.subjects.insert(k);
        }
        self.entries.push(fact);
        true
    }

    fn add(&mut self, subject: Subject, kind: FactKind, evidence: Evidence) {
        self.record(Fact {
            subject,
            kind,
            evidence,
        });
    }

    fn shape(&mut self, subject: Subject, shape: Shape, strength: Strength, evidence: Evidence) {
        self.add(subject, FactKind::Shape { shape, strength }, evidence);
    }

    fn stack_location(
        &self,
        source: Source,
        bits: u16,
        access: AccessKind,
    ) -> Option<StackReference> {
        let mut matched = self.stack.get(&source.va)?.iter().copied().filter(|item| {
            item.bits == bits
                && (item.access == access
                    || item.access == AccessKind::ReadWrite && access != AccessKind::Address)
        });
        let first = matched.next()?;
        matched
            .all(|next| next.offset == first.offset)
            .then_some(first)
    }

    pub(super) fn collect_frame(&mut self, cancel: Cancellation<'_>) -> Result<(), Cancelled> {
        let frame = self.frame;
        if frame.stack_slots.len() > MAX_FACTS {
            self.exhaust();
            return Ok(());
        }
        let overlaps = overlapping_slots(&frame.stack_slots, cancel)?;
        let mut remaining = MAX_FACTS;
        for (slot, overlapping) in frame.stack_slots.iter().zip(overlaps) {
            cancel.check()?;
            if slot.accesses.len() > remaining {
                self.exhaust();
                return Ok(());
            }
            remaining -= slot.accesses.len();
            let stable = !overlapping
                && slot
                    .accesses
                    .iter()
                    .filter(|access| access.kind != AccessKind::Read)
                    .count()
                    <= 1
                && !slot.accesses.iter().any(|access| {
                    matches!(access.kind, AccessKind::Address | AccessKind::ReadWrite)
                });
            let bits = slot.bytes().unwrap_or(0) as u16 * 8;
            let subject = stack_subject(slot.entry_offset, bits);
            for access in &slot.accesses {
                cancel.check()?;
                self.stack
                    .entry(access.source.va)
                    .or_default()
                    .push(StackReference {
                        offset: slot.entry_offset,
                        bits,
                        access: access.kind,
                        stable,
                    });
                if bits != 0 {
                    self.shape(
                        subject,
                        scalar(ScalarKind::Bits, bits),
                        Strength::Observed,
                        Evidence::Frame {
                            source: Some(access.source),
                        },
                    );
                }
            }
            if let StackRegion::IncomingArgument { position } = slot.region
                && let Ok(position) = u8::try_from(position)
                && bits != 0
                && stable
            {
                self.add(
                    argument(position),
                    FactKind::Copy {
                        from: subject,
                        bits,
                    },
                    Evidence::Frame {
                        source: slot.accesses.first().map(|access| access.source),
                    },
                );
            }
            if self.exhausted() {
                return Ok(());
            }
        }
        for observation in &frame.scalar_arguments {
            cancel.check()?;
            if observation.incoming == IncomingBits::All {
                self.shape(
                    argument(observation.position),
                    scalar(ScalarKind::Float, u16::from(observation.width.bytes()) * 8),
                    Strength::Observed,
                    Evidence::Frame {
                        source: Some(observation.source),
                    },
                );
            }
            if self.exhausted() {
                return Ok(());
            }
        }
        if let Some(width) = frame.scalar_result {
            self.shape(
                Subject::Return,
                scalar(ScalarKind::Float, u16::from(width.bytes()) * 8),
                Strength::Observed,
                Evidence::Frame { source: None },
            );
        }
        for layout in &frame.argument_layouts {
            self.layout_regions(argument(layout.position), &layout.regions, None, cancel)?;
            if self.exhausted() {
                return Ok(());
            }
        }
        for layout in &frame.stack_layouts {
            self.layout_regions(
                stack_subject(layout.entry_offset, 0),
                &layout.regions,
                Some(layout.base),
                cancel,
            )?;
            if self.exhausted() {
                return Ok(());
            }
        }
        for site in &frame.call_sites {
            cancel.check()?;
            if self.exhausted() {
                return Ok(());
            }
            self.call_site(site);
        }
        Ok(())
    }

    fn layout_regions(
        &mut self,
        subject: Subject,
        regions: &[LayoutRegion],
        source: Option<Source>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        for region in regions {
            cancel.check()?;
            let kind = match &region.evidence {
                RegionEvidence::Field { width, .. } => RegionKind::Field {
                    bits: width.bits() as u16,
                },
                RegionEvidence::Unobserved => RegionKind::Unobserved,
                RegionEvidence::Overlap { .. } => RegionKind::Overlap,
            };
            let kind = FactKind::LayoutRegion {
                offset: region.offset,
                bytes: region.size,
                region: kind,
            };
            let accesses = match &region.evidence {
                RegionEvidence::Field { accesses, .. } | RegionEvidence::Overlap { accesses } => {
                    accesses.as_slice()
                }
                RegionEvidence::Unobserved => &[],
            };
            if accesses.is_empty() {
                self.add(subject, kind, Evidence::Frame { source });
            } else {
                for &access in accesses.iter().take(32) {
                    self.add(subject, kind, Evidence::Access { access });
                }
            }
            if self.exhausted() {
                break;
            }
        }
        Ok(())
    }

    fn call_site(&mut self, site: &calls::CallSite) {
        let evidence = Evidence::CallSite {
            site: site.source,
            callee_rva: site.target_rva,
        };
        let subject = Subject::Call {
            source: site.source,
        };
        let mut add = |position, bits, definition| {
            self.record(Fact {
                subject,
                kind: FactKind::CallArgument {
                    position,
                    bits,
                    definition,
                },
                evidence,
            })
        };
        for arg in &site.arguments {
            if !add(
                u64::from(arg.position),
                arg.register.part.width().bits() as u16,
                call_definition(arg.value),
            ) {
                return;
            }
        }
        for arg in &site.scalar_arguments {
            let definition = match arg.value {
                calls::ScalarValueOrigin::ForwardedRegister { definition, .. }
                | calls::ScalarValueOrigin::Computed { definition }
                | calls::ScalarValueOrigin::CallResult { definition } => Some(definition),
                _ => None,
            };
            if !add(
                u64::from(arg.position),
                u16::from(arg.width.bytes()) * 8,
                definition,
            ) {
                return;
            }
        }
        for arg in &site.stack_arguments {
            if !add(
                arg.position,
                arg.width.bits() as u16,
                call_definition(arg.value),
            ) {
                return;
            }
        }
        if let Some(result) = &site.observed_result {
            self.shape(
                subject,
                scalar(ScalarKind::Bits, result.width.bits() as u16),
                Strength::Observed,
                evidence,
            );
        }
        if let Some(result) = site.observed_scalar_result {
            self.shape(
                subject,
                scalar(ScalarKind::Float, u16::from(result.bytes()) * 8),
                Strength::Observed,
                evidence,
            );
        }
    }

    pub(super) fn finish(mut self, cancelled: bool, cancel: Cancellation<'_>) -> FactReport {
        if !cancelled && self.resolve_copies(cancel).is_err() {
            self.partial = true;
        }
        FactReport {
            facts: self.entries,
            partial: self.partial || cancelled,
            budget_exhausted: self.budget_exhausted,
        }
    }

    fn resolve_copies(&mut self, cancel: Cancellation<'_>) -> Result<(), Cancelled> {
        // Only width-preserving moves propagate types. Keep phi inputs and
        // truncations as evidence for the later constraint solver.
        let mut copies = BTreeMap::<SubjectKey, Vec<(Subject, u16, Source)>>::new();
        let mut pointer_edges = BTreeMap::<SubjectKey, Vec<SubjectKey>>::new();
        let mut pointers = BTreeSet::new();
        for fact in &self.entries {
            cancel.check()?;
            let to = key(fact.subject);
            match (fact.kind, fact.evidence) {
                (
                    FactKind::Copy { from, bits },
                    Evidence::Op { source, .. }
                    | Evidence::Frame {
                        source: Some(source),
                    },
                ) => {
                    let from_key = key(from);
                    copies
                        .entry(from_key)
                        .or_default()
                        .push((fact.subject, bits, source));
                    copies.entry(to).or_default().push((from, bits, source));
                    if bits == 64 {
                        pointer_edges.entry(from_key).or_default().push(to);
                        pointer_edges.entry(to).or_default().push(from_key);
                    }
                }
                (FactKind::Field { .. } | FactKind::AddressOf { .. }, _) => {
                    pointers.insert(to);
                }
                (FactKind::InteriorPointer { base, .. }, _) => {
                    let base = key(base);
                    pointer_edges.entry(base).or_default().push(to);
                    pointer_edges.entry(to).or_default().push(base);
                }
                (FactKind::PointerArithmetic { base }, _) => {
                    pointer_edges.entry(key(base)).or_default().push(to);
                }
                _ => {}
            }
        }
        let mut pending: VecDeque<_> = pointers.iter().copied().collect();
        while let Some(subject) = pending.pop_front() {
            cancel.check()?;
            for &to in pointer_edges.get(&subject).into_iter().flatten() {
                if pointers.insert(to) {
                    pending.push_back(to);
                }
            }
        }
        self.entries
            .retain(|fact| match (fact.kind, fact.evidence) {
                (
                    FactKind::Shape { .. },
                    Evidence::Op {
                        rule: Rule::Compare,
                        ..
                    },
                ) => !pointers.contains(&key(fact.subject)),
                (
                    FactKind::PointerArithmetic { base } | FactKind::InteriorPointer { base, .. },
                    _,
                ) => pointers.contains(&key(base)),
                _ => true,
            });
        let mut seen = BTreeSet::new();
        let mut pending = VecDeque::new();
        for fact in &self.entries {
            if let FactKind::Shape {
                shape: Shape::Scalar { value },
                strength,
            } = fact.kind
                && value.kind != ScalarKind::Bits
                && seen.insert((key(fact.subject), value, strength))
            {
                pending.push_back((fact.subject, value, strength));
            }
        }
        let mut steps = MAX_FACTS * 8;
        while let Some((from, value, strength)) = pending.pop_front() {
            cancel.check()?;
            for &(to, bits, source) in copies.get(&key(from)).into_iter().flatten() {
                if steps == 0 || self.exhausted() {
                    self.exhaust();
                    return Ok(());
                }
                steps -= 1;
                if value.bits == bits && seen.insert((key(to), value, strength)) {
                    self.shape(
                        to,
                        Shape::Scalar { value },
                        strength,
                        Evidence::Copy { source, from },
                    );
                    pending.push_back((to, value, strength));
                }
            }
        }
        Ok(())
    }
}

fn overlapping_slots(
    slots: &[StackSlot],
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    let mut overlaps = vec![false; slots.len()];
    let mut intervals = Vec::new();
    for (index, slot) in slots.iter().enumerate() {
        cancel.check()?;
        let Some(bytes) = slot.bytes().filter(|&bytes| bytes != 0) else {
            continue;
        };
        if let Some(end) = slot.entry_offset.checked_add(i64::from(bytes)) {
            intervals.push((slot.entry_offset, end, index));
        } else {
            overlaps[index] = true;
        }
    }
    intervals.sort_unstable();
    let mut previous_end = i64::MIN;
    for (position, &(start, end, index)) in intervals.iter().enumerate() {
        cancel.check()?;
        overlaps[index] =
            previous_end > start || intervals.get(position + 1).is_some_and(|next| next.0 < end);
        previous_end = previous_end.max(end);
    }
    Ok(overlaps)
}

fn call_definition(value: calls::ValueOrigin) -> Option<Source> {
    match value {
        calls::ValueOrigin::ForwardedRegister { definition, .. }
        | calls::ValueOrigin::Constant { definition, .. }
        | calls::ValueOrigin::Computed { definition } => Some(definition),
        _ => None,
    }
}

pub(super) mod v1;
