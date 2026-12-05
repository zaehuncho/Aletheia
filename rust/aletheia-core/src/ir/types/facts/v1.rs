use super::*;
use crate::ir::{
    self, Address, AddressWidth, Alu, Condition, Extend, Location, Operation, PackedConversion,
    PackedHalfConversion, PackedLocation, PackedUnsignedConversion, Register, RegisterPart,
    ScalarLocation, Value, flow,
};

impl FactSource for ir::Function {
    fn collect(
        &self,
        into: &mut FactCollector<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        cancel.check()?;
        if into.exhausted() {
            return Ok(());
        }
        if self.instructions.len() > MAX_SUBJECTS {
            into.exhaust();
            return Ok(());
        }
        if self
            .instructions
            .windows(2)
            .any(|pair| pair[0].source.va >= pair[1].source.va)
        {
            into.mark_partial();
            return Ok(());
        }
        let layout = flow::Layout::new(self, cancel)?;
        let ssa = flow::Ssa::build(&layout, cancel)?;
        collect_using(&layout, &ssa, into, cancel)
    }
}

pub(in crate::ir::types) fn collect_using(
    layout: &flow::Layout<'_>,
    ssa: &flow::Ssa,
    into: &mut FactCollector<'_>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let function = layout.function;
    if into.exhausted() {
        return Ok(());
    }
    if function.instructions.len() > MAX_SUBJECTS {
        into.exhaust();
        return Ok(());
    }
    let Some(entry) = layout.index(function.entry_va) else {
        into.mark_partial();
        return Ok(());
    };
    if layout.overlapping {
        into.mark_partial();
        return Ok(());
    }
    let origin = function.instructions[entry].source;
    let image_base = origin
        .rva
        .and_then(|rva| origin.va.checked_sub(u64::from(rva)));
    let mut adapter = V1Facts {
        layout,
        ssa,
        into,
        image_base,
        pending_phis: VecDeque::new(),
        seen_phis: BTreeSet::new(),
    };
    for (at, instruction) in function.instructions.iter().enumerate() {
        cancel.check()?;
        if adapter.into.exhausted() {
            return Ok(());
        }
        if adapter.ssa.flags(at).is_none() {
            continue;
        }
        let successors = function.successors(instruction);
        if successors.unresolved
            || successors
                .addresses()
                .any(|va| adapter.layout.index(va).is_none())
        {
            adapter.into.mark_partial();
        }
        adapter.instruction(at, instruction);
    }
    adapter.emit_phis(cancel)
}

struct V1Facts<'a, 'b, 'f> {
    layout: &'a flow::Layout<'a>,
    ssa: &'a flow::Ssa,
    into: &'b mut FactCollector<'f>,
    image_base: Option<u64>,
    pending_phis: VecDeque<(usize, Gpr)>,
    seen_phis: BTreeSet<(usize, u8)>,
}

impl V1Facts<'_, '_, '_> {
    fn source(&self, at: usize) -> Source {
        self.layout.function.instructions[at].source
    }

    fn definition(&mut self, register: Gpr, definition: flow::Definition) -> Subject {
        match definition {
            flow::Definition::Entry => ARG_REGS
                .iter()
                .position(|&item| item == register)
                .map_or(Subject::Entry { register }, |index| {
                    argument(index as u8 + 1)
                }),
            flow::Definition::Write(at) => self.register_write(at, register),
            flow::Definition::Phi(at) => {
                if self.seen_phis.insert((at, register as u8)) {
                    self.pending_phis.push_back((at, register));
                }
                Subject::Phi {
                    register,
                    source: self.source(at),
                }
            }
        }
    }

    fn read_gpr(&mut self, at: usize, register: Register) -> Option<Subject> {
        // The shared variable anchors have no independent high-byte identity.
        if register.part == RegisterPart::High8 {
            return None;
        }
        let reaching = self.ssa.register(at, register.parent)?;
        if let flow::Definition::Write(at) = reaching
            && let Some(written) = flow::written_register(
                &self.layout.function.instructions[at].operation,
                register.parent,
            )
            && !flow::covers_register(written, register)
        {
            return None;
        }
        Some(self.definition(register.parent, reaching))
    }

    fn register_write(&self, at: usize, register: Gpr) -> Subject {
        let source = self.source(at);
        source.rva.map_or(
            Subject::RegisterVa {
                register,
                va: source.va,
            },
            |rva| {
                VarAnchor::Register {
                    gpr: register,
                    first_def_rva: rva,
                }
                .into()
            },
        )
    }

    fn emit_phis(&mut self, cancel: Cancellation<'_>) -> Result<(), Cancelled> {
        while let Some((at, register)) = self.pending_phis.pop_front() {
            cancel.check()?;
            let source = self.source(at);
            let subject = Subject::Phi { register, source };
            let evidence = Evidence::Op {
                source,
                rule: Rule::Phi,
            };
            if source.va == self.layout.function.entry_va {
                let from = self.definition(register, flow::Definition::Entry);
                self.into.add(
                    subject,
                    FactKind::PhiInput {
                        from,
                        predecessor: None,
                    },
                    evidence,
                );
            }
            for index in 0..self.layout.predecessors[at].len() {
                if self.into.exhausted() {
                    return Ok(());
                }
                let predecessor = self.layout.predecessors[at][index];
                if let Some(definition) = self.ssa.register_after(predecessor, register) {
                    let from = self.definition(register, definition);
                    if from != subject {
                        self.into.add(
                            subject,
                            FactKind::PhiInput {
                                from,
                                predecessor: Some(self.source(predecessor)),
                            },
                            evidence,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn evidence(&self, at: usize, rule: Rule) -> Evidence {
        Evidence::Op {
            source: self.source(at),
            rule,
        }
    }

    fn observe(&mut self, at: usize, subject: Subject, shape: Shape, rule: Rule) {
        self.into
            .shape(subject, shape, Strength::Observed, self.evidence(at, rule));
    }

    fn read_address_register(
        &mut self,
        at: usize,
        register: Gpr,
        width: AddressWidth,
    ) -> Option<Subject> {
        let part = match width {
            AddressWidth::W32 => RegisterPart::Low32,
            AddressWidth::W64 => RegisterPart::Full64,
        };
        self.read_gpr(
            at,
            Register {
                parent: register,
                part,
            },
        )
    }

    fn address_index(&mut self, at: usize, address: Address) {
        if let Some(index) = address
            .index
            .and_then(|index| self.read_address_register(at, index, address.width))
        {
            let bits = match address.width {
                AddressWidth::W32 => 32,
                AddressWidth::W64 => 64,
            };
            self.into.add(
                index,
                FactKind::ArrayIndex {
                    scale: address.scale,
                    bits,
                },
                self.evidence(at, Rule::Memory),
            );
        }
    }

    fn global(&self, address: Address) -> Subject {
        let va = address.displacement;
        self.image_base
            .and_then(|base| va.checked_sub(base))
            .and_then(|rva| u32::try_from(rva).ok())
            .map_or(Subject::UnmappedMemory { va }, |rva| {
                VarAnchor::Global { rva }.into()
            })
    }

    fn memory(
        &mut self,
        at: usize,
        address: Address,
        shape: Shape,
        access: AccessKind,
        rule: Rule,
    ) -> Option<Subject> {
        self.memory_with_strength(at, address, shape, access, rule, Strength::Observed)
    }

    fn memory_with_strength(
        &mut self,
        at: usize,
        address: Address,
        shape: Shape,
        access: AccessKind,
        rule: Rule,
        strength: Strength,
    ) -> Option<Subject> {
        self.address_index(at, address);
        if let Some(slot) = self
            .into
            .stack_location(self.source(at), shape.bits(), access)
        {
            let subject = stack_subject(slot.offset, slot.bits);
            self.into
                .shape(subject, shape, strength, self.evidence(at, rule));
            return slot.stable.then_some(subject);
        }
        if address.base.is_none() && address.index.is_none() {
            self.into.shape(
                self.global(address),
                shape,
                strength,
                self.evidence(at, rule),
            );
        }
        if let Some(base) = address
            .base
            .and_then(|base| self.read_address_register(at, base, address.width))
        {
            self.into.add(
                base,
                FactKind::Field {
                    displacement: displacement(address),
                    shape,
                    strength,
                    access,
                    index_scale: address.index.map(|_| address.scale),
                },
                self.evidence(at, rule),
            );
        }
        None
    }

    fn integer(
        &mut self,
        at: usize,
        operand: Location,
        access: AccessKind,
        kind: ScalarKind,
        rule: Rule,
    ) -> Option<Subject> {
        let shape = scalar(kind, operand.width().bits() as u16);
        let subject = match operand {
            Location::Memory { address, .. } => {
                return self.memory(at, address, shape, access, rule);
            }
            Location::Register { register } if access == AccessKind::Read => {
                self.read_gpr(at, register)?
            }
            Location::Register { register } if register.part != RegisterPart::High8 => {
                self.register_write(at, register.parent)
            }
            Location::Register { .. } => return None,
        };
        self.observe(at, subject, shape, rule);
        Some(subject)
    }

    fn value(
        &mut self,
        at: usize,
        operand: Value,
        kind: ScalarKind,
        rule: Rule,
    ) -> Option<Subject> {
        let Value::Read { location } = operand else {
            return None;
        };
        self.integer(at, location, AccessKind::Read, kind, rule)
    }

    fn vector_operand(
        &mut self,
        at: usize,
        operand: PackedLocation,
        shape: Shape,
        access: AccessKind,
        rule: Rule,
    ) {
        match operand {
            PackedLocation::Memory { address } => {
                self.memory(at, address, shape, access, rule);
            }
            PackedLocation::Register { register } => self.observe(
                at,
                Subject::VectorLane {
                    register,
                    source: self.source(at),
                    written: access == AccessKind::Write,
                },
                shape,
                rule,
            ),
        }
    }

    fn float(
        &mut self,
        at: usize,
        operand: ScalarLocation,
        bits: u16,
        access: AccessKind,
        rule: Rule,
    ) {
        let operand = match operand {
            ScalarLocation::Memory { address } => PackedLocation::Memory { address },
            ScalarLocation::Xmm { register } => PackedLocation::Register { register },
        };
        self.vector_operand(at, operand, scalar(ScalarKind::Float, bits), access, rule);
    }

    fn vector_write(&mut self, at: usize, register: Xmm, shape: Shape, rule: Rule) {
        self.vector_operand(
            at,
            PackedLocation::Register { register },
            shape,
            AccessKind::Write,
            rule,
        );
    }

    fn packed_conversion(
        &mut self,
        at: usize,
        source: PackedLocation,
        destination: Xmm,
        [input, output]: [Scalar; 2],
        lanes: u8,
        broadcast: bool,
    ) {
        if lanes == 0 || input.bits.max(output.bits) * u16::from(lanes) > 512 {
            self.into.mark_partial();
            return;
        }
        let read = if broadcast {
            Shape::Scalar { value: input }
        } else {
            Shape::Array {
                element: input,
                lanes,
            }
        };
        self.vector_operand(at, source, read, AccessKind::Read, Rule::Convert);
        self.vector_write(
            at,
            destination,
            Shape::Array {
                element: output,
                lanes,
            },
            Rule::Convert,
        );
    }

    fn compare(&mut self, at: usize, condition: Condition) {
        let kind = match condition {
            Condition::Less
            | Condition::LessOrEqual
            | Condition::Greater
            | Condition::GreaterOrEqual => ScalarKind::Signed,
            Condition::Below
            | Condition::BelowOrEqual
            | Condition::Above
            | Condition::AboveOrEqual => ScalarKind::Unsigned,
            _ => return,
        };
        let Some(flow::Definition::Write(compare)) = self.ssa.flags(at) else {
            return;
        };
        let Operation::Compare {
            left,
            right,
            operator: Alu::Subtract,
            ..
        } = self.layout.function.instructions[compare].operation
        else {
            return;
        };
        self.value(compare, left, kind, Rule::Compare);
        self.value(compare, right, kind, Rule::Compare);
    }

    fn integer_move(&mut self, at: usize, destination: Location, source: Value, extend: Extend) {
        let destination_subject = self.integer(
            at,
            destination,
            AccessKind::Write,
            ScalarKind::Bits,
            Rule::Move,
        );
        let from_bits = source.width().bits() as u16;
        let to_bits = destination.width().bits() as u16;
        let from = self.value(at, source, ScalarKind::Bits, Rule::Move);
        if extend != Extend::None {
            let shape = scalar(
                if extend == Extend::Sign {
                    ScalarKind::Signed
                } else {
                    ScalarKind::Unsigned
                },
                from_bits,
            );
            let strength = if extend == Extend::Sign {
                Strength::Observed
            } else {
                Strength::Weak
            };
            if let Some(from) = from {
                self.into
                    .shape(from, shape, strength, self.evidence(at, Rule::Extend));
            } else if let Value::Read {
                location: Location::Memory { address, .. },
            } = source
            {
                self.memory_with_strength(
                    at,
                    address,
                    shape,
                    AccessKind::Read,
                    Rule::Extend,
                    strength,
                );
            }
        } else if let (Some(subject), Some(from)) = (destination_subject, from) {
            let evidence = self.evidence(at, Rule::Move);
            if from_bits == to_bits {
                self.into.add(
                    subject,
                    FactKind::Copy {
                        from,
                        bits: to_bits,
                    },
                    evidence,
                );
            } else if to_bits < from_bits {
                self.into.add(
                    subject,
                    FactKind::Truncate {
                        from,
                        from_bits,
                        to_bits,
                    },
                    evidence,
                );
            }
        }
    }

    fn lea(&mut self, at: usize, destination: Register, address: Address) {
        if destination.part != RegisterPart::Full64 || address.width != AddressWidth::W64 {
            return;
        }
        let subject = self.register_write(at, destination.parent);
        let evidence = self.evidence(at, Rule::Address);
        if let Some(slot) = self
            .into
            .stack_location(self.source(at), 0, AccessKind::Address)
        {
            self.into.add(
                subject,
                FactKind::AddressOf {
                    target: stack_subject(slot.offset, 0),
                },
                evidence,
            );
        } else if address.base.is_none() && address.index.is_none() {
            self.into.add(
                subject,
                FactKind::AddressOf {
                    target: self.global(address),
                },
                evidence,
            );
        } else if let Some(base) = address
            .base
            .and_then(|base| self.read_address_register(at, base, address.width))
        {
            if address.index.is_none() {
                self.into.add(
                    subject,
                    FactKind::InteriorPointer {
                        base,
                        displacement: displacement(address),
                    },
                    evidence,
                );
            } else {
                self.into
                    .add(subject, FactKind::PointerArithmetic { base }, evidence);
            }
        }
    }

    fn implicit_integer(&mut self, at: usize, operand: Location, kind: ScalarKind, rule: Rule) {
        self.integer(at, operand, AccessKind::Read, kind, rule);
        let (low, high) = ir::accumulator_halves(operand.width());
        self.integer(
            at,
            Location::Register { register: low },
            AccessKind::Read,
            kind,
            rule,
        );
        if rule == Rule::Divide && low.parent != high.parent {
            self.integer(
                at,
                Location::Register { register: high },
                AccessKind::Read,
                kind,
                rule,
            );
        }
        if low.parent == high.parent {
            self.observe(
                at,
                self.register_write(at, low.parent),
                scalar(kind, 16),
                rule,
            );
        } else {
            for register in [low, high] {
                self.integer(
                    at,
                    Location::Register { register },
                    AccessKind::Write,
                    kind,
                    rule,
                );
            }
        }
    }

    fn instruction(&mut self, at: usize, instruction: &ir::Instruction) {
        use AccessKind::{Read, ReadWrite, Write};
        use Operation::*;
        use ScalarKind::{Bits, Float, Signed, Unsigned};
        match instruction.operation {
            Move {
                destination,
                source,
                extend,
            } => self.integer_move(at, destination, source, extend),
            Address {
                destination,
                address,
            } => self.lea(at, destination, address),
            Update {
                destination,
                operator,
                source,
                ..
            } => {
                self.value(at, source, Bits, Rule::Arithmetic);
                let to = self.integer(at, destination, ReadWrite, Bits, Rule::Arithmetic);
                if let Location::Register { register } = destination
                    && register.part == RegisterPart::Full64
                    && matches!(operator, Alu::Add | Alu::Subtract)
                    && let (Some(subject), Some(base)) = (to, self.read_gpr(at, register))
                {
                    self.into.add(
                        subject,
                        FactKind::PointerArithmetic { base },
                        self.evidence(at, Rule::Arithmetic),
                    );
                }
            }
            Compare { left, right, .. } => {
                self.value(at, left, Bits, Rule::Memory);
                self.value(at, right, Bits, Rule::Memory);
            }
            Branch { condition, .. } => self.compare(at, condition),
            ConditionalMove {
                destination,
                source,
                condition,
            } => {
                self.compare(at, condition);
                self.integer(at, source, Read, Bits, Rule::Memory);
                self.integer(
                    at,
                    Location::Register {
                        register: destination,
                    },
                    Write,
                    Bits,
                    Rule::Move,
                );
            }
            SetCondition {
                destination,
                condition,
            } => {
                self.compare(at, condition);
                self.integer(at, destination, Write, Bits, Rule::Memory);
            }
            Shift {
                destination,
                operator,
                count,
            } => {
                if count == ir::ShiftCount::Cl {
                    // The count is a byte read with no signedness.
                    self.integer(
                        at,
                        Location::Register {
                            register: ir::ShiftCount::REGISTER,
                        },
                        Read,
                        Bits,
                        Rule::Shift,
                    );
                }
                let kind = match operator {
                    ir::Shift::RightArithmetic => Signed,
                    ir::Shift::RightLogical => Unsigned,
                    ir::Shift::Left | ir::Shift::RotateLeft | ir::Shift::RotateRight => Bits,
                };
                if matches!(destination, Location::Register { .. }) {
                    self.integer(at, destination, Read, kind, Rule::Shift);
                }
                self.integer(at, destination, ReadWrite, kind, Rule::Shift);
            }
            Multiply {
                destination,
                left,
                right,
            } => {
                self.value(at, left, Bits, Rule::Multiply);
                self.value(at, right, Bits, Rule::Multiply);
                self.integer(
                    at,
                    Location::Register {
                        register: destination,
                    },
                    Write,
                    Bits,
                    Rule::Multiply,
                );
            }
            WideMultiply { factor, signed } => self.implicit_integer(
                at,
                factor,
                if signed { Signed } else { Unsigned },
                Rule::Multiply,
            ),
            SignedDivide { divisor } => self.implicit_integer(at, divisor, Signed, Rule::Divide),
            UnsignedDivide { divisor } => {
                self.implicit_integer(at, divisor, Unsigned, Rule::Divide)
            }
            ScalarMove {
                destination,
                source,
                width,
            } => {
                let bits = u16::from(width.bytes()) * 8;
                self.float(at, source, bits, Read, Rule::Float);
                self.float(at, destination, bits, Write, Rule::Float);
            }
            ScalarArithmetic {
                destination,
                source,
                width,
                ..
            }
            | ScalarSqrt {
                destination,
                source,
                width,
            }
            | AvxScalarArithmetic {
                destination,
                source,
                width,
                ..
            }
            | AvxScalarSqrt {
                destination,
                source,
                width,
                ..
            } => {
                let bits = u16::from(width.bytes()) * 8;
                self.float(at, source, bits, Read, Rule::Float);
                self.vector_write(at, destination, scalar(Float, bits), Rule::Float);
            }
            ScalarCompare {
                left, right, width, ..
            } => {
                let bits = u16::from(width.bytes()) * 8;
                self.float(
                    at,
                    ScalarLocation::Xmm { register: left },
                    bits,
                    Read,
                    Rule::Float,
                );
                self.float(at, right, bits, Read, Rule::Float);
            }
            LoadAvxScalar {
                destination,
                address,
                width,
            } => {
                let shape = scalar(Float, u16::from(width.bytes()) * 8);
                self.memory(at, address, shape, Read, Rule::Float);
                self.vector_write(at, destination, shape, Rule::Float);
            }
            SignedToScalar {
                destination,
                source,
                width,
            }
            | UnsignedToScalar {
                destination,
                source,
                width,
                ..
            } => {
                let kind = if matches!(instruction.operation, SignedToScalar { .. }) {
                    Signed
                } else {
                    Unsigned
                };
                self.integer(at, source, Read, kind, Rule::Convert);
                self.vector_write(
                    at,
                    destination,
                    scalar(Float, u16::from(width.bytes()) * 8),
                    Rule::Convert,
                );
            }
            ScalarToSigned {
                destination,
                source,
                width,
                ..
            }
            | ScalarToUnsigned {
                destination,
                source,
                width,
                ..
            } => {
                let kind = if matches!(instruction.operation, ScalarToSigned { .. }) {
                    Signed
                } else {
                    Unsigned
                };
                self.float(
                    at,
                    source,
                    u16::from(width.bytes()) * 8,
                    Read,
                    Rule::Convert,
                );
                self.integer(
                    at,
                    Location::Register {
                        register: destination,
                    },
                    Write,
                    kind,
                    Rule::Convert,
                );
            }
            ConvertScalar {
                destination,
                source,
                from,
                to,
                ..
            } => {
                self.float(at, source, u16::from(from.bytes()) * 8, Read, Rule::Convert);
                self.vector_write(
                    at,
                    destination,
                    scalar(Float, u16::from(to.bytes()) * 8),
                    Rule::Convert,
                );
            }
            IntegerToHalf {
                destination,
                source,
                signed,
                ..
            } => {
                self.integer(
                    at,
                    source,
                    Read,
                    if signed { Signed } else { Unsigned },
                    Rule::Convert,
                );
                self.vector_write(at, destination, scalar(Float, 16), Rule::Convert);
            }
            HalfToInteger {
                destination,
                source,
                signed,
                ..
            } => {
                self.float(at, source, 16, Read, Rule::Convert);
                self.integer(
                    at,
                    Location::Register {
                        register: destination,
                    },
                    Write,
                    if signed { Signed } else { Unsigned },
                    Rule::Convert,
                );
            }
            PackedConvert {
                destination,
                source,
                conversion,
                lanes,
                vex,
            } => {
                if conversion.byte_widths(lanes, vex).is_none() {
                    self.into.mark_partial();
                    return;
                }
                let (input, output) = conversion.element_widths();
                let (from, to) = match conversion {
                    PackedConversion::DqToPs | PackedConversion::DqToPd => (Signed, Float),
                    PackedConversion::PsToPd | PackedConversion::PdToPs => (Float, Float),
                    _ => (Float, Signed),
                };
                self.vector_operand(
                    at,
                    source,
                    vector(from, u16::from(input.bytes()) * 8, lanes),
                    Read,
                    Rule::Convert,
                );
                self.vector_write(
                    at,
                    destination,
                    vector(to, u16::from(output.bytes()) * 8, lanes),
                    Rule::Convert,
                );
            }
            PackedHalfInteger {
                destination,
                source,
                conversion,
                lanes,
                broadcast,
                ..
            } => {
                let (input, output) = conversion.widths();
                let (from, to) = match conversion {
                    PackedHalfConversion::ToHalf { signed: true, .. } => (Signed, Float),
                    PackedHalfConversion::ToHalf { signed: false, .. } => (Unsigned, Float),
                    PackedHalfConversion::ToInteger { signed: true, .. } => (Float, Signed),
                    PackedHalfConversion::ToInteger { signed: false, .. } => (Float, Unsigned),
                };
                self.packed_conversion(
                    at,
                    source,
                    destination,
                    [
                        Scalar {
                            kind: from,
                            bits: input.bits() as u16,
                        },
                        Scalar {
                            kind: to,
                            bits: output.bits() as u16,
                        },
                    ],
                    lanes,
                    broadcast,
                );
            }
            EvexPackedUnsigned {
                destination,
                source,
                conversion,
                lanes,
                broadcast,
                ..
            } => {
                let (from, to, input, output) = match conversion {
                    PackedUnsignedConversion::ToFloat { input, output, .. } => {
                        (Unsigned, Float, input, output)
                    }
                    PackedUnsignedConversion::ToUnsigned { input, output, .. } => {
                        (Float, Unsigned, input, output)
                    }
                };
                self.packed_conversion(
                    at,
                    source,
                    destination,
                    [
                        Scalar {
                            kind: from,
                            bits: u16::from(input.bytes()) * 8,
                        },
                        Scalar {
                            kind: to,
                            bits: u16::from(output.bytes()) * 8,
                        },
                    ],
                    lanes,
                    broadcast,
                );
            }
            WidenF16 {
                destination,
                source,
                width,
            } => {
                self.packed_conversion(
                    at,
                    source,
                    destination,
                    [
                        Scalar {
                            kind: Float,
                            bits: 16,
                        },
                        Scalar {
                            kind: Float,
                            bits: 32,
                        },
                    ],
                    width.bytes() / 4,
                    false,
                );
            }
            NarrowF16 {
                destination,
                source,
                width,
                ..
            } => {
                let lanes = width.bytes() / 4;
                self.vector_operand(
                    at,
                    PackedLocation::Register { register: source },
                    vector(Float, 32, lanes),
                    Read,
                    Rule::Convert,
                );
                self.vector_operand(
                    at,
                    destination,
                    vector(Float, 16, lanes),
                    Write,
                    Rule::Convert,
                );
            }
            LoadVector {
                destination,
                address,
                width,
                ..
            } => {
                let shape = scalar(Bits, u16::from(width.bytes()) * 8);
                self.memory(at, address, shape, Read, Rule::VectorMove);
                self.vector_write(at, destination, shape, Rule::VectorMove);
            }
            LoadXmm {
                destination,
                address,
                ..
            } => {
                let shape = scalar(Bits, 128);
                self.memory(at, address, shape, Read, Rule::VectorMove);
                self.vector_write(at, destination, shape, Rule::VectorMove);
            }
            StoreXmm {
                source, address, ..
            } => {
                let shape = scalar(Bits, 128);
                self.memory(at, address, shape, Write, Rule::VectorMove);
                self.vector_operand(
                    at,
                    PackedLocation::Register { register: source },
                    shape,
                    Read,
                    Rule::VectorMove,
                );
            }
            StoreVector {
                source,
                address,
                width,
                ..
            } => {
                let shape = scalar(Bits, u16::from(width.bytes()) * 8);
                self.memory(at, address, shape, Write, Rule::VectorMove);
                self.vector_operand(
                    at,
                    PackedLocation::Register { register: source },
                    shape,
                    Read,
                    Rule::VectorMove,
                );
            }
            AvxPackedArithmetic {
                destination,
                source,
                width,
                element_width,
                ..
            }
            | AvxPackedSqrt {
                destination,
                source,
                width,
                element_width,
            } => {
                let shape = vector(
                    Float,
                    u16::from(element_width.bytes()) * 8,
                    width.bytes() / element_width.bytes(),
                );
                self.vector_operand(at, source, shape, Read, Rule::Float);
                self.vector_write(at, destination, shape, Rule::Float);
            }
            FusedMultiplyAdd {
                destination,
                third: source,
                element_width,
                vector_width,
                ..
            }
            | FloatMaskCompare {
                destination,
                rhs: source,
                element_width,
                vector_width,
                ..
            } => {
                let bits = u16::from(element_width.bytes()) * 8;
                let shape = vector_width.map_or(scalar(Float, bits), |width| {
                    vector(Float, bits, width.bytes() / element_width.bytes())
                });
                self.vector_operand(at, source, shape, Read, Rule::Float);
                let result = if matches!(instruction.operation, FloatMaskCompare { .. }) {
                    scalar(Bits, shape.bits())
                } else {
                    shape
                };
                self.vector_write(at, destination, result, Rule::Float);
            }
            EvexFusedMultiplyAdd {
                destination,
                third,
                element_width,
                lanes,
                broadcast,
                ..
            } => {
                let bits = u16::from(element_width.bytes()) * 8;
                if lanes == 0 || bits * u16::from(lanes) > 512 {
                    self.into.mark_partial();
                    return;
                }
                let packed = if lanes == 1 {
                    scalar(Float, bits)
                } else {
                    vector(Float, bits, lanes)
                };
                let source_shape = if broadcast {
                    scalar(Float, bits)
                } else {
                    packed
                };
                self.vector_operand(at, third, source_shape, Read, Rule::Float);
                self.vector_write(at, destination, packed, Rule::Float);
            }
            Return { .. } if self.into.frame.scalar_result.is_none() => {
                if let Some(definition @ (flow::Definition::Write(_) | flow::Definition::Phi(_))) =
                    self.ssa.register(at, Gpr::Rax)
                {
                    let from = self.definition(Gpr::Rax, definition);
                    self.into.add(
                        Subject::Return,
                        FactKind::ReturnValue { from },
                        self.evidence(at, Rule::Return),
                    );
                }
            }
            Unknown { .. } => self.into.mark_partial(),
            _ => {}
        }
    }
}

fn displacement(address: Address) -> i64 {
    match address.width {
        AddressWidth::W32 => i64::from(address.displacement as i32),
        AddressWidth::W64 => address.displacement as i64,
    }
}
