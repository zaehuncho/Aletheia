//! Frame-address taint of the vector state, one entry per XMM, YMM or ZMM
//! register and per mask register, plus MXCSR.
//!
//! A register written only from untainted inputs is untainted again, so the
//! taint left by one call's volatile results does not outlive the register
//! that held it.

use super::*;

/// What a vector register may hold, ordered from no claim upwards.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Taint {
    #[default]
    Unrelated,
    /// See [`StackAlias::Callee`].
    Callee,
    Possible,
}

impl Taint {
    pub(super) fn of(alias: StackAlias) -> Self {
        match alias {
            StackAlias::Unrelated => Self::Unrelated,
            StackAlias::Callee => Self::Callee,
            // A vector copy keeps no exact frame address, and no incoming RBP
            // provenance either: it may be any frame address.
            StackAlias::Possible
            | StackAlias::Exact(_)
            | StackAlias::Indexed(_)
            | StackAlias::Caller => Self::Possible,
        }
    }

    pub(super) fn alias(self) -> StackAlias {
        match self {
            Self::Unrelated => StackAlias::Unrelated,
            Self::Callee => StackAlias::Callee,
            Self::Possible => StackAlias::Possible,
        }
    }
}

/// The register an operation writes in the vector state.
#[derive(Clone, Copy)]
pub(super) enum Target {
    Xmm(Xmm),
    Mask(MaskRegister),
    Mxcsr,
    /// VZEROALL: XMM0-15 become zero.
    ZeroLegacy,
}

/// What an operation reads from and writes to the vector state. A write that
/// keeps some bits of its destination lists the destination as read.
#[derive(Clone, Copy, Default)]
pub(super) struct Flow {
    xmm_reads: u32,
    mask_reads: u8,
    mxcsr_read: bool,
    target: Option<Target>,
    /// The value is copied unchanged, so a callee-derived value stays one.
    /// Any other computation over a tainted input is `Possible`.
    moves: bool,
    /// The write keeps some bits of its destination.
    merges: bool,
    /// The bytes a moving transfer copies, when fewer than a whole register.
    bytes: Option<u32>,
}

impl Flow {
    fn read(mut self, register: Xmm) -> Self {
        self.xmm_reads |= 1 << register as u32;
        self
    }

    fn read_scalar(self, location: ScalarLocation) -> Self {
        match location {
            ScalarLocation::Xmm { register } => self.read(register),
            ScalarLocation::Memory { .. } => self,
        }
    }

    fn read_packed(self, location: PackedLocation) -> Self {
        match location {
            PackedLocation::Register { register } => self.read(register),
            PackedLocation::Memory { .. } => self,
        }
    }

    fn read_mask(mut self, mask: Option<VectorMask>) -> Self {
        if let Some(mask) = mask {
            self.mask_reads |= 1 << mask.register as u8;
        }
        self
    }

    /// Write `register`, keeping its other bits unless `replaces`.
    fn write(self, register: Xmm, replaces: bool) -> Self {
        let flow = Self {
            target: Some(Target::Xmm(register)),
            merges: !replaces,
            ..self
        };
        if replaces { flow } else { flow.read(register) }
    }

    fn moving(self) -> Self {
        Self {
            moves: true,
            ..self
        }
    }

    /// A moving transfer of `bytes` bytes.
    fn moving_bytes(self, bytes: u32) -> Self {
        Self {
            bytes: Some(bytes),
            ..self.moving()
        }
    }
}

const ALL_MASKS: [MaskRegister; 8] = MaskRegister::ALL;

/// The vector-state effect of every operation. The match lists every variant
/// with no catch-all, so a new IR operation cannot silently drop a transfer.
pub(super) fn flow(operation: &Operation) -> Flow {
    let none = Flow::default();
    match *operation {
        Operation::ScalarMove {
            destination,
            source,
            width,
        } => match (destination, source) {
            (ScalarLocation::Xmm { register }, ScalarLocation::Xmm { register: source }) => none
                .read(source)
                .write(register, false)
                .moving_bytes(scalar_bytes(width)),
            (ScalarLocation::Xmm { register }, ScalarLocation::Memory { .. }) => none
                .write(register, false)
                .moving_bytes(scalar_bytes(width)),
            (ScalarLocation::Memory { .. }, source) => {
                none.read_scalar(source).moving_bytes(scalar_bytes(width))
            }
        },
        Operation::BitsToXmm {
            destination,
            source,
            zero_above_xmm,
        } => none
            .write(destination, zero_above_xmm)
            .moving_bytes(source.width().bits() / 8),
        Operation::XmmToBits {
            destination,
            source,
        } => none
            .read(source)
            .moving_bytes(destination.width().bits() / 8),
        Operation::CopyLow64BitsXmm {
            destination,
            source,
            zero_above_xmm,
        } => none
            .read(source)
            .write(destination, zero_above_xmm)
            .moving_bytes(8),
        Operation::MergeAvxScalar {
            destination,
            merge,
            source,
            ..
        } => none.read(merge).read(source).write(destination, true),
        Operation::LoadAvxScalar {
            destination, width, ..
        } => none
            .write(destination, true)
            .moving_bytes(scalar_bytes(width)),
        Operation::ScalarArithmetic {
            destination,
            source,
            ..
        }
        | Operation::ScalarSqrt {
            destination,
            source,
            ..
        } => none.read_scalar(source).write(destination, false),
        Operation::AvxScalarArithmetic {
            destination,
            left,
            source,
            ..
        } => none.read(left).read_scalar(source).write(destination, true),
        Operation::AvxScalarSqrt {
            destination,
            merge,
            source,
            ..
        } => none
            .read(merge)
            .read_scalar(source)
            .write(destination, true),
        Operation::AvxPackedArithmetic {
            destination,
            left,
            source,
            ..
        } => none.read(left).read_packed(source).write(destination, true),
        Operation::AvxPackedSqrt {
            destination,
            source,
            ..
        } => none.read_packed(source).write(destination, true),
        Operation::FusedMultiplyAdd {
            destination,
            second,
            third,
            ..
        } => none
            .read(second)
            .read_packed(third)
            .write(destination, false),
        Operation::EvexFusedMultiplyAdd {
            destination,
            second,
            third,
            mask,
            ..
        } => none
            .read(second)
            .read_packed(third)
            .read_mask(mask)
            .write(destination, false),
        Operation::FloatMaskCompare {
            destination,
            lhs,
            rhs,
            ..
        } => none.read(lhs).read_packed(rhs).write(destination, false),
        Operation::PackedConvert {
            destination,
            source,
            vex,
            ..
        } => none.read_packed(source).write(destination, vex),
        Operation::WidenF16 {
            destination,
            source,
            ..
        } => none.read_packed(source).write(destination, true),
        Operation::NarrowF16 {
            destination,
            source,
            ..
        } => match destination {
            PackedLocation::Register { register } => none.read(source).write(register, true),
            PackedLocation::Memory { .. } => none.read(source),
        },
        Operation::EstimateFloat {
            destination,
            source,
            merge,
            ..
        } => {
            let flow = none.read_packed(source).write(destination, false);
            match merge {
                Some(merge) => flow.read(merge),
                None => flow,
            }
        }
        Operation::ScalarCompare { left, right, .. } => none.read(left).read_scalar(right),
        Operation::SignedToScalar { destination, .. } => none.write(destination, false),
        Operation::UnsignedToScalar {
            destination, merge, ..
        }
        | Operation::IntegerToHalf {
            destination, merge, ..
        } => none.read(merge).write(destination, true),
        Operation::ScalarToSigned { source, .. }
        | Operation::ScalarToUnsigned { source, .. }
        | Operation::HalfToInteger { source, .. } => none.read_scalar(source),
        Operation::PackedHalfInteger {
            destination,
            source,
            mask,
            ..
        }
        | Operation::EvexPackedUnsigned {
            destination,
            source,
            mask,
            ..
        } => none
            .read_packed(source)
            .read_mask(mask)
            .write(destination, mask.is_none()),
        Operation::MoveMask {
            destination,
            source,
            width,
        } => {
            let mut flow = none.moving_bytes(width.bits() / 8);
            if let MaskLocation::Register { register } = source {
                flow.mask_reads |= 1 << register as u8;
            }
            if let MaskLocation::Register { register } = destination {
                flow.target = Some(Target::Mask(register));
            }
            flow
        }
        Operation::ConvertScalar {
            destination,
            source,
            merge,
            ..
        } => {
            let flow = none.read_scalar(source);
            match merge {
                Some(merge) => flow.read(merge).write(destination, true),
                None => flow.write(destination, false),
            }
        }
        // Legacy forms write XMM only and keep the upper YMM bits.
        Operation::ZeroXmm { destination } | Operation::LoadXmm { destination, .. } => {
            none.write(destination, false).moving()
        }
        Operation::CopyXmm {
            destination,
            source,
        } => none.read(source).write(destination, false).moving(),
        // Legacy lane arithmetic and PSRLDQ compute into XMM and keep the
        // upper YMM bits.
        Operation::PackedDword {
            destination,
            source,
            ..
        } => none.read_packed(source).write(destination, false),
        Operation::ShiftXmmBytesRight { destination, .. } => none.write(destination, false),
        Operation::StoreXmm { source, .. } | Operation::StoreVector { source, .. } => {
            none.read(source).moving()
        }
        Operation::CopyVector {
            destination,
            source,
            ..
        } => none.read(source).write(destination, true).moving(),
        Operation::LoadVector { destination, .. } | Operation::ZeroVector { destination } => {
            none.write(destination, true).moving()
        }
        // VZEROUPPER only clears bits, so no register gains taint.
        Operation::ZeroVectorUpper => none,
        Operation::ZeroVectors => Flow {
            target: Some(Target::ZeroLegacy),
            ..none
        },
        Operation::LoadMxcsr { .. } => Flow {
            target: Some(Target::Mxcsr),
            ..none
        },
        Operation::StoreMxcsr { .. } => Flow {
            mxcsr_read: true,
            ..none
        }
        .moving_bytes(4),
        Operation::Nop
        | Operation::Move { .. }
        | Operation::ConditionalMove { .. }
        | Operation::SetCondition { .. }
        | Operation::Address { .. }
        | Operation::Update { .. }
        | Operation::Compare { .. }
        | Operation::Multiply { .. }
        | Operation::WideMultiply { .. }
        | Operation::SignExtendDividend { .. }
        | Operation::SignedDivide { .. }
        | Operation::UnsignedDivide { .. }
        | Operation::BitComplement { .. }
        | Operation::BitReset { .. }
        | Operation::BitSet { .. }
        | Operation::Negate { .. }
        | Operation::BitNot { .. }
        | Operation::Shift { .. }
        | Operation::SetDirection { .. }
        | Operation::RepeatByte { .. }
        | Operation::BitTest { .. }
        | Operation::BitScanForward { .. }
        | Operation::BitScanReverse { .. }
        | Operation::CarryArithmetic { .. }
        | Operation::FlaglessShift { .. }
        | Operation::FlaglessRotateRight { .. }
        | Operation::DoubleShift { .. }
        | Operation::CarryRotate { .. }
        | Operation::CarryControl { .. }
        | Operation::Push { .. }
        | Operation::Pop { .. }
        | Operation::Jump { .. }
        | Operation::Branch { .. }
        | Operation::Call { .. }
        | Operation::Return { .. }
        | Operation::Unknown { .. } => none,
    }
}

/// The taint of every vector, mask and MXCSR register.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Vectors {
    xmm: [Taint; Xmm::ALL.len()],
    masks: [Taint; ALL_MASKS.len()],
    mxcsr: Taint,
}

impl Vectors {
    /// The taint of what `flow` reads.
    pub(super) fn read(&self, flow: Flow) -> StackAlias {
        let xmm = (0..Xmm::ALL.len())
            .filter(|index| flow.xmm_reads & (1 << index) != 0)
            .map(|index| self.xmm[index]);
        let masks = (0..ALL_MASKS.len())
            .filter(|index| flow.mask_reads & (1 << index) != 0)
            .map(|index| self.masks[index]);
        let mxcsr = flow.mxcsr_read.then_some(self.mxcsr);
        let taint = xmm.chain(masks).chain(mxcsr).max().unwrap_or_default();
        // As for a GPR, only a complete, unchanged copy of at least eight
        // bytes keeps a callee-derived value; a narrower read of one is
        // `Possible`, so storing it outside the frame escapes (re-review 4,
        // M1).
        if taint == Taint::Unrelated || flow.moves && flow.bytes.is_none_or(|bytes| bytes >= 8) {
            taint.alias()
        } else {
            StackAlias::Possible
        }
    }

    /// Apply the write of `flow`, whose GPR or memory input is `input`.
    pub(super) fn write(&mut self, flow: Flow, sources: StackAlias, input: StackAlias) {
        let Some(target) = flow.target else {
            return;
        };
        let old = match target {
            Target::Xmm(register) => self.xmm[register as usize],
            Target::Mask(register) => self.masks[register as usize],
            Target::Mxcsr => self.mxcsr,
            Target::ZeroLegacy => Taint::Unrelated,
        };
        let mut taint = Taint::of(sources).max(Taint::of(input));
        // Only a complete, unchanged copy of at least eight bytes keeps a
        // callee-derived value; a computation, a write that merges into a
        // tainted destination, or a narrower copy may hold a new value.
        if taint != Taint::Unrelated
            && (!flow.moves
                || flow.merges && old != Taint::Unrelated
                || flow.bytes.is_some_and(|bytes| bytes < 8))
        {
            taint = Taint::Possible;
        }
        match target {
            Target::Xmm(register) => self.xmm[register as usize] = taint,
            Target::Mask(register) => self.masks[register as usize] = taint,
            Target::Mxcsr => self.mxcsr = taint,
            Target::ZeroLegacy => self.xmm[..Xmm::LEGACY.len()].fill(Taint::Unrelated),
        }
    }

    /// The strongest taint of any register, for an unmodelled vector input.
    pub(super) fn strongest(&self) -> StackAlias {
        self.registers().max().unwrap_or_default().alias()
    }

    /// Whether an unproved callee could read a callee-derived value here.
    /// MXCSR keeps at most sixteen defined bits, so it cannot hold an address.
    pub(super) fn holds_callee_values(&self) -> bool {
        self.xmm
            .iter()
            .chain(&self.masks)
            .any(|taint| *taint == Taint::Callee)
    }

    fn registers(&self) -> impl Iterator<Item = Taint> + '_ {
        self.xmm
            .iter()
            .chain(&self.masks)
            .chain(std::iter::once(&self.mxcsr))
            .copied()
    }

    /// Whether a frame address this function created may sit in any register.
    pub(super) fn holds_frame_bits(&self) -> bool {
        self.registers().any(|taint| taint == Taint::Possible)
    }

    /// After a call, the volatile XMM registers (0-5 and 16-31) and the mask
    /// registers hold `result`. Win64 preserves only the low 128 bits of
    /// XMM6-15; their upper YMM and ZMM halves are volatile, so they combine
    /// their own taint with `result`.
    pub(super) fn after_call(&mut self, result: StackAlias) {
        let result = Taint::of(result);
        for (index, taint) in self.xmm.iter_mut().enumerate() {
            *taint = if (6..16).contains(&index) {
                (*taint).max(result)
            } else {
                result
            };
        }
        self.masks.fill(result);
    }

    pub(super) fn join(&mut self, other: &Self) {
        for (mine, theirs) in self.xmm.iter_mut().zip(other.xmm) {
            *mine = (*mine).max(theirs);
        }
        for (mine, theirs) in self.masks.iter_mut().zip(other.masks) {
            *mine = (*mine).max(theirs);
        }
        self.mxcsr = self.mxcsr.max(other.mxcsr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(vectors: &mut Vectors, operation: &Operation) {
        let flow = flow(operation);
        vectors.write(flow, vectors.read(flow), StackAlias::Unrelated);
    }

    #[test]
    fn a_volatile_result_register_is_clean_once_fully_rewritten() {
        let mut vectors = Vectors::default();
        vectors.after_call(StackAlias::Callee);
        assert!(vectors.holds_callee_values());
        assert!(!vectors.holds_frame_bits());
        for register in Xmm::ALL {
            {
                apply(
                    &mut vectors,
                    &Operation::LoadVector {
                        destination: register,
                        address: rsp_slot(0),
                        width: VectorWidth::W256,
                        aligned: false,
                    },
                );
            }
        }
        assert!(
            vectors.holds_callee_values(),
            "the mask registers are volatile too"
        );
        vectors.masks.fill(Taint::Unrelated);
        assert!(!vectors.holds_callee_values());
        // A legacy load keeps the upper bits of its destination.
        vectors.xmm[0] = Taint::Callee;
        apply(
            &mut vectors,
            &Operation::LoadXmm {
                destination: Xmm::Xmm0,
                address: rsp_slot(0),
                aligned: false,
            },
        );
        assert_eq!(
            vectors.xmm[0],
            Taint::Possible,
            "the load merges into a tainted register"
        );
        vectors.xmm[0] = Taint::Callee;
        // Arithmetic on a callee value computes a possible frame address.
        apply(
            &mut vectors,
            &Operation::AvxPackedArithmetic {
                destination: Xmm::Xmm1,
                left: Xmm::Xmm0,
                source: PackedLocation::Register {
                    register: Xmm::Xmm2,
                },
                width: VectorWidth::W128,
                element_width: ScalarWidth::W32,
                operator: ScalarOperator::Add,
            },
        );
        assert_eq!(vectors.xmm[1], Taint::Possible);
        assert!(vectors.holds_frame_bits());
        // A nonvolatile register keeps its taint across a call, and its
        // volatile upper half may take the result.
        vectors.xmm[7] = Taint::Possible;
        vectors.xmm[8] = Taint::Unrelated;
        vectors.after_call(StackAlias::Callee);
        assert_eq!(vectors.xmm[7], Taint::Possible);
        assert_eq!(vectors.xmm[8], Taint::Callee);
        assert_eq!(vectors.xmm[1], Taint::Callee);
    }

    /// The write rule does not rely on its input being classified by width:
    /// a narrow copy of a callee-derived input keeps no `Callee` claim, and a
    /// narrow read of a callee-derived register is `Possible`.
    #[test]
    fn narrow_copies_keep_no_callee_claim_on_either_side() {
        let mut vectors = Vectors::default();
        let narrow = flow(&Operation::LoadAvxScalar {
            destination: Xmm::Xmm0,
            address: rsp_slot(0),
            width: ScalarWidth::W32,
        });
        vectors.write(narrow, StackAlias::Unrelated, StackAlias::Callee);
        assert_eq!(vectors.xmm[0], Taint::Possible);
        let whole = flow(&Operation::LoadAvxScalar {
            destination: Xmm::Xmm0,
            address: rsp_slot(0),
            width: ScalarWidth::W64,
        });
        vectors.write(whole, StackAlias::Unrelated, StackAlias::Callee);
        assert_eq!(vectors.xmm[0], Taint::Callee);
        let store = |width| {
            flow(&Operation::ScalarMove {
                destination: ScalarLocation::Memory {
                    address: rsp_slot(0),
                },
                source: ScalarLocation::Xmm {
                    register: Xmm::Xmm0,
                },
                width,
            })
        };
        assert_eq!(vectors.read(store(ScalarWidth::W32)), StackAlias::Possible);
        assert_eq!(vectors.read(store(ScalarWidth::W64)), StackAlias::Callee);
    }
}
