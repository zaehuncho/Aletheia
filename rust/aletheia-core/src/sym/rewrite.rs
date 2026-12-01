//! Canonical rewrites (T09 section 4.3).
//!
//! Rewrites run inside the smart constructors behind [`TermPool::build`], as in
//! the Python engine's `_bin`; [`TermPool::simplify`] rebuilds a term bottom-up
//! through them until it reaches a fixpoint. Each rule is a [`RewriteRule`]
//! value, and the pool records which rules fired, so a proof can cite them.
//!
//! Families: (1) constant folding through the semantics table in
//! [`super::eval`]; (2) identity, absorbing, and idempotent elements, with
//! associative flattening and commutative sorting (non-constant operands in
//! structural order, at most one constant, always last); (3) a linear normal
//! form for `Add` (like terms collected, `Not x + k` as `Neg x + (k - 1)`);
//! (4) `Extract` pushdown (any range through bitwise ops, `Not`, and `Ite`; the
//! low range through `Add`, `Mul`, and `Neg`; constant shifts become
//! multiplications first) plus `Extract`/`Concat`/extension algebra; (5)
//! comparison normalization and `Ite`/Bool simplification.
//!
//! Termination and growth: no rule increases the [`Measure`] (tree size not
//! counting constants or `Extract` nodes, then non-linear node count); the unit
//! tests check this for every rule. Constructors may call each other, but the
//! nesting is capped at `MAX_REWRITE_DEPTH`, after which a node is interned
//! as built; `Extract` pushdown has its own depth and fuel caps; flattening
//! stops at `MAX_NARY` operands; and [`RewriteBudget`] bounds the visits and
//! rounds of [`TermPool::simplify`]. Past a cap the result is still correct,
//! only less canonical. MBA-specific simplifiers belong to T03.
//!
//! Wide nodes: raw construction and DAG import accept up to `MAX_ARGS`
//! operands, more than flattening ever produces. Rewriting one node costs time
//! linear in its own operands, with a factor of at most `MAX_NARY`: like terms
//! and complements are found through keyed hash tables, a product with more
//! than `MAX_NARY + 1` operands is one opaque factor, and rules that would
//! re-read the operands of a wider operand (`~(x ^ ..)`, `-(x * ..)`,
//! `x + .. == k`, `Extract` pushdown) leave it as built. [`TermPool::simplify`]
//! also charges such a node one visit per `MAX_NARY` operands.

use super::eval::{apply_bits, mask, sign_extend};
use super::term::{BudgetResource, Op, Sort, TermError, TermId, TermPool};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// Version of the rule set; part of every canonical hash and cache key.
/// Version 2 changed canonical forms only for nodes wider than [`MAX_NARY`]
/// operands and for sums beside an operand sum that cannot be flattened.
/// Version 3 flattens the rest of `x + .. + k == c` again when dropping `k`
/// lets a nested sum splice, as version 1 did.
pub const REWRITE_VERSION: u32 = 3;
/// Most operands an n-ary node reaches by flattening.
pub const MAX_NARY: usize = 64;
/// Default and hard cap of [`RewriteBudget::max_visits`].
pub const DEFAULT_MAX_VISITS: u32 = 1_000_000;
pub const HARD_MAX_VISITS: u32 = 10_000_000;
/// Default and hard cap of [`RewriteBudget::max_rounds`].
pub const DEFAULT_MAX_ROUNDS: u8 = 8;
pub const HARD_MAX_ROUNDS: u8 = 64;

const MAX_REWRITE_DEPTH: u32 = 48;
const MAX_PUSHDOWN_DEPTH: u32 = 6;
const PUSHDOWN_FUEL: u32 = 64;
/// Up to this many operands, like terms and complements are found by a linear
/// scan; past it, through a keyed hash table.
const SCAN_LIMIT: usize = 8;

/// One canonical rewrite rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewriteRule {
    /// Every operand is constant, or constants of an n-ary node combine.
    ConstantFold,
    /// A nested operand of the same associative operation is spliced in.
    FlattenAssociative,
    /// Operands of a commutative operation are put in structural order.
    SortCommutative,
    /// `x + 0`, `x * 1`, `x & ~0`, `x | 0`, `x ^ 0`, shifts by 0, `x / 1`,
    /// full-width extracts and extensions, `true` in `and`, `false` in `or`.
    IdentityElement,
    /// `x * 0`, `x & 0`, `x | ~0`, `false` in `and`, `true` in `or`, shifts
    /// and rotations of 0 or all ones.
    AbsorbingElement,
    /// `x & x`, `x | x`, and the Boolean forms.
    Idempotent,
    /// `x ^ x`, `~~x`, `--x`, `!!b`, `b xor b`.
    SelfInverse,
    /// `x & ~x`, `x | ~x`, `b and !b`, `b or !b` (also with opposite
    /// comparisons such as `a < b` and `b <= a`), `x == ~x`, `b == !b`.
    Complement,
    /// `~x ^ y` as `x ^ y ^ ~0`; `~(x ^ k)` as `x ^ ~k`; `x ^ ~0` as `~x`.
    XorNotNormalize,
    /// Like terms of a sum share one coefficient.
    CollectLikeTerms,
    /// `~x + k` as `-x + (k - 1)`.
    NotToNeg,
    /// `-(x * k)` as `x * -k`, `-(x * y)` as `x * y * -1`, `x * -1` as `-x`,
    /// `-x * y` as `x * y * -1`, `-~x` as `x + 1`, `~-x` as `x - 1`, `-x - 1`
    /// as `~x`.
    NegNormalize,
    /// `x << k` as `x * 2^k`.
    ShiftToMultiply,
    /// Two constant shifts or rotations of the same kind become one.
    ShiftCombine,
    /// A constant shift count at or past the width.
    ShiftOutOfRange,
    /// Rotations by constants become `rotl` by a count below the width.
    RotateNormalize,
    /// Division or remainder by 0, 1, or -1.
    DivisionByConstant,
    /// `x / 2^k` as `x >> k`; `x % 2^k` as `x & (2^k - 1)`.
    DivisionByPowerOfTwo,
    /// An `Extract` moves into the operands of its argument.
    ExtractPushdown,
    ExtractOfExtract,
    ExtractOfConcat,
    ExtractOfExtend,
    /// Adjacent extracts of one term concatenate into one extract.
    ConcatMerge,
    /// `concat` nests to the right.
    ConcatAssociate,
    /// `concat(0, x)` as `zero_ext(x)`.
    ConcatToExtend,
    /// Nested extensions become one.
    ExtendOfExtend,
    /// `x + k1 == k2` as `x == k2 - k1`.
    EqOffset,
    /// `-x`, `~x`, `x ^ k`, or `x * odd` compared with a constant.
    EqInvert,
    /// `ite(c, k1, k2) == k` decided by the arms.
    EqIteConstant,
    /// An extended term compared with a constant.
    EqExtend,
    /// `b == true` as `b`; `b == false` as `!b`.
    EqBool,
    /// `x == x`, `x <= x`, and the strict forms.
    Reflexive,
    /// `!(a < b)` as `b <= a`, and the other three comparisons.
    NegatedComparison,
    /// Comparisons with the minimum or maximum of their range.
    ComparisonBound,
    IteConstantCondition,
    IteSameBranches,
    /// `ite(!c, a, b)` as `ite(c, b, a)`.
    IteNegatedCondition,
    /// An arm that tests the same condition again.
    IteNested,
    /// Boolean `ite` with a constant arm.
    IteBoolean,
    /// `!a xor b` as `!(a xor b)`.
    BoolXorNot,
}

impl RewriteRule {
    pub const ALL: [Self; 40] = [
        Self::ConstantFold,
        Self::FlattenAssociative,
        Self::SortCommutative,
        Self::IdentityElement,
        Self::AbsorbingElement,
        Self::Idempotent,
        Self::SelfInverse,
        Self::Complement,
        Self::XorNotNormalize,
        Self::CollectLikeTerms,
        Self::NotToNeg,
        Self::NegNormalize,
        Self::ShiftToMultiply,
        Self::ShiftCombine,
        Self::ShiftOutOfRange,
        Self::RotateNormalize,
        Self::DivisionByConstant,
        Self::DivisionByPowerOfTwo,
        Self::ExtractPushdown,
        Self::ExtractOfExtract,
        Self::ExtractOfConcat,
        Self::ExtractOfExtend,
        Self::ConcatMerge,
        Self::ConcatAssociate,
        Self::ConcatToExtend,
        Self::ExtendOfExtend,
        Self::EqOffset,
        Self::EqInvert,
        Self::EqIteConstant,
        Self::EqExtend,
        Self::EqBool,
        Self::Reflexive,
        Self::NegatedComparison,
        Self::ComparisonBound,
        Self::IteConstantCondition,
        Self::IteSameBranches,
        Self::IteNegatedCondition,
        Self::IteNested,
        Self::IteBoolean,
        Self::BoolXorNot,
    ];

    const fn bit(self) -> u64 {
        1u64 << (self as u8)
    }
}

/// A set of rules, in [`RewriteRule::ALL`] order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct RuleSet(u64);

impl RuleSet {
    pub const fn contains(self, rule: RewriteRule) -> bool {
        self.0 & rule.bit() != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn rules(self) -> Vec<RewriteRule> {
        RewriteRule::ALL
            .into_iter()
            .filter(|&rule| self.contains(rule))
            .collect()
    }
}

/// Bounds on [`TermPool::simplify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteBudget {
    /// Node rebuilds across all rounds, capped at [`HARD_MAX_VISITS`]. A node
    /// with more than [`MAX_NARY`] operands counts once per `MAX_NARY`
    /// operands, rounded up, so wide nodes pay for their work.
    pub max_visits: u32,
    /// Bottom-up passes, at least 1 and at most [`HARD_MAX_ROUNDS`].
    pub max_rounds: u8,
}

impl Default for RewriteBudget {
    fn default() -> Self {
        Self {
            max_visits: DEFAULT_MAX_VISITS,
            max_rounds: DEFAULT_MAX_ROUNDS,
        }
    }
}

/// Result of [`TermPool::simplify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Simplified {
    pub term: TermId,
    /// Rules that fired, in [`RewriteRule::ALL`] order.
    pub rules: Vec<RewriteRule>,
    pub rounds: u8,
    /// False when the round budget ended before a pass changed nothing.
    pub fixpoint: bool,
    pub visits: u32,
}

type Built = Result<TermId, TermError>;

impl TermPool {
    /// Rebuilds `root` through the canonical constructors until a pass changes
    /// nothing or the round budget ends. Exceeding the visit budget is
    /// [`TermError::Budget`] with [`BudgetResource::Visits`].
    pub fn simplify(
        &mut self,
        root: TermId,
        budget: &RewriteBudget,
    ) -> Result<Simplified, TermError> {
        self.check(root)?;
        let max_visits = budget.max_visits.min(HARD_MAX_VISITS);
        let max_rounds = budget.max_rounds.clamp(1, HARD_MAX_ROUNDS);
        let previous = std::mem::take(&mut self.fired);
        let mut visits = 0u32;
        let mut current = root;
        let mut rounds = 0u8;
        let mut fixpoint = false;
        let mut outcome = Ok(());
        while rounds < max_rounds {
            rounds += 1;
            match self.rebuild(current, &mut visits, max_visits) {
                Ok(next) if next == current => {
                    fixpoint = true;
                    break;
                }
                Ok(next) => current = next,
                Err(error) => {
                    outcome = Err(error);
                    break;
                }
            }
        }
        let fired = std::mem::replace(&mut self.fired, previous);
        self.fired |= fired;
        outcome?;
        Ok(Simplified {
            term: current,
            rules: RuleSet(fired).rules(),
            rounds,
            fixpoint,
            visits,
        })
    }

    /// Rules fired by constructor calls since the last call, then clears them.
    pub fn take_rules(&mut self) -> RuleSet {
        RuleSet(std::mem::take(&mut self.fired))
    }

    fn rebuild(&mut self, root: TermId, visits: &mut u32, max_visits: u32) -> Built {
        let mut done: HashMap<TermId, TermId> = HashMap::new();
        let mut stack: Vec<(TermId, bool)> = vec![(root, false)];
        while let Some((term, expanded)) = stack.pop() {
            if done.contains_key(&term) {
                continue;
            }
            let op = self.op(term);
            if op.is_leaf() {
                done.insert(term, term);
                continue;
            }
            if !expanded {
                stack.push((term, true));
                for &arg in self.args(term).iter().rev() {
                    if !done.contains_key(&arg) {
                        stack.push((arg, false));
                    }
                }
                continue;
            }
            let cost = self.args(term).len().div_ceil(MAX_NARY).max(1);
            *visits = visits.saturating_add(u32::try_from(cost).unwrap_or(u32::MAX));
            if *visits > max_visits {
                return Err(TermError::Budget {
                    resource: BudgetResource::Visits,
                    limit: u64::from(max_visits),
                });
            }
            let args: Vec<TermId> = self.args(term).iter().map(|arg| done[arg]).collect();
            let rebuilt = self.canonical(op, &args)?;
            done.insert(term, rebuilt);
        }
        Ok(done[&root])
    }

    pub(super) fn canonical(&mut self, op: Op, args: &[TermId]) -> Built {
        let sort = self.infer(op, args)?;
        if self.rewrite_depth == 0 {
            self.pushdown_fuel = PUSHDOWN_FUEL;
            self.pushdown_depth = 0;
        }
        if self.rewrite_depth >= MAX_REWRITE_DEPTH {
            return self.intern_node(op, args, sort);
        }
        self.rewrite_depth += 1;
        let result = self.rewrite(op, args, sort);
        self.rewrite_depth -= 1;
        result
    }

    fn fire(&mut self, rule: RewriteRule) {
        self.fired |= rule.bit();
    }

    fn konst(&mut self, width: u8, value: u128) -> Built {
        self.bv_const(width, value & mask(width))
    }

    fn rewrite(&mut self, op: Op, args: &[TermId], sort: Sort) -> Built {
        if !matches!(op, Op::Apply(_)) && args.iter().all(|&arg| self.is_const(arg)) {
            return self.fold(op, args, sort);
        }
        let width = sort.bits();
        match op {
            Op::Not => self.rw_not(args[0], width),
            Op::Neg => self.rw_neg(args[0], width),
            Op::Add => self.rw_add(args, width),
            Op::Mul => self.rw_mul(args, width),
            Op::And => self.rw_and_or(args, width, true),
            Op::Or => self.rw_and_or(args, width, false),
            Op::Xor => self.rw_xor(args, width),
            Op::UDiv => self.rw_udiv(args[0], args[1], width),
            Op::URem => self.rw_urem(args[0], args[1], width),
            Op::SDiv => self.rw_sdiv(args[0], args[1], width),
            Op::SRem => self.rw_srem(args[0], args[1], width),
            Op::Shl => self.rw_shl(args[0], args[1], width),
            Op::LShr => self.rw_lshr(args[0], args[1], width),
            Op::AShr => self.rw_ashr(args[0], args[1], width),
            Op::RotL => self.rw_rotate(args[0], args[1], width, true),
            Op::RotR => self.rw_rotate(args[0], args[1], width, false),
            Op::Extract { hi, lo } => self.rw_extract(hi, lo, args[0]),
            Op::Concat => self.rw_concat(args[0], args[1]),
            Op::ZeroExt { width } => self.rw_zero_ext(args[0], width),
            Op::SignExt { width } => self.rw_sign_ext(args[0], width),
            Op::Eq => self.rw_eq(args[0], args[1]),
            Op::Ult => self.rw_ult(args[0], args[1]),
            Op::Ule => self.rw_ule(args[0], args[1]),
            Op::Slt => self.rw_slt(args[0], args[1]),
            Op::Sle => self.rw_sle(args[0], args[1]),
            Op::BoolAnd => self.rw_bool_and_or(args, true),
            Op::BoolOr => self.rw_bool_and_or(args, false),
            Op::BoolXor => self.rw_bool_xor(args),
            Op::BoolNot => self.rw_bool_not(args[0]),
            Op::Ite => self.rw_ite(args[0], args[1], args[2], sort),
            Op::Apply(_) | Op::BvConst { .. } | Op::BoolConst(_) | Op::Var(_) => {
                self.intern_node(op, args, sort)
            }
        }
    }

    fn fold(&mut self, op: Op, args: &[TermId], sort: Sort) -> Built {
        let values: Vec<u128> = args.iter().map(|&arg| self.const_bits(arg)).collect();
        let w0 = args.first().map_or(1, |&arg| self.sort(arg).bits());
        let w1 = args.get(1).map_or(1, |&arg| self.sort(arg).bits());
        let Some(bits) = apply_bits(op, w0, w1, &values) else {
            return self.intern_node(op, args, sort);
        };
        self.fire(RewriteRule::ConstantFold);
        match sort {
            Sort::Bool => self.bool_const(bits != 0),
            Sort::Bv(width) => self.konst(width, bits),
        }
    }

    /// Splices operands that apply the same operation, up to [`MAX_NARY`].
    fn flatten(&mut self, op: Op, args: &[TermId]) -> Vec<TermId> {
        let mut out = Vec::with_capacity(args.len());
        let mut total = args.len();
        let mut flattened = false;
        for &arg in args {
            if self.op(arg) == op {
                let inner = self.args(arg);
                let grown = total - 1 + inner.len();
                if grown <= MAX_NARY {
                    total = grown;
                    out.extend_from_slice(inner);
                    flattened = true;
                    continue;
                }
            }
            out.push(arg);
        }
        if flattened {
            self.fire(RewriteRule::FlattenAssociative);
        }
        out
    }

    fn sort_terms(&mut self, terms: &mut [TermId]) {
        let sorted = terms
            .windows(2)
            .all(|pair| self.cmp_terms(pair[0], pair[1]) != Ordering::Greater);
        if !sorted {
            self.fire(RewriteRule::SortCommutative);
            terms.sort_by(|&a, &b| self.cmp_terms(a, b));
        }
    }

    fn last_const(&self, term: TermId) -> Option<u128> {
        self.args(term).last().and_then(|&last| self.bv_value(last))
    }

    /// Whether a rewrite of another node may copy and re-read this node's
    /// operands: at most [`MAX_NARY`] plus one constant, which flattening never
    /// exceeds. Wider nodes come only from raw construction or import; reading
    /// them again for every node that uses them would make rewriting
    /// quadratic, so they stay opaque.
    fn is_narrow(&self, term: TermId) -> bool {
        self.args(term).len() <= MAX_NARY + 1
    }

    fn rw_not(&mut self, x: TermId, width: u8) -> Built {
        match self.op(x) {
            Op::Not => {
                self.fire(RewriteRule::SelfInverse);
                Ok(self.args(x)[0])
            }
            Op::Xor if self.is_narrow(x) => {
                self.fire(RewriteRule::XorNotNormalize);
                let mut ops = self.args(x).to_vec();
                let last = ops.len() - 1;
                match self.bv_value(ops[last]) {
                    Some(key) => ops[last] = self.konst(width, !key)?,
                    None => ops.push(self.konst(width, mask(width))?),
                }
                self.canonical(Op::Xor, &ops)
            }
            Op::Neg => {
                self.fire(RewriteRule::NegNormalize);
                let inner = self.args(x)[0];
                let minus_one = self.konst(width, mask(width))?;
                self.canonical(Op::Add, &[inner, minus_one])
            }
            _ => self.intern_node(Op::Not, &[x], Sort::Bv(width)),
        }
    }

    fn rw_neg(&mut self, x: TermId, width: u8) -> Built {
        match self.op(x) {
            Op::Neg => {
                self.fire(RewriteRule::SelfInverse);
                Ok(self.args(x)[0])
            }
            Op::Not => {
                self.fire(RewriteRule::NegNormalize);
                let inner = self.args(x)[0];
                let one = self.konst(width, 1)?;
                self.canonical(Op::Add, &[inner, one])
            }
            Op::Mul if self.is_narrow(x) => {
                self.fire(RewriteRule::NegNormalize);
                let mut ops = self.args(x).to_vec();
                let last = ops.len() - 1;
                match self.bv_value(ops[last]) {
                    Some(value) => ops[last] = self.konst(width, value.wrapping_neg())?,
                    None => ops.push(self.konst(width, mask(width))?),
                }
                self.canonical(Op::Mul, &ops)
            }
            _ => self.intern_node(Op::Neg, &[x], Sort::Bv(width)),
        }
    }

    /// Coefficient and non-constant factors of a product. A product that is
    /// not [narrow](Self::is_narrow) is one opaque factor.
    fn product_parts(&self, term: TermId) -> (u128, Vec<TermId>) {
        if self.op(term) == Op::Mul && self.is_narrow(term) {
            let args = self.args(term);
            if let Some(coefficient) = self.last_const(term) {
                return (coefficient, args[..args.len() - 1].to_vec());
            }
            return (1, args.to_vec());
        }
        (1, vec![term])
    }

    /// `term` as `coefficient * product(factors) + offset`.
    fn linear_part(&self, term: TermId, m: u128) -> (u128, Vec<TermId>, u128) {
        match self.op(term) {
            Op::Neg => {
                let (coefficient, factors) = self.product_parts(self.args(term)[0]);
                (coefficient.wrapping_neg() & m, factors, 0)
            }
            Op::Not => {
                let (coefficient, factors) = self.product_parts(self.args(term)[0]);
                (coefficient.wrapping_neg() & m, factors, m)
            }
            _ => {
                let (coefficient, factors) = self.product_parts(term);
                (coefficient, factors, 0)
            }
        }
    }

    fn product(&mut self, factors: &[TermId]) -> Built {
        if factors.len() == 1 {
            Ok(factors[0])
        } else {
            self.canonical(Op::Mul, factors)
        }
    }

    fn linear_term(&mut self, factors: &[TermId], coefficient: u128, width: u8) -> Built {
        if coefficient == 1 {
            return self.product(factors);
        }
        if coefficient == mask(width) && factors.len() == 1 {
            return self.canonical(Op::Neg, &[factors[0]]);
        }
        let mut ops = factors.to_vec();
        ops.push(self.konst(width, coefficient)?);
        self.canonical(Op::Mul, &ops)
    }

    fn rw_add(&mut self, args: &[TermId], width: u8) -> Built {
        let m = mask(width);
        let ops = self.flatten(Op::Add, args);
        let mut constant = 0u128;
        let mut constants = 0usize;
        let mut like = LikeTerms::default();
        let mut merged = false;
        let mut offset_used = false;
        for op in ops {
            if let Some(value) = self.bv_value(op) {
                constant = constant.wrapping_add(value) & m;
                constants += 1;
                continue;
            }
            let (coefficient, factors, offset) = self.linear_part(op, m);
            if offset != 0 {
                offset_used = true;
                constant = constant.wrapping_add(offset) & m;
            }
            merged |= like.add(factors, coefficient, m);
        }
        let mut terms = like.terms;
        if offset_used {
            self.fire(RewriteRule::NotToNeg);
        }
        if merged {
            self.fire(RewriteRule::CollectLikeTerms);
        }
        if constants > 1 {
            self.fire(RewriteRule::ConstantFold);
        }
        if constants > 0 && constant == 0 {
            self.fire(RewriteRule::IdentityElement);
        }
        terms.retain(|(_, coefficient)| *coefficient != 0);
        if terms.len() == 1 && terms[0].1 == m && constant == m {
            self.fire(RewriteRule::NegNormalize);
            let factors = terms[0].0.clone();
            let base = self.product(&factors)?;
            return self.canonical(Op::Not, &[base]);
        }
        let mut rebuilt = Vec::with_capacity(terms.len() + 1);
        for (factors, coefficient) in &terms {
            rebuilt.push(self.linear_term(factors, *coefficient, width)?);
        }
        // Normalize again only when that can make progress: a constant to
        // fold, or a nested sum that flattening can splice. A nested sum past
        // the flattening cap would otherwise be re-normalized at every level
        // up to MAX_REWRITE_DEPTH.
        let total = rebuilt.len() + usize::from(constant != 0);
        let progress = rebuilt.iter().any(|&term| match self.op(term) {
            Op::BvConst { .. } => true,
            Op::Add => total - 1 + self.args(term).len() <= MAX_NARY,
            _ => false,
        });
        if progress && total >= 2 {
            if constant != 0 {
                rebuilt.push(self.konst(width, constant)?);
            }
            return self.canonical(Op::Add, &rebuilt);
        }
        self.sort_terms(&mut rebuilt);
        if constant != 0 {
            rebuilt.push(self.konst(width, constant)?);
        }
        match rebuilt.len() {
            0 => self.konst(width, 0),
            1 => Ok(rebuilt[0]),
            _ => self.intern_node(Op::Add, &rebuilt, Sort::Bv(width)),
        }
    }

    fn rw_mul(&mut self, args: &[TermId], width: u8) -> Built {
        let m = mask(width);
        let mut negative = false;
        let mut stripped = Vec::with_capacity(args.len());
        for &arg in args {
            if self.op(arg) == Op::Neg {
                negative = !negative;
                stripped.push(self.args(arg)[0]);
            } else {
                stripped.push(arg);
            }
        }
        if stripped != args {
            self.fire(RewriteRule::NegNormalize);
        }
        let ops = self.flatten(Op::Mul, &stripped);
        let mut coefficient = 1u128;
        let mut constants = 0usize;
        let mut rest = Vec::with_capacity(ops.len());
        for op in ops {
            if let Some(value) = self.bv_value(op) {
                coefficient = coefficient.wrapping_mul(value) & m;
                constants += 1;
            } else {
                rest.push(op);
            }
        }
        if negative {
            coefficient = coefficient.wrapping_neg() & m;
        }
        if constants > 1 {
            self.fire(RewriteRule::ConstantFold);
        }
        if coefficient == 0 {
            self.fire(RewriteRule::AbsorbingElement);
            return self.konst(width, 0);
        }
        if rest.is_empty() {
            return self.konst(width, coefficient);
        }
        self.sort_terms(&mut rest);
        if coefficient == 1 {
            if constants > 0 {
                self.fire(RewriteRule::IdentityElement);
            }
            return if rest.len() == 1 {
                Ok(rest[0])
            } else {
                self.intern_node(Op::Mul, &rest, Sort::Bv(width))
            };
        }
        if coefficient == m && rest.len() == 1 {
            self.fire(RewriteRule::NegNormalize);
            return self.canonical(Op::Neg, &[rest[0]]);
        }
        rest.push(self.konst(width, coefficient)?);
        self.intern_node(Op::Mul, &rest, Sort::Bv(width))
    }

    fn rw_and_or(&mut self, args: &[TermId], width: u8, is_and: bool) -> Built {
        let op = if is_and { Op::And } else { Op::Or };
        let m = mask(width);
        let identity = if is_and { m } else { 0 };
        let absorbing = m ^ identity;
        let ops = self.flatten(op, args);
        let mut constant = identity;
        let mut constants = 0usize;
        let mut rest = Vec::with_capacity(ops.len());
        for term in ops {
            if let Some(value) = self.bv_value(term) {
                constant = if is_and {
                    constant & value
                } else {
                    constant | value
                };
                constants += 1;
            } else {
                rest.push(term);
            }
        }
        if constants > 1 {
            self.fire(RewriteRule::ConstantFold);
        }
        if constants > 0 && constant == absorbing {
            self.fire(RewriteRule::AbsorbingElement);
            return self.konst(width, absorbing);
        }
        if constants > 0 && constant == identity {
            self.fire(RewriteRule::IdentityElement);
        }
        self.sort_terms(&mut rest);
        let before = rest.len();
        rest.dedup();
        if rest.len() < before {
            self.fire(RewriteRule::Idempotent);
        }
        let complement = if rest.len() <= SCAN_LIMIT {
            rest.iter()
                .any(|&term| self.op(term) == Op::Not && rest.contains(&self.args(term)[0]))
        } else {
            let present: HashSet<TermId> = rest.iter().copied().collect();
            rest.iter()
                .any(|&term| self.op(term) == Op::Not && present.contains(&self.args(term)[0]))
        };
        if complement {
            self.fire(RewriteRule::Complement);
            return self.konst(width, absorbing);
        }
        if rest.is_empty() {
            return self.konst(width, constant);
        }
        if constant != identity {
            rest.push(self.konst(width, constant)?);
        }
        if rest.len() == 1 {
            return Ok(rest[0]);
        }
        self.intern_node(op, &rest, Sort::Bv(width))
    }

    fn rw_xor(&mut self, args: &[TermId], width: u8) -> Built {
        let m = mask(width);
        let mut flipped = false;
        let mut stripped = Vec::with_capacity(args.len());
        for &arg in args {
            if self.op(arg) == Op::Not {
                flipped = !flipped;
                stripped.push(self.args(arg)[0]);
            } else {
                stripped.push(arg);
            }
        }
        if stripped != args {
            self.fire(RewriteRule::XorNotNormalize);
        }
        let ops = self.flatten(Op::Xor, &stripped);
        let mut constant = if flipped { m } else { 0 };
        let mut constants = 0usize;
        let mut rest = Vec::with_capacity(ops.len());
        for term in ops {
            if let Some(value) = self.bv_value(term) {
                constant ^= value;
                constants += 1;
            } else {
                rest.push(term);
            }
        }
        if constants > 1 {
            self.fire(RewriteRule::ConstantFold);
        }
        if constants > 0 && constant == 0 {
            self.fire(RewriteRule::IdentityElement);
        }
        self.sort_terms(&mut rest);
        let mut kept = Vec::with_capacity(rest.len());
        let mut index = 0;
        while index < rest.len() {
            if index + 1 < rest.len() && rest[index] == rest[index + 1] {
                self.fire(RewriteRule::SelfInverse);
                index += 2;
            } else {
                kept.push(rest[index]);
                index += 1;
            }
        }
        if kept.is_empty() {
            return self.konst(width, constant);
        }
        if constant == m && kept.len() == 1 {
            self.fire(RewriteRule::XorNotNormalize);
            return self.canonical(Op::Not, &[kept[0]]);
        }
        if constant != 0 {
            kept.push(self.konst(width, constant)?);
        }
        if kept.len() == 1 {
            return Ok(kept[0]);
        }
        self.intern_node(Op::Xor, &kept, Sort::Bv(width))
    }

    fn rw_udiv(&mut self, x: TermId, y: TermId, width: u8) -> Built {
        if let Some(divisor) = self.bv_value(y) {
            if divisor == 0 {
                self.fire(RewriteRule::DivisionByConstant);
                return self.konst(width, mask(width));
            }
            if divisor == 1 {
                self.fire(RewriteRule::IdentityElement);
                return Ok(x);
            }
            if divisor.is_power_of_two() {
                self.fire(RewriteRule::DivisionByPowerOfTwo);
                let shift = self.konst(width, u128::from(divisor.trailing_zeros()))?;
                return self.canonical(Op::LShr, &[x, shift]);
            }
        }
        self.intern_node(Op::UDiv, &[x, y], Sort::Bv(width))
    }

    fn rw_urem(&mut self, x: TermId, y: TermId, width: u8) -> Built {
        if let Some(divisor) = self.bv_value(y) {
            if divisor == 0 {
                self.fire(RewriteRule::DivisionByConstant);
                return Ok(x);
            }
            if divisor == 1 {
                self.fire(RewriteRule::DivisionByConstant);
                return self.konst(width, 0);
            }
            if divisor.is_power_of_two() {
                self.fire(RewriteRule::DivisionByPowerOfTwo);
                let low = self.konst(width, divisor - 1)?;
                return self.canonical(Op::And, &[x, low]);
            }
        }
        self.intern_node(Op::URem, &[x, y], Sort::Bv(width))
    }

    fn rw_sdiv(&mut self, x: TermId, y: TermId, width: u8) -> Built {
        match self.bv_value(y) {
            Some(1) => {
                self.fire(RewriteRule::IdentityElement);
                Ok(x)
            }
            Some(divisor) if divisor == mask(width) => {
                self.fire(RewriteRule::DivisionByConstant);
                self.canonical(Op::Neg, &[x])
            }
            _ => self.intern_node(Op::SDiv, &[x, y], Sort::Bv(width)),
        }
    }

    fn rw_srem(&mut self, x: TermId, y: TermId, width: u8) -> Built {
        match self.bv_value(y) {
            Some(0) => {
                self.fire(RewriteRule::DivisionByConstant);
                Ok(x)
            }
            Some(divisor) if divisor == 1 || divisor == mask(width) => {
                self.fire(RewriteRule::DivisionByConstant);
                self.konst(width, 0)
            }
            _ => self.intern_node(Op::SRem, &[x, y], Sort::Bv(width)),
        }
    }

    fn rw_shl(&mut self, x: TermId, count: TermId, width: u8) -> Built {
        if let Some(count) = self.bv_value(count) {
            if count >= u128::from(width) {
                self.fire(RewriteRule::ShiftOutOfRange);
                return self.konst(width, 0);
            }
            if count == 0 {
                self.fire(RewriteRule::IdentityElement);
                return Ok(x);
            }
            self.fire(RewriteRule::ShiftToMultiply);
            let factor = self.konst(width, 1u128 << count)?;
            return self.canonical(Op::Mul, &[x, factor]);
        }
        if self.bv_value(x) == Some(0) {
            self.fire(RewriteRule::AbsorbingElement);
            return Ok(x);
        }
        self.intern_node(Op::Shl, &[x, count], Sort::Bv(width))
    }

    fn rw_lshr(&mut self, x: TermId, count_term: TermId, width: u8) -> Built {
        if let Some(count) = self.bv_value(count_term) {
            if count >= u128::from(width) {
                self.fire(RewriteRule::ShiftOutOfRange);
                return self.konst(width, 0);
            }
            if count == 0 {
                self.fire(RewriteRule::IdentityElement);
                return Ok(x);
            }
            if self.op(x) == Op::LShr
                && let Some(first) = self.last_const(x)
            {
                self.fire(RewriteRule::ShiftCombine);
                let total = first.saturating_add(count);
                if total >= u128::from(width) {
                    return self.konst(width, 0);
                }
                let inner = self.args(x)[0];
                let total = self.konst(width, total)?;
                return self.canonical(Op::LShr, &[inner, total]);
            }
        }
        if self.bv_value(x) == Some(0) {
            self.fire(RewriteRule::AbsorbingElement);
            return Ok(x);
        }
        self.intern_node(Op::LShr, &[x, count_term], Sort::Bv(width))
    }

    fn rw_ashr(&mut self, x: TermId, count_term: TermId, width: u8) -> Built {
        let top = u128::from(width) - 1;
        if let Some(count) = self.bv_value(count_term) {
            if count == 0 {
                self.fire(RewriteRule::IdentityElement);
                return Ok(x);
            }
            if count > top {
                self.fire(RewriteRule::ShiftOutOfRange);
                if top == 0 {
                    return Ok(x);
                }
                let top = self.konst(width, top)?;
                return self.canonical(Op::AShr, &[x, top]);
            }
            if self.op(x) == Op::AShr
                && let Some(first) = self.last_const(x)
            {
                self.fire(RewriteRule::ShiftCombine);
                let inner = self.args(x)[0];
                let total = self.konst(width, first.saturating_add(count).min(top))?;
                return self.canonical(Op::AShr, &[inner, total]);
            }
        }
        if matches!(self.bv_value(x), Some(value) if value == 0 || value == mask(width)) {
            self.fire(RewriteRule::AbsorbingElement);
            return Ok(x);
        }
        self.intern_node(Op::AShr, &[x, count_term], Sort::Bv(width))
    }

    fn rw_rotate(&mut self, x: TermId, count_term: TermId, width: u8, left: bool) -> Built {
        let op = if left { Op::RotL } else { Op::RotR };
        let w = u128::from(width);
        if let Some(count) = self.bv_value(count_term) {
            let reduced = count % w;
            if reduced == 0 {
                self.fire(RewriteRule::IdentityElement);
                return Ok(x);
            }
            let left_count = if left { reduced } else { w - reduced };
            if !left || left_count != count {
                self.fire(RewriteRule::RotateNormalize);
                let normalized = self.konst(width, left_count)?;
                return self.canonical(Op::RotL, &[x, normalized]);
            }
            if self.op(x) == Op::RotL
                && let Some(first) = self.last_const(x)
            {
                self.fire(RewriteRule::ShiftCombine);
                let total = (first % w + left_count) % w;
                let inner = self.args(x)[0];
                if total == 0 {
                    return Ok(inner);
                }
                let total = self.konst(width, total)?;
                return self.canonical(Op::RotL, &[inner, total]);
            }
        }
        if matches!(self.bv_value(x), Some(value) if value == 0 || value == mask(width)) {
            self.fire(RewriteRule::AbsorbingElement);
            return Ok(x);
        }
        self.intern_node(op, &[x, count_term], Sort::Bv(width))
    }

    fn rw_extract(&mut self, hi: u8, lo: u8, x: TermId) -> Built {
        let width = self.sort(x).bits();
        let out = hi - lo + 1;
        if lo == 0 && hi == width - 1 {
            self.fire(RewriteRule::IdentityElement);
            return Ok(x);
        }
        let first = self.args(x).first().copied().unwrap_or(x);
        match self.op(x) {
            Op::Extract { lo: inner_lo, .. } => {
                self.fire(RewriteRule::ExtractOfExtract);
                self.canonical(
                    Op::Extract {
                        hi: hi + inner_lo,
                        lo: lo + inner_lo,
                    },
                    &[first],
                )
            }
            Op::Concat => {
                self.fire(RewriteRule::ExtractOfConcat);
                let (high, low) = (first, self.args(x)[1]);
                let low_width = self.sort(low).bits();
                if hi < low_width {
                    self.canonical(Op::Extract { hi, lo }, &[low])
                } else if lo >= low_width {
                    self.canonical(
                        Op::Extract {
                            hi: hi - low_width,
                            lo: lo - low_width,
                        },
                        &[high],
                    )
                } else {
                    let top = self.canonical(
                        Op::Extract {
                            hi: hi - low_width,
                            lo: 0,
                        },
                        &[high],
                    )?;
                    let bottom = self.canonical(
                        Op::Extract {
                            hi: low_width - 1,
                            lo,
                        },
                        &[low],
                    )?;
                    self.canonical(Op::Concat, &[top, bottom])
                }
            }
            Op::ZeroExt { .. } => {
                self.fire(RewriteRule::ExtractOfExtend);
                let inner = first;
                let inner_width = self.sort(inner).bits();
                if hi < inner_width {
                    self.canonical(Op::Extract { hi, lo }, &[inner])
                } else if lo >= inner_width {
                    self.konst(out, 0)
                } else {
                    let part = self.canonical(
                        Op::Extract {
                            hi: inner_width - 1,
                            lo,
                        },
                        &[inner],
                    )?;
                    self.canonical(Op::ZeroExt { width: out }, &[part])
                }
            }
            Op::SignExt { .. } => {
                self.fire(RewriteRule::ExtractOfExtend);
                let inner = first;
                let inner_width = self.sort(inner).bits();
                if hi < inner_width {
                    self.canonical(Op::Extract { hi, lo }, &[inner])
                } else {
                    let part = self.canonical(
                        Op::Extract {
                            hi: inner_width - 1,
                            lo: lo.min(inner_width - 1),
                        },
                        &[inner],
                    )?;
                    self.canonical(Op::SignExt { width: out }, &[part])
                }
            }
            op @ (Op::Not | Op::And | Op::Or | Op::Xor | Op::Ite) => {
                self.push_extract(hi, lo, x, op)
            }
            op @ (Op::Add | Op::Mul | Op::Neg) if lo == 0 => self.push_extract(hi, lo, x, op),
            _ => self.intern_node(Op::Extract { hi, lo }, &[x], Sort::Bv(out)),
        }
    }

    /// Pushes `Extract` into the operands of `x`. The fuel check comes before
    /// the operands are copied, so a wide `x` costs nothing.
    fn push_extract(&mut self, hi: u8, lo: u8, x: TermId, op: Op) -> Built {
        let arity = self.args(x).len();
        let cost = if op == Op::Ite {
            2
        } else {
            u32::try_from(arity).unwrap_or(u32::MAX)
        };
        if self.pushdown_depth >= MAX_PUSHDOWN_DEPTH || self.pushdown_fuel < cost {
            return self.intern_node(Op::Extract { hi, lo }, &[x], Sort::Bv(hi - lo + 1));
        }
        self.fire(RewriteRule::ExtractPushdown);
        self.pushdown_fuel -= cost;
        self.pushdown_depth += 1;
        let args = self.args(x).to_vec();
        let result = self.push_extract_into(hi, lo, op, &args);
        self.pushdown_depth -= 1;
        result
    }

    fn push_extract_into(&mut self, hi: u8, lo: u8, op: Op, args: &[TermId]) -> Built {
        let mut pushed = Vec::with_capacity(args.len());
        for (index, &arg) in args.iter().enumerate() {
            if op == Op::Ite && index == 0 {
                pushed.push(arg);
            } else {
                pushed.push(self.canonical(Op::Extract { hi, lo }, &[arg])?);
            }
        }
        self.canonical(op, &pushed)
    }

    fn rw_concat(&mut self, high: TermId, low: TermId) -> Built {
        let high_width = self.sort(high).bits();
        let low_width = self.sort(low).bits();
        if self.bv_value(high) == Some(0) {
            self.fire(RewriteRule::ConcatToExtend);
            return self.canonical(
                Op::ZeroExt {
                    width: high_width + low_width,
                },
                &[low],
            );
        }
        if self.op(high) == Op::Concat {
            self.fire(RewriteRule::ConcatAssociate);
            let (first, second) = (self.args(high)[0], self.args(high)[1]);
            let tail = self.canonical(Op::Concat, &[second, low])?;
            return self.canonical(Op::Concat, &[first, tail]);
        }
        let (head, tail) = if self.op(low) == Op::Concat {
            (self.args(low)[0], Some(self.args(low)[1]))
        } else {
            (low, None)
        };
        if let (Op::Extract { hi, lo: split }, Op::Extract { hi: below, lo }) =
            (self.op(high), self.op(head))
            && self.args(high)[0] == self.args(head)[0]
            && split == below + 1
        {
            self.fire(RewriteRule::ConcatMerge);
            let source = self.args(high)[0];
            let merged = self.canonical(Op::Extract { hi, lo }, &[source])?;
            return match tail {
                Some(tail) => self.canonical(Op::Concat, &[merged, tail]),
                None => Ok(merged),
            };
        }
        if let (Some(top), Some(next), Some(tail)) =
            (self.bv_value(high), self.bv_value(head), tail)
        {
            self.fire(RewriteRule::ConstantFold);
            let head_width = self.sort(head).bits();
            let joined = self.konst(high_width + head_width, (top << head_width) | next)?;
            return self.canonical(Op::Concat, &[joined, tail]);
        }
        self.intern_node(Op::Concat, &[high, low], Sort::Bv(high_width + low_width))
    }

    fn rw_zero_ext(&mut self, x: TermId, width: u8) -> Built {
        if width == self.sort(x).bits() {
            self.fire(RewriteRule::IdentityElement);
            return Ok(x);
        }
        if let Op::ZeroExt { .. } = self.op(x) {
            self.fire(RewriteRule::ExtendOfExtend);
            let inner = self.args(x)[0];
            return self.canonical(Op::ZeroExt { width }, &[inner]);
        }
        self.intern_node(Op::ZeroExt { width }, &[x], Sort::Bv(width))
    }

    fn rw_sign_ext(&mut self, x: TermId, width: u8) -> Built {
        let from = self.sort(x).bits();
        if width == from {
            self.fire(RewriteRule::IdentityElement);
            return Ok(x);
        }
        match self.op(x) {
            Op::SignExt { .. } => {
                self.fire(RewriteRule::ExtendOfExtend);
                let inner = self.args(x)[0];
                self.canonical(Op::SignExt { width }, &[inner])
            }
            Op::ZeroExt { .. } if self.sort(self.args(x)[0]).bits() < from => {
                self.fire(RewriteRule::ExtendOfExtend);
                let inner = self.args(x)[0];
                self.canonical(Op::ZeroExt { width }, &[inner])
            }
            _ => self.intern_node(Op::SignExt { width }, &[x], Sort::Bv(width)),
        }
    }

    fn is_complement_of(&self, a: TermId, b: TermId) -> bool {
        matches!(self.op(a), Op::Not | Op::BoolNot) && self.args(a)[0] == b
    }

    /// `p` is `!q` (or the reverse), or the two are opposite comparisons of
    /// the same operands, such as `a < b` and `b <= a`.
    fn are_negations(&self, p: TermId, q: TermId) -> bool {
        if self.is_complement_of(p, q) || self.is_complement_of(q, p) {
            return true;
        }
        let opposite = match self.op(p) {
            Op::Ult => Op::Ule,
            Op::Ule => Op::Ult,
            Op::Slt => Op::Sle,
            Op::Sle => Op::Slt,
            _ => return false,
        };
        self.op(q) == opposite
            && self.args(p)[0] == self.args(q)[1]
            && self.args(p)[1] == self.args(q)[0]
    }

    /// Whether two of `terms` are [negations](Self::are_negations) of each
    /// other, in linear time for long lists.
    fn has_negated_pair(&self, terms: &[TermId]) -> bool {
        if terms.len() <= SCAN_LIMIT {
            return terms.iter().enumerate().any(|(index, &term)| {
                terms[index + 1..]
                    .iter()
                    .any(|&other| self.are_negations(term, other))
            });
        }
        let present: HashSet<TermId> = terms.iter().copied().collect();
        let comparisons: HashSet<(Op, TermId, TermId)> = terms
            .iter()
            .filter(|&&term| matches!(self.op(term), Op::Ult | Op::Ule | Op::Slt | Op::Sle))
            .map(|&term| (self.op(term), self.args(term)[0], self.args(term)[1]))
            .collect();
        terms.iter().any(|&term| {
            let opposite = match self.op(term) {
                Op::Not | Op::BoolNot => return present.contains(&self.args(term)[0]),
                Op::Ult => Op::Ule,
                Op::Ule => Op::Ult,
                Op::Slt => Op::Sle,
                Op::Sle => Op::Slt,
                _ => return false,
            };
            let args = self.args(term);
            comparisons.contains(&(opposite, args[1], args[0]))
        })
    }

    fn rw_eq(&mut self, a: TermId, b: TermId) -> Built {
        if a == b {
            self.fire(RewriteRule::Reflexive);
            return self.bool_const(true);
        }
        let swap = if self.is_const(a) != self.is_const(b) {
            self.is_const(a)
        } else {
            self.cmp_terms(a, b) == Ordering::Greater
        };
        let (a, b) = if swap {
            self.fire(RewriteRule::SortCommutative);
            (b, a)
        } else {
            (a, b)
        };
        if self.is_complement_of(a, b) || self.is_complement_of(b, a) {
            self.fire(RewriteRule::Complement);
            return self.bool_const(false);
        }
        let Sort::Bv(width) = self.sort(a) else {
            if let Some(value) = self.bool_value(b) {
                self.fire(RewriteRule::EqBool);
                return if value {
                    Ok(a)
                } else {
                    self.canonical(Op::BoolNot, &[a])
                };
            }
            return self.intern_node(Op::Eq, &[a, b], Sort::Bool);
        };
        let Some(target) = self.bv_value(b) else {
            return self.intern_node(Op::Eq, &[a, b], Sort::Bool);
        };
        if !self.is_narrow(a) {
            return self.intern_node(Op::Eq, &[a, b], Sort::Bool);
        }
        let args = self.args(a).to_vec();
        match self.op(a) {
            Op::Add => {
                if let Some(offset) = self.last_const(a) {
                    self.fire(RewriteRule::EqOffset);
                    let rest = &args[..args.len() - 1];
                    // Dropping the constant frees one operand slot, so an
                    // operand sum that was past the flattening cap may now be
                    // spliced; only then is the rest normalized again. Any
                    // other canonical sum without its constant is still
                    // canonical and is interned as is, because normalizing it
                    // would cost up to MAX_NARY products per `==` node.
                    let spliceable = rest.iter().any(|&term| {
                        self.op(term) == Op::Add
                            && rest.len() - 1 + self.args(term).len() <= MAX_NARY
                    });
                    let left = if rest.len() == 1 {
                        rest[0]
                    } else if spliceable {
                        self.canonical(Op::Add, rest)?
                    } else {
                        self.intern_node(Op::Add, rest, Sort::Bv(width))?
                    };
                    let right = self.konst(width, target.wrapping_sub(offset))?;
                    return self.canonical(Op::Eq, &[left, right]);
                }
            }
            Op::Neg => {
                self.fire(RewriteRule::EqInvert);
                let right = self.konst(width, target.wrapping_neg())?;
                return self.canonical(Op::Eq, &[args[0], right]);
            }
            Op::Not => {
                self.fire(RewriteRule::EqInvert);
                let right = self.konst(width, !target)?;
                return self.canonical(Op::Eq, &[args[0], right]);
            }
            Op::Xor => {
                if let Some(key) = self.last_const(a) {
                    self.fire(RewriteRule::EqInvert);
                    let rest = &args[..args.len() - 1];
                    let left = if rest.len() == 1 {
                        rest[0]
                    } else {
                        self.canonical(Op::Xor, rest)?
                    };
                    let right = self.konst(width, target ^ key)?;
                    return self.canonical(Op::Eq, &[left, right]);
                }
            }
            Op::Mul => {
                if args.len() == 2
                    && let Some(factor) = self.bv_value(args[1])
                    && factor & 1 == 1
                {
                    self.fire(RewriteRule::EqInvert);
                    let right = self.konst(width, target.wrapping_mul(odd_inverse(factor)))?;
                    return self.canonical(Op::Eq, &[args[0], right]);
                }
            }
            Op::Ite => {
                if let (Some(then), Some(other)) = (self.bv_value(args[1]), self.bv_value(args[2]))
                {
                    self.fire(RewriteRule::EqIteConstant);
                    return match (target == then, target == other) {
                        (true, true) => self.bool_const(true),
                        (true, false) => Ok(args[0]),
                        (false, true) => self.canonical(Op::BoolNot, &[args[0]]),
                        (false, false) => self.bool_const(false),
                    };
                }
            }
            Op::ZeroExt { .. } => {
                self.fire(RewriteRule::EqExtend);
                let inner_width = self.sort(args[0]).bits();
                if target > mask(inner_width) {
                    return self.bool_const(false);
                }
                let right = self.konst(inner_width, target)?;
                return self.canonical(Op::Eq, &[args[0], right]);
            }
            Op::SignExt { .. } => {
                self.fire(RewriteRule::EqExtend);
                let inner_width = self.sort(args[0]).bits();
                let low = target & mask(inner_width);
                if (sign_extend(low, inner_width) as u128) & mask(width) != target {
                    return self.bool_const(false);
                }
                let right = self.konst(inner_width, low)?;
                return self.canonical(Op::Eq, &[args[0], right]);
            }
            _ => {}
        }
        self.intern_node(Op::Eq, &[a, b], Sort::Bool)
    }

    fn rw_ult(&mut self, a: TermId, b: TermId) -> Built {
        let width = self.sort(a).bits();
        let m = mask(width);
        if a == b {
            self.fire(RewriteRule::Reflexive);
            return self.bool_const(false);
        }
        if self.bv_value(b) == Some(0) || self.bv_value(a) == Some(m) {
            self.fire(RewriteRule::ComparisonBound);
            return self.bool_const(false);
        }
        if self.bv_value(b) == Some(1) {
            self.fire(RewriteRule::ComparisonBound);
            let zero = self.konst(width, 0)?;
            return self.canonical(Op::Eq, &[a, zero]);
        }
        self.intern_node(Op::Ult, &[a, b], Sort::Bool)
    }

    fn rw_ule(&mut self, a: TermId, b: TermId) -> Built {
        let width = self.sort(a).bits();
        let m = mask(width);
        if a == b {
            self.fire(RewriteRule::Reflexive);
            return self.bool_const(true);
        }
        if self.bv_value(a) == Some(0) || self.bv_value(b) == Some(m) {
            self.fire(RewriteRule::ComparisonBound);
            return self.bool_const(true);
        }
        if self.bv_value(b) == Some(0) {
            self.fire(RewriteRule::ComparisonBound);
            return self.canonical(Op::Eq, &[a, b]);
        }
        if self.bv_value(a) == Some(m) {
            self.fire(RewriteRule::ComparisonBound);
            return self.canonical(Op::Eq, &[b, a]);
        }
        self.intern_node(Op::Ule, &[a, b], Sort::Bool)
    }

    fn rw_slt(&mut self, a: TermId, b: TermId) -> Built {
        let width = self.sort(a).bits();
        let min = 1u128 << (width - 1);
        let max = min - 1;
        if a == b {
            self.fire(RewriteRule::Reflexive);
            return self.bool_const(false);
        }
        if self.bv_value(b) == Some(min) || self.bv_value(a) == Some(max) {
            self.fire(RewriteRule::ComparisonBound);
            return self.bool_const(false);
        }
        if self.bv_value(b) == Some((min + 1) & mask(width)) {
            self.fire(RewriteRule::ComparisonBound);
            let min = self.konst(width, min)?;
            return self.canonical(Op::Eq, &[a, min]);
        }
        self.intern_node(Op::Slt, &[a, b], Sort::Bool)
    }

    fn rw_sle(&mut self, a: TermId, b: TermId) -> Built {
        let width = self.sort(a).bits();
        let min = 1u128 << (width - 1);
        let max = min - 1;
        if a == b {
            self.fire(RewriteRule::Reflexive);
            return self.bool_const(true);
        }
        if self.bv_value(a) == Some(min) || self.bv_value(b) == Some(max) {
            self.fire(RewriteRule::ComparisonBound);
            return self.bool_const(true);
        }
        if self.bv_value(b) == Some(min) {
            self.fire(RewriteRule::ComparisonBound);
            return self.canonical(Op::Eq, &[a, b]);
        }
        if self.bv_value(a) == Some(max) {
            self.fire(RewriteRule::ComparisonBound);
            return self.canonical(Op::Eq, &[b, a]);
        }
        self.intern_node(Op::Sle, &[a, b], Sort::Bool)
    }

    fn rw_bool_not(&mut self, x: TermId) -> Built {
        let negated = match self.op(x) {
            Op::BoolNot => {
                self.fire(RewriteRule::SelfInverse);
                return Ok(self.args(x)[0]);
            }
            Op::Ult => Op::Ule,
            Op::Ule => Op::Ult,
            Op::Slt => Op::Sle,
            Op::Sle => Op::Slt,
            _ => return self.intern_node(Op::BoolNot, &[x], Sort::Bool),
        };
        self.fire(RewriteRule::NegatedComparison);
        let (a, b) = (self.args(x)[0], self.args(x)[1]);
        self.canonical(negated, &[b, a])
    }

    fn rw_bool_and_or(&mut self, args: &[TermId], is_and: bool) -> Built {
        let op = if is_and { Op::BoolAnd } else { Op::BoolOr };
        let ops = self.flatten(op, args);
        let mut rest = Vec::with_capacity(ops.len());
        let mut saw_identity = false;
        for term in ops {
            match self.bool_value(term) {
                Some(value) if value == is_and => saw_identity = true,
                Some(_) => {
                    self.fire(RewriteRule::AbsorbingElement);
                    return self.bool_const(!is_and);
                }
                None => rest.push(term),
            }
        }
        if saw_identity {
            self.fire(RewriteRule::IdentityElement);
        }
        self.sort_terms(&mut rest);
        let before = rest.len();
        rest.dedup();
        if rest.len() < before {
            self.fire(RewriteRule::Idempotent);
        }
        if self.has_negated_pair(&rest) {
            self.fire(RewriteRule::Complement);
            return self.bool_const(!is_and);
        }
        match rest.len() {
            0 => self.bool_const(is_and),
            1 => Ok(rest[0]),
            _ => self.intern_node(op, &rest, Sort::Bool),
        }
    }

    fn rw_bool_xor(&mut self, args: &[TermId]) -> Built {
        let mut parity = false;
        let mut stripped = Vec::with_capacity(args.len());
        for &arg in args {
            if self.op(arg) == Op::BoolNot {
                parity = !parity;
                stripped.push(self.args(arg)[0]);
            } else {
                stripped.push(arg);
            }
        }
        if stripped != args {
            self.fire(RewriteRule::BoolXorNot);
        }
        let ops = self.flatten(Op::BoolXor, &stripped);
        let mut rest = Vec::with_capacity(ops.len());
        for term in ops {
            if let Some(value) = self.bool_value(term) {
                self.fire(RewriteRule::ConstantFold);
                parity ^= value;
            } else {
                rest.push(term);
            }
        }
        self.sort_terms(&mut rest);
        let mut kept = Vec::with_capacity(rest.len());
        let mut index = 0;
        while index < rest.len() {
            if index + 1 < rest.len() && rest[index] == rest[index + 1] {
                self.fire(RewriteRule::SelfInverse);
                index += 2;
            } else {
                kept.push(rest[index]);
                index += 1;
            }
        }
        if kept.is_empty() {
            return self.bool_const(parity);
        }
        let inner = if kept.len() == 1 {
            kept[0]
        } else {
            self.intern_node(Op::BoolXor, &kept, Sort::Bool)?
        };
        if parity {
            self.canonical(Op::BoolNot, &[inner])
        } else {
            Ok(inner)
        }
    }

    fn rw_ite(&mut self, cond: TermId, then: TermId, other: TermId, sort: Sort) -> Built {
        if let Some(value) = self.bool_value(cond) {
            self.fire(RewriteRule::IteConstantCondition);
            return Ok(if value { then } else { other });
        }
        if then == other {
            self.fire(RewriteRule::IteSameBranches);
            return Ok(then);
        }
        if self.op(cond) == Op::BoolNot {
            self.fire(RewriteRule::IteNegatedCondition);
            let inner = self.args(cond)[0];
            return self.canonical(Op::Ite, &[inner, other, then]);
        }
        if self.op(then) == Op::Ite && self.args(then)[0] == cond {
            self.fire(RewriteRule::IteNested);
            let inner = self.args(then)[1];
            return self.canonical(Op::Ite, &[cond, inner, other]);
        }
        if self.op(other) == Op::Ite && self.args(other)[0] == cond {
            self.fire(RewriteRule::IteNested);
            let inner = self.args(other)[2];
            return self.canonical(Op::Ite, &[cond, then, inner]);
        }
        if sort == Sort::Bool {
            match (self.bool_value(then), self.bool_value(other)) {
                (Some(true), Some(false)) => {
                    self.fire(RewriteRule::IteBoolean);
                    return Ok(cond);
                }
                (Some(false), Some(true)) => {
                    self.fire(RewriteRule::IteBoolean);
                    return self.canonical(Op::BoolNot, &[cond]);
                }
                (Some(true), _) => {
                    self.fire(RewriteRule::IteBoolean);
                    return self.canonical(Op::BoolOr, &[cond, other]);
                }
                (_, Some(false)) => {
                    self.fire(RewriteRule::IteBoolean);
                    return self.canonical(Op::BoolAnd, &[cond, then]);
                }
                _ => {}
            }
        }
        self.intern_node(Op::Ite, &[cond, then, other], sort)
    }
}

/// The terms of a sum, keyed by their factor lists, in first-seen order. A
/// short sum is searched linearly; past [`SCAN_LIMIT`] terms a keyed hash table
/// takes over, so collecting like terms stays linear in the operands. The table
/// is only probed, never iterated.
#[derive(Default)]
struct LikeTerms {
    terms: Vec<(Vec<TermId>, u128)>,
    index: Option<HashMap<Vec<TermId>, usize>>,
}

#[cfg(test)]
thread_local! {
    /// Stored factor lists that the linear scan of [`LikeTerms::add`] has
    /// compared on this thread. Tests read it to check that a wide sum
    /// switches to the hash index instead of scanning quadratically.
    static SCANNED_FACTOR_LISTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

impl LikeTerms {
    /// Adds `coefficient * product(factors)`; true when an earlier term with
    /// the same factors absorbed it.
    fn add(&mut self, factors: Vec<TermId>, coefficient: u128, m: u128) -> bool {
        let found = match &self.index {
            Some(index) => index.get(&factors).copied(),
            None => {
                let slot = self.terms.iter().position(|(known, _)| *known == factors);
                #[cfg(test)]
                SCANNED_FACTOR_LISTS.with(|scanned| {
                    let compared = slot.map_or(self.terms.len(), |slot| slot + 1);
                    scanned.set(scanned.get() + compared as u64);
                });
                slot
            }
        };
        if let Some(slot) = found {
            let entry = &mut self.terms[slot].1;
            *entry = entry.wrapping_add(coefficient) & m;
            return true;
        }
        if self.index.is_none() && self.terms.len() >= SCAN_LIMIT {
            let index = self
                .terms
                .iter()
                .enumerate()
                .map(|(slot, (known, _))| (known.clone(), slot))
                .collect();
            self.index = Some(index);
        }
        if let Some(index) = &mut self.index {
            index.insert(factors.clone(), self.terms.len());
        }
        self.terms.push((factors, coefficient));
        false
    }
}

/// Inverse of an odd number modulo 2^128 (Newton's iteration).
fn odd_inverse(value: u128) -> u128 {
    let mut inverse = value;
    for _ in 0..7 {
        inverse = inverse.wrapping_mul(2u128.wrapping_sub(value.wrapping_mul(inverse)));
    }
    inverse
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::sym::eval::{Assignment, Program, SplitMix64};
    use crate::sym::term::{UfId, VarId, VarOrigin};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::{Arc, Mutex};

    /// Seeded generator of raw (unrewritten) terms over a fixed set of
    /// variables, biased toward the shapes the rules match.
    pub(crate) struct RawTerms {
        pub rng: SplitMix64,
        vars: Vec<(u8, Vec<TermId>)>,
        bools: Vec<TermId>,
        uf: UfId,
        recent: Vec<TermId>,
    }

    pub(crate) const WIDTHS: [u8; 8] = [1, 3, 8, 13, 16, 32, 64, 128];

    impl RawTerms {
        pub(crate) fn new(pool: &mut TermPool, seed: u64) -> Self {
            let mut vars = Vec::new();
            let mut label = 0;
            for width in WIDTHS {
                let mut list = Vec::new();
                for _ in 0..3 {
                    list.push(
                        pool.var(Sort::Bv(width), VarOrigin::Input { label })
                            .unwrap(),
                    );
                    label += 1;
                }
                vars.push((width, list));
            }
            let mut bools = Vec::new();
            for _ in 0..2 {
                bools.push(pool.var(Sort::Bool, VarOrigin::Input { label }).unwrap());
                label += 1;
            }
            let uf = pool
                .declare_function("test.uf8", &[Sort::Bv(8), Sort::Bv(8)], Sort::Bv(8))
                .unwrap();
            Self {
                rng: SplitMix64::new(seed),
                vars,
                bools,
                uf,
                recent: Vec::new(),
            }
        }

        fn pick(&mut self, n: u64) -> u64 {
            self.rng.below(n)
        }

        fn constant(&mut self, width: u8) -> u128 {
            let m = mask(width);
            let min = 1u128 << (width - 1);
            match self.pick(8) {
                0 => 0,
                1 => 1,
                2 => m,
                3 => min,
                4 => min.wrapping_sub(1) & m,
                5 => u128::from(self.pick(u64::from(width) + 3)) & m,
                _ => self.rng.next_u128() & m,
            }
        }

        fn leaf(&mut self, pool: &mut TermPool, sort: Sort) -> TermId {
            match sort {
                Sort::Bool => {
                    if self.pick(4) == 0 {
                        let value = self.pick(2) == 0;
                        pool.bool_const(value).unwrap()
                    } else {
                        let index = self.pick(self.bools.len() as u64) as usize;
                        self.bools[index]
                    }
                }
                Sort::Bv(width) => {
                    let known = self.vars.iter().position(|(w, _)| *w == width);
                    match known {
                        Some(slot) if self.pick(3) != 0 => {
                            let index = self.pick(3) as usize;
                            self.vars[slot].1[index]
                        }
                        _ => {
                            let value = self.constant(width);
                            pool.bv_const(width, value).unwrap()
                        }
                    }
                }
            }
        }

        fn reuse(&mut self, pool: &TermPool, sort: Sort) -> Option<TermId> {
            if self.recent.is_empty() || self.pick(5) != 0 {
                return None;
            }
            let start = self.pick(self.recent.len() as u64) as usize;
            (0..self.recent.len().min(8))
                .map(|step| self.recent[(start + step) % self.recent.len()])
                .find(|&term| pool.sort(term) == sort)
        }

        /// A raw term of `sort` with depth at most `depth + 1`.
        pub(crate) fn term(&mut self, pool: &mut TermPool, sort: Sort, depth: u32) -> TermId {
            if let Some(term) = self.reuse(pool, sort) {
                return term;
            }
            let term = if depth == 0 || self.pick(5) == 0 {
                self.leaf(pool, sort)
            } else {
                match sort {
                    Sort::Bool => self.bool_term(pool, depth - 1),
                    Sort::Bv(width) => self.bv_term(pool, width, depth - 1),
                }
            };
            if self.recent.len() < 64 {
                self.recent.push(term);
            } else {
                let slot = self.pick(64) as usize;
                self.recent[slot] = term;
            }
            term
        }

        fn raw(pool: &mut TermPool, op: Op, args: &[TermId]) -> TermId {
            pool.build_raw(op, args).unwrap()
        }

        fn bv_term(&mut self, pool: &mut TermPool, width: u8, depth: u32) -> TermId {
            let sort = Sort::Bv(width);
            let choice = self.pick(24);
            match choice {
                0 => {
                    let x = self.term(pool, sort, depth);
                    Self::raw(pool, Op::Not, &[x])
                }
                1 => {
                    let x = self.term(pool, sort, depth);
                    Self::raw(pool, Op::Neg, &[x])
                }
                2..=8 => {
                    let op = [Op::Add, Op::Add, Op::Mul, Op::And, Op::Or, Op::Xor, Op::Xor]
                        [(choice - 2) as usize];
                    let count = 2 + self.pick(2) as usize;
                    let args: Vec<TermId> =
                        (0..count).map(|_| self.term(pool, sort, depth)).collect();
                    Self::raw(pool, op, &args)
                }
                9..=12 => {
                    let op = [Op::UDiv, Op::URem, Op::SDiv, Op::SRem][(choice - 9) as usize];
                    let x = self.term(pool, sort, depth);
                    let y = self.term(pool, sort, depth);
                    Self::raw(pool, op, &[x, y])
                }
                13..=17 => {
                    let op =
                        [Op::Shl, Op::LShr, Op::AShr, Op::RotL, Op::RotR][(choice - 13) as usize];
                    let x = self.term(pool, sort, depth);
                    let count = if self.pick(3) == 0 {
                        self.term(pool, sort, depth)
                    } else {
                        let value = u128::from(self.pick(u64::from(width) + 2)) & mask(width);
                        pool.bv_const(width, value).unwrap()
                    };
                    Self::raw(pool, op, &[x, count])
                }
                18 if width < 128 => {
                    let extra = 1 + self.pick(u64::from(128 - width).min(16)) as u8;
                    let wide = width + extra.min(128 - width);
                    let x = self.term(pool, Sort::Bv(wide), depth);
                    let lo = self.pick(u64::from(wide - width) + 1) as u8;
                    Self::raw(
                        pool,
                        Op::Extract {
                            hi: lo + width - 1,
                            lo,
                        },
                        &[x],
                    )
                }
                19 if width >= 2 => {
                    let split = 1 + self.pick(u64::from(width) - 1) as u8;
                    let high = self.term(pool, Sort::Bv(split), depth);
                    let low = self.term(pool, Sort::Bv(width - split), depth);
                    Self::raw(pool, Op::Concat, &[high, low])
                }
                20 if width >= 2 => {
                    let narrow = 1 + self.pick(u64::from(width) - 1) as u8;
                    let x = self.term(pool, Sort::Bv(narrow), depth);
                    let op = if self.pick(2) == 0 {
                        Op::ZeroExt { width }
                    } else {
                        Op::SignExt { width }
                    };
                    Self::raw(pool, op, &[x])
                }
                21 | 22 => {
                    let cond = self.term(pool, Sort::Bool, depth);
                    let then = self.term(pool, sort, depth);
                    let other = if self.pick(3) == 0 {
                        self.term(pool, sort, depth)
                    } else {
                        let value = self.constant(width);
                        pool.bv_const(width, value).unwrap()
                    };
                    Self::raw(pool, Op::Ite, &[cond, then, other])
                }
                23 if width == 8 => {
                    let a = self.term(pool, sort, depth);
                    let b = self.term(pool, sort, depth);
                    Self::raw(pool, Op::Apply(self.uf), &[a, b])
                }
                _ => self.leaf(pool, sort),
            }
        }

        fn bool_term(&mut self, pool: &mut TermPool, depth: u32) -> TermId {
            let choice = self.pick(10);
            match choice {
                0..=4 => {
                    let width = WIDTHS[self.pick(WIDTHS.len() as u64) as usize];
                    let sort = Sort::Bv(width);
                    let op = [Op::Eq, Op::Ult, Op::Ule, Op::Slt, Op::Sle][choice as usize];
                    let a = self.term(pool, sort, depth);
                    let b = if self.pick(2) == 0 {
                        self.term(pool, sort, depth)
                    } else {
                        let value = self.constant(width);
                        pool.bv_const(width, value).unwrap()
                    };
                    Self::raw(pool, op, &[a, b])
                }
                5..=7 => {
                    let op = [Op::BoolAnd, Op::BoolOr, Op::BoolXor][(choice - 5) as usize];
                    let a = self.term(pool, Sort::Bool, depth);
                    let b = self.term(pool, Sort::Bool, depth);
                    Self::raw(pool, op, &[a, b])
                }
                8 => {
                    let a = self.term(pool, Sort::Bool, depth);
                    Self::raw(pool, Op::BoolNot, &[a])
                }
                _ => {
                    let cond = self.term(pool, Sort::Bool, depth);
                    let a = self.term(pool, Sort::Bool, depth);
                    let b = self.term(pool, Sort::Bool, depth);
                    Self::raw(pool, Op::Ite, &[cond, a, b])
                }
            }
        }

        pub(crate) fn random_sort(&mut self) -> Sort {
            if self.pick(4) == 0 {
                Sort::Bool
            } else {
                Sort::Bv(WIDTHS[self.pick(WIDTHS.len() as u64) as usize])
            }
        }

        /// A seeded assignment for every variable of `pool`.
        pub(crate) fn assignment(&mut self, pool: &TermPool, seed: u64) -> Assignment {
            let mut env = Assignment::with_hashed_functions(seed);
            for var in pool.var_ids() {
                let sort = pool.var_info(var).unwrap().sort;
                let value = match sort {
                    Sort::Bool => u128::from(self.pick(2)),
                    Sort::Bv(width) => self.constant(width),
                };
                env.set(var, value);
            }
            env
        }
    }

    #[test]
    fn rewritten_terms_equal_raw_terms_on_ten_thousand_terms() {
        let budget = RewriteBudget::default();
        let mut checked = 0usize;
        let mut not_fixpoint = 0usize;
        let mut fired = RuleSet::default();
        let mut values = Vec::new();
        for batch in 0..10u64 {
            let mut pool = TermPool::with_max_nodes(HARD_LIMIT);
            let mut raw = RawTerms::new(&mut pool, 0xA1E7_0000 + batch);
            let envs: Vec<Assignment> = (0..16)
                .map(|seed| raw.assignment(&pool, batch * 100 + seed))
                .collect();
            for _ in 0..1_000 {
                let sort = raw.random_sort();
                let term = raw.term(&mut pool, sort, 5);
                let simplified = pool.simplify(term, &budget).unwrap();
                if !simplified.fixpoint {
                    not_fixpoint += 1;
                }
                for rule in &simplified.rules {
                    fired.0 |= rule.bit();
                }
                if pool.measure(simplified.term) > pool.measure(term) {
                    let dag = crate::sym::dag::export(&pool, &[term, simplified.term]).unwrap();
                    panic!(
                        "measure grew from {:?} to {:?} with {:?}
{}",
                        pool.measure(term),
                        pool.measure(simplified.term),
                        simplified.rules,
                        crate::sym::dag::to_json(&dag).unwrap()
                    );
                }
                let program = Program::compile(&pool, &[term, simplified.term]).unwrap();
                for env in &envs {
                    program.run_into(env, &mut values).unwrap();
                    let before = program.root_bits(&values, 0);
                    let after = program.root_bits(&values, 1);
                    if before != after {
                        let dag = crate::sym::dag::export(&pool, &[term, simplified.term]).unwrap();
                        panic!(
                            "rewrite changed a value: {before:?} vs {after:?}\n{}",
                            crate::sym::dag::to_json(&dag).unwrap()
                        );
                    }
                }
                checked += 1;
            }
        }
        assert_eq!(checked, 10_000);
        assert!(
            not_fixpoint < 50,
            "{not_fixpoint} terms did not reach a fixpoint"
        );
        let missing: Vec<RewriteRule> = RewriteRule::ALL
            .into_iter()
            .filter(|&rule| !fired.contains(rule))
            .collect();
        println!("random terms: {checked}; rules never fired: {missing:?}");
    }

    const HARD_LIMIT: u32 = crate::sym::term::HARD_MAX_NODES;

    /// One instance of a rule pattern at one width.
    struct P<'a> {
        pool: &'a mut TermPool,
        w: u8,
        x: TermId,
        y: TermId,
        b: TermId,
        k1: u128,
        k2: u128,
    }

    impl P<'_> {
        fn k(&mut self, value: u128) -> TermId {
            self.pool.bv_const(self.w, value & mask(self.w)).unwrap()
        }

        fn kw(&mut self, width: u8, value: u128) -> TermId {
            self.pool.bv_const(width, value & mask(width)).unwrap()
        }

        fn k1(&mut self) -> TermId {
            self.k(self.k1)
        }

        fn k2(&mut self) -> TermId {
            self.k(self.k2)
        }

        fn m(&self) -> u128 {
            mask(self.w)
        }

        fn min(&self) -> u128 {
            1 << (self.w - 1)
        }

        fn r(&mut self, op: Op, args: &[TermId]) -> TermId {
            self.pool.build_raw(op, args).unwrap()
        }

        fn t(&mut self) -> TermId {
            self.pool.bool_const(true).unwrap()
        }

        fn f(&mut self) -> TermId {
            self.pool.bool_const(false).unwrap()
        }

        fn lt(&mut self) -> TermId {
            self.r(Op::Ult, &[self.x, self.y])
        }
    }

    type Build = fn(&mut P<'_>) -> Option<TermId>;

    fn case(rule: RewriteRule, constants: u8, build: Build) -> (RewriteRule, u8, Build) {
        (rule, constants, build)
    }

    /// `(rule, constants used, pattern)`.
    fn cases() -> Vec<(RewriteRule, u8, Build)> {
        use RewriteRule as R;
        vec![
            case(R::ConstantFold, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let sum = p.r(Op::Add, &[a, b]);
                Some(p.r(Op::Mul, &[sum, p.x]))
            }),
            case(R::ConstantFold, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let q = p.r(Op::SDiv, &[a, b]);
                Some(p.r(Op::Xor, &[q, p.x]))
            }),
            case(R::ConstantFold, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let lt = p.r(Op::Slt, &[a, b]);
                Some(p.r(Op::BoolAnd, &[lt, p.b]))
            }),
            case(R::ConstantFold, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                Some(p.r(Op::Add, &[p.x, a, b]))
            }),
            case(R::FlattenAssociative, 1, |p| {
                let k = p.k1();
                let inner = p.r(Op::Xor, &[p.x, p.y]);
                Some(p.r(Op::Xor, &[inner, k]))
            }),
            case(R::FlattenAssociative, 0, |p| {
                let inner = p.r(Op::Mul, &[p.x, p.y]);
                Some(p.r(Op::Mul, &[inner, p.x]))
            }),
            case(R::FlattenAssociative, 0, |p| {
                let lt = p.lt();
                let inner = p.r(Op::BoolOr, &[lt, p.b]);
                let other = p.r(Op::Ule, &[p.y, p.x]);
                Some(p.r(Op::BoolOr, &[inner, other]))
            }),
            case(R::SortCommutative, 0, |p| Some(p.r(Op::Add, &[p.y, p.x]))),
            case(R::SortCommutative, 0, |p| Some(p.r(Op::Add, &[p.x, p.y]))),
            case(R::SortCommutative, 1, |p| {
                let k = p.k1();
                Some(p.r(Op::Eq, &[k, p.x]))
            }),
            case(R::IdentityElement, 0, |p| {
                let zero = p.k(0);
                Some(p.r(Op::Add, &[p.x, zero]))
            }),
            case(R::IdentityElement, 0, |p| {
                let one = p.k(1);
                Some(p.r(Op::Mul, &[p.x, one]))
            }),
            case(R::IdentityElement, 0, |p| {
                let all = p.k(p.m());
                Some(p.r(Op::And, &[p.x, all]))
            }),
            case(R::IdentityElement, 0, |p| {
                let zero = p.k(0);
                Some(p.r(Op::Or, &[zero, p.y]))
            }),
            case(R::IdentityElement, 0, |p| {
                let one = p.k(1);
                let q = p.r(Op::UDiv, &[p.x, one]);
                Some(p.r(Op::SDiv, &[q, one]))
            }),
            case(R::IdentityElement, 0, |p| {
                let zero = p.k(0);
                let a = p.r(Op::Shl, &[p.x, zero]);
                let b = p.r(Op::AShr, &[a, zero]);
                let c = p.r(Op::LShr, &[b, zero]);
                Some(p.r(Op::RotL, &[c, zero]))
            }),
            case(R::IdentityElement, 0, |p| {
                let w = p.w;
                let z = p.r(Op::ZeroExt { width: w }, &[p.x]);
                let s = p.r(Op::SignExt { width: w }, &[z]);
                Some(p.r(Op::Extract { hi: w - 1, lo: 0 }, &[s]))
            }),
            case(R::IdentityElement, 0, |p| {
                let (lt, t, f) = (p.lt(), p.t(), p.f());
                let a = p.r(Op::BoolAnd, &[lt, t]);
                Some(p.r(Op::BoolOr, &[a, f]))
            }),
            case(R::AbsorbingElement, 0, |p| {
                let zero = p.k(0);
                Some(p.r(Op::Mul, &[p.x, zero]))
            }),
            case(R::AbsorbingElement, 0, |p| {
                let zero = p.k(0);
                Some(p.r(Op::And, &[p.x, p.y, zero]))
            }),
            case(R::AbsorbingElement, 0, |p| {
                let all = p.k(p.m());
                Some(p.r(Op::Or, &[all, p.x]))
            }),
            case(R::AbsorbingElement, 0, |p| {
                let (lt, f) = (p.lt(), p.f());
                Some(p.r(Op::BoolAnd, &[lt, f]))
            }),
            case(R::AbsorbingElement, 0, |p| {
                let (lt, t) = (p.lt(), p.t());
                Some(p.r(Op::BoolOr, &[t, lt]))
            }),
            case(R::AbsorbingElement, 1, |p| {
                let k = p.k(if p.k1 & 1 == 0 { 0 } else { p.m() });
                let a = p.r(Op::AShr, &[k, p.x]);
                let b = p.r(Op::RotL, &[k, p.y]);
                let zero = p.k(0);
                let c = p.r(Op::Shl, &[zero, p.x]);
                let d = p.r(Op::LShr, &[zero, p.y]);
                let e = p.r(Op::Xor, &[a, b]);
                Some(p.r(Op::Or, &[e, c, d]))
            }),
            case(R::Idempotent, 0, |p| Some(p.r(Op::And, &[p.x, p.x]))),
            case(R::Idempotent, 0, |p| Some(p.r(Op::Or, &[p.y, p.x, p.y]))),
            case(R::Idempotent, 0, |p| {
                let lt = p.lt();
                Some(p.r(Op::BoolAnd, &[lt, lt]))
            }),
            case(R::SelfInverse, 0, |p| Some(p.r(Op::Xor, &[p.x, p.y, p.x]))),
            case(R::SelfInverse, 0, |p| {
                let n = p.r(Op::Not, &[p.x]);
                Some(p.r(Op::Not, &[n]))
            }),
            case(R::SelfInverse, 0, |p| {
                let n = p.r(Op::Neg, &[p.x]);
                Some(p.r(Op::Neg, &[n]))
            }),
            case(R::SelfInverse, 0, |p| {
                let n = p.r(Op::BoolNot, &[p.b]);
                Some(p.r(Op::BoolNot, &[n]))
            }),
            case(R::SelfInverse, 0, |p| {
                let lt = p.lt();
                Some(p.r(Op::BoolXor, &[lt, p.b, lt]))
            }),
            case(R::Complement, 0, |p| {
                let n = p.r(Op::Not, &[p.x]);
                Some(p.r(Op::And, &[p.x, n]))
            }),
            case(R::Complement, 0, |p| {
                let n = p.r(Op::Not, &[p.y]);
                Some(p.r(Op::Or, &[n, p.y, p.x]))
            }),
            case(R::Complement, 0, |p| {
                let n = p.r(Op::BoolNot, &[p.b]);
                Some(p.r(Op::BoolAnd, &[p.b, n]))
            }),
            case(R::Complement, 0, |p| {
                let lt = p.lt();
                let n = p.r(Op::BoolNot, &[lt]);
                let n = p.r(Op::BoolNot, &[n]);
                let n = p.r(Op::BoolNot, &[n]);
                Some(p.r(Op::BoolOr, &[n, lt]))
            }),
            case(R::Complement, 0, |p| {
                let n = p.r(Op::Not, &[p.x]);
                Some(p.r(Op::Eq, &[p.x, n]))
            }),
            case(R::Complement, 0, |p| {
                let n = p.r(Op::BoolNot, &[p.b]);
                Some(p.r(Op::Eq, &[n, p.b]))
            }),
            case(R::XorNotNormalize, 0, |p| {
                let n = p.r(Op::Not, &[p.x]);
                Some(p.r(Op::Xor, &[n, p.y]))
            }),
            case(R::XorNotNormalize, 1, |p| {
                let k = p.k1();
                let x = p.r(Op::Xor, &[p.x, k]);
                Some(p.r(Op::Not, &[x]))
            }),
            case(R::XorNotNormalize, 1, |p| {
                let k = p.k1();
                let n = p.r(Op::Not, &[p.x]);
                Some(p.r(Op::Xor, &[n, k]))
            }),
            case(R::XorNotNormalize, 0, |p| {
                let x = p.r(Op::Xor, &[p.x, p.y]);
                Some(p.r(Op::Not, &[x]))
            }),
            case(R::XorNotNormalize, 0, |p| {
                let all = p.k(p.m());
                Some(p.r(Op::Xor, &[all, p.x]))
            }),
            case(R::CollectLikeTerms, 0, |p| Some(p.r(Op::Add, &[p.x, p.x]))),
            case(R::CollectLikeTerms, 0, |p| {
                let n = p.r(Op::Neg, &[p.x]);
                Some(p.r(Op::Add, &[p.x, p.y, n]))
            }),
            case(R::CollectLikeTerms, 1, |p| {
                let k = p.k1();
                let m = p.r(Op::Mul, &[p.x, k]);
                Some(p.r(Op::Add, &[m, p.x]))
            }),
            case(R::CollectLikeTerms, 1, |p| {
                let k = p.k1();
                let xy = p.r(Op::Mul, &[p.x, p.y]);
                let yxk = p.r(Op::Mul, &[p.y, p.x, k]);
                Some(p.r(Op::Add, &[xy, yxk]))
            }),
            case(R::NotToNeg, 1, |p| {
                let k = p.k1();
                let n = p.r(Op::Not, &[p.x]);
                Some(p.r(Op::Add, &[n, k]))
            }),
            case(R::NotToNeg, 0, |p| {
                let n = p.r(Op::Not, &[p.x]);
                Some(p.r(Op::Add, &[n, p.y]))
            }),
            case(R::NotToNeg, 1, |p| {
                let k = p.k1();
                let m = p.r(Op::Mul, &[p.y, k]);
                let n = p.r(Op::Not, &[m]);
                Some(p.r(Op::Add, &[n, p.x]))
            }),
            case(R::NegNormalize, 1, |p| {
                let k = p.k1();
                let m = p.r(Op::Mul, &[p.x, k]);
                Some(p.r(Op::Neg, &[m]))
            }),
            case(R::NegNormalize, 0, |p| {
                let all = p.k(p.m());
                Some(p.r(Op::Mul, &[p.x, all]))
            }),
            case(R::NegNormalize, 0, |p| {
                let n = p.r(Op::Neg, &[p.x]);
                Some(p.r(Op::Mul, &[n, p.y]))
            }),
            case(R::NegNormalize, 0, |p| {
                let n = p.r(Op::Not, &[p.x]);
                Some(p.r(Op::Neg, &[n]))
            }),
            case(R::NegNormalize, 0, |p| {
                let m = p.r(Op::Mul, &[p.y, p.x]);
                Some(p.r(Op::Neg, &[m]))
            }),
            case(R::NegNormalize, 0, |p| {
                let n = p.r(Op::Neg, &[p.x]);
                Some(p.r(Op::Not, &[n]))
            }),
            case(R::NegNormalize, 0, |p| {
                let n = p.r(Op::Neg, &[p.x]);
                let all = p.k(p.m());
                Some(p.r(Op::Add, &[n, all]))
            }),
            case(R::ShiftToMultiply, 1, |p| {
                let k = p.k1();
                Some(p.r(Op::Shl, &[p.x, k]))
            }),
            case(R::ShiftCombine, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let s = p.r(Op::LShr, &[p.x, a]);
                Some(p.r(Op::LShr, &[s, b]))
            }),
            case(R::ShiftCombine, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let s = p.r(Op::AShr, &[p.x, a]);
                Some(p.r(Op::AShr, &[s, b]))
            }),
            case(R::ShiftCombine, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let s = p.r(Op::RotL, &[p.x, a]);
                Some(p.r(Op::RotR, &[s, b]))
            }),
            case(R::ShiftOutOfRange, 1, |p| {
                let k = p.k1();
                let a = p.r(Op::Shl, &[p.x, k]);
                let b = p.r(Op::LShr, &[p.y, k]);
                let c = p.r(Op::AShr, &[p.x, k]);
                Some(p.r(Op::Xor, &[a, b, c]))
            }),
            case(R::RotateNormalize, 1, |p| {
                let k = p.k1();
                Some(p.r(Op::RotL, &[p.x, k]))
            }),
            case(R::RotateNormalize, 1, |p| {
                let k = p.k1();
                Some(p.r(Op::RotR, &[p.x, k]))
            }),
            case(R::DivisionByConstant, 0, |p| {
                let zero = p.k(0);
                let a = p.r(Op::UDiv, &[p.x, zero]);
                let b = p.r(Op::URem, &[p.y, zero]);
                let c = p.r(Op::SRem, &[p.x, zero]);
                Some(p.r(Op::Add, &[a, b, c]))
            }),
            case(R::DivisionByConstant, 0, |p| {
                let one = p.k(1);
                let all = p.k(p.m());
                let a = p.r(Op::URem, &[p.x, one]);
                let b = p.r(Op::SDiv, &[p.y, all]);
                let c = p.r(Op::SRem, &[p.x, all]);
                let d = p.r(Op::SRem, &[p.y, one]);
                Some(p.r(Op::Xor, &[a, b, c, d]))
            }),
            case(R::DivisionByPowerOfTwo, 1, |p| {
                let k = p.k1();
                let a = p.r(Op::UDiv, &[p.x, k]);
                let b = p.r(Op::URem, &[p.y, k]);
                Some(p.r(Op::Xor, &[a, b]))
            }),
            case(R::ExtractPushdown, 0, |p| {
                (p.w >= 2).then(|| {
                    let s = p.r(Op::Add, &[p.x, p.y]);
                    p.r(Op::Extract { hi: p.w - 2, lo: 0 }, &[s])
                })
            }),
            case(R::ExtractPushdown, 1, |p| {
                (p.w >= 2).then(|| {
                    let k = p.k1();
                    let s = p.r(Op::Mul, &[p.x, p.y, k]);
                    let n = p.r(Op::Neg, &[s]);
                    p.r(
                        Op::Extract {
                            hi: p.w / 2 - 1 + p.w % 2,
                            lo: 0,
                        },
                        &[n],
                    )
                })
            }),
            case(R::ExtractPushdown, 1, |p| {
                (p.w >= 2).then(|| {
                    let k = p.k1();
                    let a = p.r(Op::And, &[p.x, k]);
                    let n = p.r(Op::Not, &[p.y]);
                    let o = p.r(Op::Or, &[a, n]);
                    let x = p.r(Op::Xor, &[o, p.x]);
                    p.r(Op::Extract { hi: p.w - 1, lo: 1 }, &[x])
                })
            }),
            case(R::ExtractPushdown, 1, |p| {
                (p.w >= 2).then(|| {
                    let k = p.k1();
                    let i = p.r(Op::Ite, &[p.b, p.x, k]);
                    p.r(Op::Extract { hi: p.w - 1, lo: 1 }, &[i])
                })
            }),
            case(R::ExtractOfExtract, 0, |p| {
                (p.w >= 3).then(|| {
                    let e = p.r(Op::Extract { hi: p.w - 1, lo: 1 }, &[p.x]);
                    p.r(Op::Extract { hi: p.w - 3, lo: 0 }, &[e])
                })
            }),
            case(R::ExtractOfConcat, 0, |p| {
                let w = p.w;
                let c = p.r(Op::Concat, &[p.x, p.y]);
                let low = p.r(Op::Extract { hi: w - 1, lo: 0 }, &[c]);
                let high = p.r(
                    Op::Extract {
                        hi: 2 * w - 1,
                        lo: w,
                    },
                    &[c],
                );
                let span = p.r(Op::Extract { hi: w, lo: w - 1 }, &[c]);
                let low = p.r(Op::ZeroExt { width: w + 1 }, &[low]);
                let high = p.r(Op::ZeroExt { width: w + 1 }, &[high]);
                let span = p.r(Op::ZeroExt { width: w + 1 }, &[span]);
                Some(p.r(Op::Xor, &[low, high, span]))
            }),
            case(R::ExtractOfExtend, 0, |p| {
                let w = p.w;
                let z = p.r(Op::ZeroExt { width: w + 4 }, &[p.x]);
                let s = p.r(Op::SignExt { width: w + 4 }, &[p.y]);
                let mut parts = Vec::new();
                for (hi, lo) in [(w - 1, 0), (w + 3, w), (w + 1, w - 1), (w + 2, 0)] {
                    let a = p.r(Op::Extract { hi, lo }, &[z]);
                    let b = p.r(Op::Extract { hi, lo }, &[s]);
                    let x = p.r(Op::Xor, &[a, b]);
                    parts.push(p.r(Op::ZeroExt { width: w + 4 }, &[x]));
                }
                Some(p.r(Op::Add, &parts))
            }),
            case(R::ConcatMerge, 0, |p| {
                (p.w >= 2).then(|| {
                    let split = p.w / 2;
                    let high = p.r(
                        Op::Extract {
                            hi: p.w - 1,
                            lo: split,
                        },
                        &[p.x],
                    );
                    let low = p.r(
                        Op::Extract {
                            hi: split - 1,
                            lo: 0,
                        },
                        &[p.x],
                    );
                    p.r(Op::Concat, &[high, low])
                })
            }),
            case(R::ConcatMerge, 0, |p| {
                (p.w >= 2).then(|| {
                    let high = p.r(Op::Extract { hi: p.w - 1, lo: 1 }, &[p.x]);
                    let low = p.r(Op::Extract { hi: 0, lo: 0 }, &[p.x]);
                    let tail = p.r(Op::Concat, &[low, p.y]);
                    p.r(Op::Concat, &[high, tail])
                })
            }),
            case(R::ConcatAssociate, 0, |p| {
                let inner = p.r(Op::Concat, &[p.x, p.y]);
                Some(p.r(Op::Concat, &[inner, p.x]))
            }),
            // Two-constant patterns use one variable, so every constant pair
            // times every assignment stays at 2^24 evaluations at width 8.
            case(R::ConcatAssociate, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let inner = p.r(Op::Concat, &[a, b]);
                let c = p.r(Op::Concat, &[p.x, inner]);
                Some(p.r(Op::Concat, &[c, p.x]))
            }),
            case(R::ConcatToExtend, 0, |p| {
                let zero = p.kw(3, 0);
                Some(p.r(Op::Concat, &[zero, p.x]))
            }),
            case(R::ExtendOfExtend, 0, |p| {
                let w = p.w;
                let a = p.r(Op::ZeroExt { width: w + 1 }, &[p.x]);
                let a = p.r(Op::ZeroExt { width: w + 3 }, &[a]);
                let b = p.r(Op::SignExt { width: w + 1 }, &[p.y]);
                let b = p.r(Op::SignExt { width: w + 3 }, &[b]);
                let c = p.r(Op::ZeroExt { width: w + 1 }, &[p.y]);
                let c = p.r(Op::SignExt { width: w + 3 }, &[c]);
                Some(p.r(Op::Xor, &[a, b, c]))
            }),
            case(R::EqOffset, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let s = p.r(Op::Add, &[p.x, a]);
                Some(p.r(Op::Eq, &[s, b]))
            }),
            case(R::EqOffset, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let square = p.r(Op::Mul, &[p.x, p.x]);
                let s = p.r(Op::Add, &[p.x, square, a]);
                Some(p.r(Op::Eq, &[b, s]))
            }),
            case(R::EqInvert, 1, |p| {
                let k = p.k1();
                let n = p.r(Op::Neg, &[p.x]);
                let e = p.r(Op::Eq, &[n, k]);
                let m = p.r(Op::Not, &[p.y]);
                let f = p.r(Op::Eq, &[m, k]);
                Some(p.r(Op::BoolXor, &[e, f]))
            }),
            case(R::EqInvert, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let x = p.r(Op::Xor, &[p.x, a]);
                Some(p.r(Op::Eq, &[x, b]))
            }),
            case(R::EqInvert, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let m = p.r(Op::Mul, &[p.x, a]);
                Some(p.r(Op::Eq, &[m, b]))
            }),
            case(R::EqIteConstant, 2, |p| {
                let (a, b) = (p.k1(), p.k2());
                let i = p.r(Op::Ite, &[p.b, a, b]);
                let k3 = p.k(p.k1 ^ p.k2 ^ 1);
                let e1 = p.r(Op::Eq, &[i, a]);
                let e2 = p.r(Op::Eq, &[i, b]);
                let e3 = p.r(Op::Eq, &[i, k3]);
                let x = p.r(Op::BoolXor, &[e1, e2]);
                Some(p.r(Op::BoolOr, &[x, e3]))
            }),
            case(R::EqExtend, 1, |p| {
                let w = p.w;
                let z = p.r(Op::ZeroExt { width: w + 2 }, &[p.x]);
                let s = p.r(Op::SignExt { width: w + 2 }, &[p.y]);
                let low = p.kw(w + 2, p.k1);
                let high = p.kw(w + 2, p.k1 | (1 << w));
                let signed = p.kw(w + 2, (sign_extend(p.k1, w) as u128) & mask(w + 2));
                let e1 = p.r(Op::Eq, &[z, low]);
                let e2 = p.r(Op::Eq, &[z, high]);
                let e3 = p.r(Op::Eq, &[s, signed]);
                let e4 = p.r(Op::Eq, &[s, high]);
                let a = p.r(Op::BoolXor, &[e1, e2]);
                let b = p.r(Op::BoolXor, &[e3, e4]);
                Some(p.r(Op::BoolAnd, &[a, b]))
            }),
            case(R::EqBool, 0, |p| {
                let (lt, t) = (p.lt(), p.t());
                Some(p.r(Op::Eq, &[lt, t]))
            }),
            case(R::EqBool, 0, |p| {
                let f = p.f();
                Some(p.r(Op::Eq, &[f, p.b]))
            }),
            case(R::Reflexive, 0, |p| {
                let e = p.r(Op::Eq, &[p.x, p.x]);
                let a = p.r(Op::Ult, &[p.x, p.x]);
                let b = p.r(Op::Ule, &[p.y, p.y]);
                let c = p.r(Op::Slt, &[p.x, p.x]);
                let d = p.r(Op::Sle, &[p.y, p.y]);
                Some(p.r(Op::BoolXor, &[e, a, b, c, d]))
            }),
            case(R::NegatedComparison, 0, |p| {
                let mut parts = Vec::new();
                for op in [Op::Ult, Op::Ule, Op::Slt, Op::Sle] {
                    let c = p.r(op, &[p.x, p.y]);
                    parts.push(p.r(Op::BoolNot, &[c]));
                }
                Some(p.r(Op::BoolXor, &parts))
            }),
            case(R::ComparisonBound, 1, |p| {
                let k = p.k1();
                let mut parts = Vec::new();
                for op in [Op::Ult, Op::Ule, Op::Slt, Op::Sle] {
                    parts.push(p.r(op, &[p.x, k]));
                    parts.push(p.r(op, &[k, p.y]));
                }
                let first = p.r(Op::BoolXor, &parts[..4]);
                let second = p.r(Op::BoolAnd, &parts[4..]);
                Some(p.r(Op::BoolOr, &[first, second]))
            }),
            case(R::ComparisonBound, 0, |p| {
                let (min, max) = (p.min(), p.min() - 1);
                let (one, all) = (p.k(1), p.k(p.m()));
                let (kmin, kmax, k_after) = (p.k(min), p.k(max), p.k(min + 1));
                let a = p.r(Op::Ult, &[p.x, one]);
                let b = p.r(Op::Ule, &[all, p.y]);
                let c = p.r(Op::Slt, &[p.x, k_after]);
                let d = p.r(Op::Sle, &[p.y, kmin]);
                let e = p.r(Op::Sle, &[kmax, p.x]);
                Some(p.r(Op::BoolXor, &[a, b, c, d, e]))
            }),
            case(R::IteConstantCondition, 0, |p| {
                let (t, f) = (p.t(), p.f());
                let a = p.r(Op::Ite, &[t, p.x, p.y]);
                let b = p.r(Op::Ite, &[f, p.x, p.y]);
                Some(p.r(Op::Add, &[a, b]))
            }),
            case(R::IteSameBranches, 0, |p| {
                Some(p.r(Op::Ite, &[p.b, p.x, p.x]))
            }),
            case(R::IteNegatedCondition, 0, |p| {
                let n = p.r(Op::BoolNot, &[p.b]);
                Some(p.r(Op::Ite, &[n, p.x, p.y]))
            }),
            case(R::IteNested, 1, |p| {
                let k = p.k1();
                let inner = p.r(Op::Ite, &[p.b, p.x, p.y]);
                let a = p.r(Op::Ite, &[p.b, inner, k]);
                let b = p.r(Op::Ite, &[p.b, k, inner]);
                Some(p.r(Op::Xor, &[a, b]))
            }),
            case(R::IteBoolean, 0, |p| {
                let (t, f, lt) = (p.t(), p.f(), p.lt());
                let a = p.r(Op::Ite, &[p.b, t, f]);
                let b = p.r(Op::Ite, &[p.b, f, t]);
                let c = p.r(Op::Ite, &[p.b, t, lt]);
                let d = p.r(Op::Ite, &[p.b, lt, f]);
                let ab = p.r(Op::BoolXor, &[a, b]);
                let cd = p.r(Op::BoolXor, &[c, d]);
                Some(p.r(Op::BoolAnd, &[ab, cd]))
            }),
            case(R::BoolXorNot, 0, |p| {
                let (n, lt) = (p.r(Op::BoolNot, &[p.b]), p.lt());
                Some(p.r(Op::BoolXor, &[n, lt]))
            }),
        ]
    }

    /// Most operand bits an `apply_bits` lookup table covers (2^18 entries).
    const TABLE_BITS: u32 = 18;
    /// Assignments evaluated together, one column per DAG node.
    const LANES: usize = 4_096;
    /// A worker starts a fresh pool past this many nodes.
    const WORKER_POOL_NODES: usize = 200_000;

    /// Operations whose n-ary form in `apply_bits` is the left fold of the
    /// binary form.
    fn folds(op: Op) -> bool {
        matches!(
            op,
            Op::Add | Op::Mul | Op::And | Op::Or | Op::Xor | Op::BoolAnd | Op::BoolOr | Op::BoolXor
        )
    }

    type TableKey = (Op, [u8; 3], usize);
    type LocalTables = HashMap<TableKey, Arc<Vec<u64>>>;

    /// `apply_bits` evaluated once for every operand value of one operation at
    /// fixed operand widths, so exhaustive checks index a table instead of
    /// calling the semantics per assignment. Operand 0 takes the highest bits
    /// of the index. Shared by the worker threads.
    #[derive(Default)]
    struct Tables(Mutex<LocalTables>);

    impl Tables {
        fn get(&self, local: &mut LocalTables, op: Op, widths: &[u8]) -> Arc<Vec<u64>> {
            let mut packed = [0u8; 3];
            packed[..widths.len()].copy_from_slice(widths);
            let key = (op, packed, widths.len());
            if let Some(table) = local.get(&key) {
                return Arc::clone(table);
            }
            let cached = self.0.lock().unwrap().get(&key).cloned();
            let table = cached.unwrap_or_else(|| {
                let built = Arc::new(tabulate(op, widths));
                Arc::clone(self.0.lock().unwrap().entry(key).or_insert(built))
            });
            local.insert(key, Arc::clone(&table));
            table
        }
    }

    fn tabulate(op: Op, widths: &[u8]) -> Vec<u64> {
        let total: u32 = widths.iter().map(|&width| u32::from(width)).sum();
        let w0 = widths.first().copied().unwrap_or(1);
        let w1 = widths.get(1).copied().unwrap_or(1);
        let mut operands = vec![0u128; widths.len()];
        (0..1u64 << total)
            .map(|index| {
                let mut rest = index;
                for (slot, &width) in widths.iter().enumerate().rev() {
                    operands[slot] = u128::from(rest) & mask(width);
                    rest >>= width;
                }
                let bits = apply_bits(op, w0, w1, &operands).expect("an interpreted operation");
                u64::try_from(bits).expect("exhaustive patterns stay within 64 bits")
            })
            .collect()
    }

    /// How one DAG node is computed for a block of assignments.
    enum Step {
        Fill(u64),
        Var {
            shift: u32,
            mask: u64,
        },
        Table {
            table: Arc<Vec<u64>>,
            operands: Vec<(usize, u32)>,
        },
        Fold {
            table: Arc<Vec<u64>>,
            width: u32,
            operands: Vec<usize>,
        },
        Direct {
            op: Op,
            w0: u8,
            w1: u8,
            operands: Vec<usize>,
        },
    }

    /// The DAG under a raw term and its rewrite, in post-order, evaluated
    /// column by column for every assignment of its variables. The
    /// assignment index holds each variable's bits, first variable lowest.
    struct Columns {
        steps: Vec<Step>,
        roots: [usize; 2],
        /// Each variable with its shift and width in the assignment index.
        vars: Vec<(VarId, u32, u8)>,
        bits: u32,
    }

    impl Columns {
        fn compile(
            pool: &TermPool,
            roots: [TermId; 2],
            tables: &Tables,
            local: &mut LocalTables,
        ) -> Self {
            let mut slots: HashMap<TermId, usize> = HashMap::new();
            let mut order = Vec::new();
            let mut stack = vec![(roots[1], false), (roots[0], false)];
            while let Some((term, expanded)) = stack.pop() {
                if slots.contains_key(&term) {
                    continue;
                }
                let args = pool.args(term);
                if !expanded && !args.is_empty() {
                    stack.push((term, true));
                    for &arg in args.iter().rev() {
                        if !slots.contains_key(&arg) {
                            stack.push((arg, false));
                        }
                    }
                    continue;
                }
                slots.insert(term, order.len());
                order.push(term);
            }
            let mut bits = 0u32;
            let mut vars = Vec::new();
            let mut steps = Vec::with_capacity(order.len());
            for &term in &order {
                let op = pool.op(term);
                let width = u32::from(pool.sort(term).bits());
                let args = pool.args(term);
                let widths: Vec<u8> = args.iter().map(|&arg| pool.sort(arg).bits()).collect();
                let total: u32 = widths.iter().map(|&w| u32::from(w)).sum();
                let step = match op {
                    Op::BvConst { .. } | Op::BoolConst(_) => {
                        Step::Fill(u64::try_from(pool.const_bits(term)).unwrap())
                    }
                    Op::Var(var) => {
                        let step = Step::Var {
                            shift: bits,
                            mask: (1u64 << width) - 1,
                        };
                        vars.push((var, bits, pool.sort(term).bits()));
                        bits += width;
                        step
                    }
                    Op::Apply(_) => panic!("exhaustive patterns have no uninterpreted functions"),
                    _ if args.len() <= 3 && total <= TABLE_BITS => {
                        let mut shift = total;
                        let operands = args
                            .iter()
                            .zip(&widths)
                            .map(|(arg, &w)| {
                                shift -= u32::from(w);
                                (slots[arg], shift)
                            })
                            .collect();
                        Step::Table {
                            table: tables.get(local, op, &widths),
                            operands,
                        }
                    }
                    _ if folds(op) && 2 * u32::from(widths[0]) <= TABLE_BITS => Step::Fold {
                        table: tables.get(local, op, &widths[..2]),
                        width: u32::from(widths[0]),
                        operands: args.iter().map(|arg| slots[arg]).collect(),
                    },
                    _ => Step::Direct {
                        op,
                        w0: widths[0],
                        w1: widths.get(1).copied().unwrap_or(1),
                        operands: args.iter().map(|arg| slots[arg]).collect(),
                    },
                };
                steps.push(step);
            }
            Self {
                steps,
                roots: [slots[&roots[0]], slots[&roots[1]]],
                vars,
                bits,
            }
        }

        /// The number of assignments when both roots agree on all of them,
        /// or the first assignment on which they differ.
        fn check_all(&self) -> Result<u64, u64> {
            let total = 1u64 << self.bits;
            let lanes = (total as usize).min(LANES);
            let mut values = vec![0u64; self.steps.len() * lanes];
            let mut base = 0u64;
            while base < total {
                self.run_block(base, lanes, &mut values);
                let first = &values[self.roots[0] * lanes..][..lanes];
                let second = &values[self.roots[1] * lanes..][..lanes];
                if first != second {
                    let lane = first.iter().zip(second).position(|(a, b)| a != b);
                    return Err(base + lane.unwrap_or(0) as u64);
                }
                base += lanes as u64;
            }
            Ok(total)
        }

        /// Fills the columns for assignments `base..base + lanes`. The inner
        /// loops are `while` loops because debug builds do not inline
        /// iterator adapters, and this runs some 10^9 times per test.
        fn run_block(&self, base: u64, lanes: usize, values: &mut [u64]) {
            for (index, step) in self.steps.iter().enumerate() {
                let (done, rest) = values.split_at_mut(index * lanes);
                let out = &mut rest[..lanes];
                let column = |slot: usize| &done[slot * lanes..(slot + 1) * lanes];
                let mut lane = 0;
                match step {
                    Step::Fill(value) => out.fill(*value),
                    Step::Var { shift, mask } => {
                        while lane < lanes {
                            out[lane] = ((base + lane as u64) >> shift) & mask;
                            lane += 1;
                        }
                    }
                    Step::Table { table, operands } => {
                        let table: &[u64] = table;
                        match *operands.as_slice() {
                            [(a, sa)] => {
                                let a = column(a);
                                while lane < lanes {
                                    out[lane] = table[(a[lane] << sa) as usize];
                                    lane += 1;
                                }
                            }
                            [(a, sa), (b, sb)] => {
                                let (a, b) = (column(a), column(b));
                                while lane < lanes {
                                    out[lane] = table[((a[lane] << sa) | (b[lane] << sb)) as usize];
                                    lane += 1;
                                }
                            }
                            _ => {
                                while lane < lanes {
                                    let index = operands.iter().fold(0, |acc, &(slot, shift)| {
                                        acc | (column(slot)[lane] << shift)
                                    });
                                    out[lane] = table[index as usize];
                                    lane += 1;
                                }
                            }
                        }
                    }
                    Step::Fold {
                        table,
                        width,
                        operands,
                    } => {
                        let table: &[u64] = table;
                        out.copy_from_slice(column(operands[0]));
                        for &slot in &operands[1..] {
                            let next = column(slot);
                            lane = 0;
                            while lane < lanes {
                                out[lane] = table[((out[lane] << width) | next[lane]) as usize];
                                lane += 1;
                            }
                        }
                    }
                    Step::Direct {
                        op,
                        w0,
                        w1,
                        operands,
                    } => {
                        let mut args = vec![0u128; operands.len()];
                        for (lane, value) in out.iter_mut().enumerate() {
                            for (arg, &slot) in args.iter_mut().zip(operands) {
                                *arg = u128::from(column(slot)[lane]);
                            }
                            let bits = apply_bits(*op, *w0, *w1, &args).unwrap();
                            *value = u64::try_from(bits).unwrap();
                        }
                    }
                }
            }
        }
    }

    /// The variables every exhaustive instance draws from, at each width.
    struct Workspace {
        pool: TermPool,
        x: [TermId; 9],
        y: [TermId; 9],
        b: TermId,
    }

    impl Workspace {
        fn new() -> Self {
            let mut pool = TermPool::with_max_nodes(HARD_LIMIT);
            let b = pool.var(Sort::Bool, VarOrigin::Input { label: 2 }).unwrap();
            let mut x = [b; 9];
            let mut y = [b; 9];
            for width in 1..=8u8 {
                x[usize::from(width)] = pool
                    .var(Sort::Bv(width), VarOrigin::Input { label: 0 })
                    .unwrap();
                y[usize::from(width)] = pool
                    .var(Sort::Bv(width), VarOrigin::Input { label: 1 })
                    .unwrap();
            }
            Self { pool, x, y, b }
        }
    }

    /// What one worker checked.
    struct Tally {
        instances: u64,
        assignments: u64,
        fired: Vec<bool>,
        /// Constant tuples built per case and width.
        built: Vec<[u64; 9]>,
    }

    /// Checks the cases in `items` (`(width, case, k1)`; a two-constant case
    /// also runs every `k2`): every rewrite reaches a fixpoint, does not grow
    /// the measure, and agrees with the raw term on every assignment.
    fn check_items(
        cases: &[(RewriteRule, u8, Build)],
        items: &[(u8, usize, u128)],
        next: &AtomicUsize,
        stop: &AtomicBool,
        tables: &Tables,
    ) -> Result<Tally, String> {
        let budget = RewriteBudget::default();
        let mut local = LocalTables::new();
        let mut tally = Tally {
            instances: 0,
            assignments: 0,
            fired: vec![false; cases.len()],
            built: vec![[0; 9]; cases.len()],
        };
        let mut space = Workspace::new();
        while !stop.load(AtomicOrdering::Relaxed) {
            let index = next.fetch_add(1, AtomicOrdering::Relaxed);
            let Some(&(width, case, k1)) = items.get(index) else {
                break;
            };
            let (rule, constants, build) = cases[case];
            let seconds = if constants == 2 { 1u128 << width } else { 1 };
            for k2 in 0..seconds {
                if space.pool.len() > WORKER_POOL_NODES {
                    space = Workspace::new();
                }
                let w = usize::from(width);
                let mut instance = P {
                    pool: &mut space.pool,
                    w: width,
                    x: space.x[w],
                    y: space.y[w],
                    b: space.b,
                    k1,
                    k2,
                };
                let Some(raw) = build(&mut instance) else {
                    continue;
                };
                tally.built[case][w] += 1;
                let pool = &mut space.pool;
                let fail = |problem: String| {
                    stop.store(true, AtomicOrdering::Relaxed);
                    format!("{rule:?} (case {case}) width {width} k1 {k1:#x} k2 {k2:#x}: {problem}")
                };
                let simplified = pool
                    .simplify(raw, &budget)
                    .map_err(|error| fail(error.to_string()))?;
                if !simplified.fixpoint {
                    return Err(fail("no fixpoint".to_owned()));
                }
                if pool.measure(simplified.term) > pool.measure(raw) {
                    return Err(fail("the measure grew".to_owned()));
                }
                if simplified.rules.contains(&rule) {
                    tally.fired[case] = true;
                }
                let columns = Columns::compile(pool, [raw, simplified.term], tables, &mut local);
                if columns.bits > 17 {
                    return Err(fail(format!("{} variable bits", columns.bits)));
                }
                match columns.check_all() {
                    Ok(count) => tally.assignments += count,
                    Err(assignment) => {
                        let dag = crate::sym::dag::export(pool, &[raw, simplified.term]).unwrap();
                        return Err(fail(format!(
                            "assignment {assignment:#x}: the rewrite changed a value\n{}",
                            crate::sym::dag::to_json(&dag).unwrap()
                        )));
                    }
                }
                tally.instances += 1;
            }
        }
        Ok(tally)
    }

    /// Checks every case that takes `constants` constants at widths 1 to 8,
    /// with every value of each constant and every assignment of the
    /// variables, spread over the available threads.
    fn check_cases_exhaustively(constants: u8) {
        let cases = cases();
        let selected: Vec<usize> = (0..cases.len())
            .filter(|&case| cases[case].1 == constants)
            .collect();
        assert!(!selected.is_empty());
        let mut items = Vec::new();
        for width in (1..=8u8).rev() {
            let firsts = if constants == 0 { 1 } else { 1u128 << width };
            for &case in &selected {
                items.extend((0..firsts).map(|k1| (width, case, k1)));
            }
        }
        let tables = Tables::default();
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let threads = std::thread::available_parallelism()
            .map_or(1, |count| count.get())
            .clamp(1, 16);
        let results: Vec<Result<Tally, String>> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..threads)
                .map(|_| scope.spawn(|| check_items(&cases, &items, &next, &stop, &tables)))
                .collect();
            workers
                .into_iter()
                .map(|worker| {
                    worker
                        .join()
                        .unwrap_or_else(|_| Err("a worker panicked".to_owned()))
                })
                .collect()
        });
        let mut instances = 0u64;
        let mut assignments = 0u64;
        let mut fired = vec![false; cases.len()];
        let mut built = vec![[0u64; 9]; cases.len()];
        for result in results {
            let tally = result.unwrap_or_else(|message| panic!("{message}"));
            instances += tally.instances;
            assignments += tally.assignments;
            for (total, seen) in fired.iter_mut().zip(&tally.fired) {
                *total |= *seen;
            }
            for (total, counts) in built.iter_mut().zip(&tally.built) {
                for (sum, count) in total.iter_mut().zip(counts) {
                    *sum += *count;
                }
            }
        }
        for &case in &selected {
            let rule = cases[case].0;
            assert!(fired[case], "case {case} never fired {rule:?}");
            // The only width guards in `cases` are `w >= 2` and `w >= 3`, so a
            // case builds nothing below its first width, at most 3, and every
            // constant tuple from there to width 8.
            let first = (1..=8u32).find(|&width| built[case][width as usize] > 0);
            let first = first.filter(|&width| width <= 3).unwrap_or_else(|| {
                panic!("case {case} ({rule:?}) builds nothing at widths 1 to 3: {first:?}")
            });
            for width in 1..=8u32 {
                let every = 1u64 << (width * u32::from(constants));
                let expected = if width < first { 0 } else { every };
                let count = built[case][width as usize];
                assert_eq!(
                    count, expected,
                    "case {case} ({rule:?}) width {width}: {count} of {every} constant values"
                );
            }
        }
        println!(
            "exhaustive check, {constants} constants: {} cases, {instances} instances, {assignments} assignments, {threads} threads",
            selected.len()
        );
    }

    #[test]
    fn every_rule_has_an_exhaustive_case() {
        let cases = cases();
        for rule in RewriteRule::ALL {
            assert!(
                cases.iter().any(|(case_rule, _, _)| *case_rule == rule),
                "{rule:?} has no exhaustive case"
            );
        }
        // The column evaluator against the plain evaluator, on a term that
        // uses tables, folds, and direct evaluation.
        let mut space = Workspace::new();
        let (x, y, b) = (space.x[8], space.y[8], space.b);
        let pool = &mut space.pool;
        let wide_x = pool.build_raw(Op::ZeroExt { width: 12 }, &[x]).unwrap();
        let wide_y = pool.build_raw(Op::SignExt { width: 12 }, &[y]).unwrap();
        let product = pool.build_raw(Op::Mul, &[wide_x, wide_y, wide_x]).unwrap();
        let key = pool.bv_const(8, 0x5a).unwrap();
        let sum = pool.build_raw(Op::Add, &[x, y, key, x, y]).unwrap();
        let low = pool
            .build_raw(Op::Extract { hi: 7, lo: 0 }, &[product])
            .unwrap();
        let picked = pool.build_raw(Op::Ite, &[b, sum, low]).unwrap();
        let other = pool.build_raw(Op::Xor, &[picked, y]).unwrap();
        let tables = Tables::default();
        let mut local = LocalTables::new();
        let columns = Columns::compile(pool, [picked, other], &tables, &mut local);
        assert_eq!(columns.bits, 17);
        let kinds = |wanted: fn(&Step) -> bool| columns.steps.iter().filter(|s| wanted(s)).count();
        assert!(kinds(|step| matches!(step, Step::Fill(_))) > 0);
        assert!(
            kinds(|step| matches!(step, Step::Table { operands, .. } if operands.len() == 3)) > 0
        );
        assert!(kinds(|step| matches!(step, Step::Fold { .. })) > 0);
        assert!(kinds(|step| matches!(step, Step::Direct { .. })) > 0);
        let program = Program::compile(pool, &[picked, other]).unwrap();
        let mut values = vec![0u64; columns.steps.len() * LANES];
        let mut reference = Vec::new();
        for block in [0u64, 7 * LANES as u64, (1 << 17) - LANES as u64] {
            columns.run_block(block, LANES, &mut values);
            for lane in (0..LANES).step_by(61) {
                let index = block + lane as u64;
                let mut env = Assignment::new();
                for &(var, shift, width) in &columns.vars {
                    env.set(var, u128::from(index >> shift) & mask(width));
                }
                program.run_into(&env, &mut reference).unwrap();
                for (root, &slot) in columns.roots.iter().enumerate() {
                    assert_eq!(
                        Some(u128::from(values[slot * LANES + lane])),
                        program.root_bits(&reference, root),
                        "assignment {index:#x} root {root}"
                    );
                }
            }
        }
        assert!(
            columns.check_all().is_err(),
            "the two roots differ somewhere"
        );
    }

    #[test]
    fn rules_without_constants_are_exhaustively_correct_at_widths_1_to_8() {
        check_cases_exhaustively(0);
    }

    #[test]
    fn rules_with_one_constant_are_exhaustively_correct_at_widths_1_to_8() {
        check_cases_exhaustively(1);
    }

    #[test]
    fn rules_with_two_constants_are_exhaustively_correct_at_widths_1_to_8() {
        check_cases_exhaustively(2);
    }

    #[test]
    fn commutative_terms_get_one_id_and_one_hash_across_pools() {
        let build = |pool: &mut TermPool, order: [u32; 3]| {
            let mut vars = [None; 3];
            for label in order {
                vars[label as usize] =
                    Some(pool.var(Sort::Bv(32), VarOrigin::Input { label }).unwrap());
            }
            vars.map(Option::unwrap)
        };
        let mut first = TermPool::new();
        let [x, y, z] = build(&mut first, [0, 1, 2]);
        let mut second = TermPool::new();
        let [x2, y2, z2] = build(&mut second, [2, 0, 1]);
        for op in [Op::Add, Op::Mul, Op::And, Op::Or, Op::Xor] {
            let a = first.build(op, &[x, y, z]).unwrap();
            let b = first.build(op, &[z, x, y]).unwrap();
            let inner = first.build(op, &[y, z]).unwrap();
            let c = first.build(op, &[inner, x]).unwrap();
            assert_eq!(a, b, "{op:?}");
            assert_eq!(a, c, "{op:?}");
            let d = second.build(op, &[y2, z2, x2]).unwrap();
            assert_eq!(
                crate::sym::dag::canonical_hash(&first, a).unwrap(),
                crate::sym::dag::canonical_hash(&second, d).unwrap(),
                "{op:?}"
            );
        }
        let eq1 = first.build(Op::Eq, &[x, y]).unwrap();
        let eq2 = first.build(Op::Eq, &[y, x]).unwrap();
        assert_eq!(eq1, eq2);
        let lt = first.build(Op::Ult, &[x, z]).unwrap();
        for op in [Op::BoolAnd, Op::BoolOr, Op::BoolXor] {
            let a = first.build(op, &[eq1, lt]).unwrap();
            let b = first.build(op, &[lt, eq1]).unwrap();
            assert_eq!(a, b, "{op:?}");
        }
        let three = first.bv_const(32, 3).unwrap();
        let three2 = second.bv_const(32, 3).unwrap();
        let mx = first.build(Op::Mul, &[three, y]).unwrap();
        let s1 = first.build(Op::Add, &[mx, x]).unwrap();
        let one = first.bv_const(32, 1).unwrap();
        let shifted = first.build(Op::Shl, &[y, one]).unwrap();
        let s3 = first.build(Op::Add, &[x, y, shifted]).unwrap();
        assert_eq!(s1, s3, "x + 3y built two ways");
        let my = second.build(Op::Mul, &[y2, three2]).unwrap();
        let s2 = second.build(Op::Add, &[x2, my]).unwrap();
        assert_eq!(
            crate::sym::dag::canonical_hash(&first, s1).unwrap(),
            crate::sym::dag::canonical_hash(&second, s2).unwrap()
        );
        let other = first.build(Op::Add, &[x, z]).unwrap();
        assert_ne!(
            crate::sym::dag::canonical_hash(&first, s1).unwrap(),
            crate::sym::dag::canonical_hash(&first, other).unwrap()
        );
    }

    #[test]
    fn simplify_reports_visit_budget_and_rules() {
        let mut pool = TermPool::new();
        let x = pool
            .var(Sort::Bv(16), VarOrigin::Input { label: 0 })
            .unwrap();
        let zero = pool.bv_const(16, 0).unwrap();
        let mut term = x;
        for _ in 0..10 {
            term = pool.build_raw(Op::Add, &[term, zero]).unwrap();
        }
        let tight = RewriteBudget {
            max_visits: 3,
            max_rounds: 8,
        };
        assert_eq!(
            pool.simplify(term, &tight),
            Err(TermError::Budget {
                resource: BudgetResource::Visits,
                limit: 3
            })
        );
        let simplified = pool.simplify(term, &RewriteBudget::default()).unwrap();
        assert_eq!(simplified.term, x);
        assert!(simplified.fixpoint);
        assert!(simplified.rules.contains(&RewriteRule::IdentityElement));
        let again = pool
            .simplify(simplified.term, &RewriteBudget::default())
            .unwrap();
        assert_eq!(again.term, x);
        assert!(again.rules.is_empty());
        let built = pool.build(Op::Add, &[x, zero]).unwrap();
        assert_eq!(built, x);
        assert!(pool.take_rules().contains(RewriteRule::IdentityElement));
        assert!(pool.take_rules().is_empty());
        assert_eq!(odd_inverse(3).wrapping_mul(3), 1);
        assert_eq!(pool.measure(x).size, 1);
    }

    fn bv32_vars(pool: &mut TermPool, count: u32) -> Vec<TermId> {
        (0..count)
            .map(|label| pool.var(Sort::Bv(32), VarOrigin::Input { label }).unwrap())
            .collect()
    }

    /// The review's input: `count` raw products of `MAX_ARGS` factors that
    /// share a prefix of `MAX_ARGS - 1` factors.
    fn shared_prefix_products(pool: &mut TermPool, count: usize) -> Vec<TermId> {
        use crate::sym::term::MAX_ARGS;
        let vars = bv32_vars(pool, (MAX_ARGS - 1 + count) as u32);
        (0..count)
            .map(|index| {
                let mut factors = vars[..MAX_ARGS - 1].to_vec();
                factors.push(vars[MAX_ARGS - 1 + index]);
                pool.build_raw(Op::Mul, &factors).unwrap()
            })
            .collect()
    }

    /// Values of every root under a few seeded assignments.
    fn sample_values(pool: &TermPool, roots: &[TermId], seeds: u64) -> Vec<Vec<Option<u128>>> {
        let program = Program::compile(pool, roots).unwrap();
        let mut values = Vec::new();
        (0..seeds)
            .map(|seed| {
                let mut rng = SplitMix64::new(0x5EED ^ seed);
                let mut env = Assignment::new();
                for &(var, sort) in program.variables() {
                    env.set(var, rng.next_u128() & mask(sort.bits()));
                }
                program.run_into(&env, &mut values).unwrap();
                (0..roots.len())
                    .map(|root| program.root_bits(&values, root))
                    .collect()
            })
            .collect()
    }

    fn assert_same_values(pool: &TermPool, roots: &[TermId]) {
        for row in sample_values(pool, roots, 3) {
            assert!(row.iter().all(|value| *value == row[0]), "{row:?}");
        }
    }

    #[test]
    fn a_sum_of_max_args_wide_products_rewrites_in_linear_time() {
        use crate::sym::term::MAX_ARGS;
        use std::time::{Duration, Instant};
        let mut pool = TermPool::with_max_nodes(HARD_LIMIT);
        let products = shared_prefix_products(&mut pool, MAX_ARGS);
        let raw = pool.build_raw(Op::Add, &products).unwrap();

        // A product of MAX_ARGS operands is charged MAX_ARGS / MAX_NARY = 16
        // visits, so one pass over the sum needs 16 * 1025 > 10,000.
        let tight = RewriteBudget {
            max_visits: 10_000,
            max_rounds: 8,
        };
        assert_eq!(
            pool.simplify(raw, &tight),
            Err(TermError::Budget {
                resource: BudgetResource::Visits,
                limit: 10_000
            })
        );

        // Before the fix, collecting like terms compared 1024-factor lists
        // pairwise: about 0.2 s per sum in a release build.
        let start = Instant::now();
        let built = pool.build(Op::Add, &products).unwrap();
        let mut reversed = products.clone();
        reversed.reverse();
        let again = pool.build(Op::Add, &reversed).unwrap();
        let build_time = start.elapsed();
        assert_eq!(again, built, "operand order does not matter");
        assert!(
            build_time < Duration::from_secs(2),
            "two canonical sums of {MAX_ARGS} wide products took {build_time:?}"
        );

        let start = Instant::now();
        let simplified = pool.simplify(raw, &RewriteBudget::default()).unwrap();
        let simplify_time = start.elapsed();
        assert!(simplified.fixpoint);
        assert!(simplified.visits >= 16 * 1025);
        assert!(
            simplify_time < Duration::from_secs(60),
            "simplify took {simplify_time:?}"
        );
        assert_same_values(&pool, &[raw, built, simplified.term]);
        println!("wide sum: two builds {build_time:?}, simplify {simplify_time:?}");
    }

    #[test]
    fn wide_operands_do_not_amplify_rewrites_of_the_nodes_above_them() {
        use std::time::{Duration, Instant};
        let mut pool = TermPool::with_max_nodes(HARD_LIMIT);
        let vars = bv32_vars(&mut pool, 1_100);

        // `sum + 7 == k` for many k over one sum of 1023 products. Before the
        // fix each `==` normalized the whole sum again, quadratically.
        let mut operands: Vec<TermId> = (0..1_023)
            .map(|index| {
                let factors: Vec<TermId> =
                    (0..40).map(|f| vars[(index + f * 17) % 1_100]).collect();
                pool.build_raw(Op::Mul, &factors).unwrap()
            })
            .collect();
        operands.push(pool.bv_const(32, 7).unwrap());
        let sum = pool.build_raw(Op::Add, &operands).unwrap();
        let start = Instant::now();
        let mut comparisons = Vec::new();
        for target in 0..200u128 {
            let k = pool.bv_const(32, target).unwrap();
            comparisons.push(pool.build(Op::Eq, &[sum, k]).unwrap());
        }
        let eq_time = start.elapsed();
        assert!(
            eq_time < Duration::from_secs(2),
            "200 comparisons with one wide sum took {eq_time:?}"
        );

        // A sum next to an operand sum that flattening cannot splice (64 + 1
        // operands) used to be normalized again at every nesting level and
        // then interned unsorted, so the operand order changed the result.
        let inner = pool.build(Op::Add, &vars[..64]).unwrap();
        assert_eq!(pool.args(inner).len(), 64);
        let z = vars[1_000];
        let forward = pool.build(Op::Add, &[inner, z]).unwrap();
        let backward = pool.build(Op::Add, &[z, inner]).unwrap();
        assert_eq!(forward, backward);
        let raw_forward = pool.build_raw(Op::Add, &[inner, z]).unwrap();
        assert_same_values(&pool, &[raw_forward, forward]);

        // Complements among more than MAX_NARY conjuncts are found (the old
        // pairwise scan stopped at 64), in linear time.
        let x = vars[0];
        let mut conjuncts: Vec<TermId> = vars[1..=80]
            .iter()
            .map(|&y| pool.build(Op::Ult, &[x, y]).unwrap())
            .collect();
        let opposite = pool.build(Op::Ule, &[vars[40], x]).unwrap();
        let mut with_opposite = conjuncts.clone();
        with_opposite.push(opposite);
        let falsum = pool.bool_const(false).unwrap();
        let verum = pool.bool_const(true).unwrap();
        assert_eq!(pool.build(Op::BoolAnd, &with_opposite).unwrap(), falsum);
        assert_eq!(pool.build(Op::BoolOr, &with_opposite).unwrap(), verum);
        let negated = pool.build_raw(Op::BoolNot, &[conjuncts[70]]).unwrap();
        conjuncts.push(negated);
        assert_eq!(pool.build(Op::BoolAnd, &conjuncts).unwrap(), falsum);
        conjuncts.pop();
        let all = pool.build(Op::BoolAnd, &conjuncts).unwrap();
        assert_eq!(pool.op(all), Op::BoolAnd);
        assert_eq!(pool.args(all).len(), 80);

        // Bitwise complements and like terms past the linear-scan limit.
        let not_seven = pool.build_raw(Op::Not, &[vars[7]]).unwrap();
        let mut bits = vars[..20].to_vec();
        bits.push(not_seven);
        let zero = pool.bv_const(32, 0).unwrap();
        assert_eq!(pool.build(Op::And, &bits).unwrap(), zero);
        let three = pool.bv_const(32, 3).unwrap();
        let mut terms: Vec<TermId> = (0..16)
            .map(|i| pool.build(Op::Mul, &[vars[i], vars[i + 1]]).unwrap())
            .collect();
        terms.push(pool.build(Op::Mul, &[vars[5], three, vars[4]]).unwrap());
        terms.push(pool.build(Op::Mul, &[vars[12], vars[11]]).unwrap());
        let collected = pool.build(Op::Add, &terms).unwrap();
        assert_eq!(
            pool.args(collected).len(),
            16,
            "two pairs of like terms merged"
        );
        let mut shuffled = terms.clone();
        shuffled.rotate_left(7);
        assert_eq!(pool.build(Op::Add, &shuffled).unwrap(), collected);
        let raw_sum = pool.build_raw(Op::Add, &terms).unwrap();
        assert_same_values(&pool, &[raw_sum, collected]);
        println!("wide operands: 200 comparisons {eq_time:?}");
    }

    fn scanned_factor_lists() -> u64 {
        SCANNED_FACTOR_LISTS.with(std::cell::Cell::get)
    }

    #[test]
    fn like_terms_of_a_wide_sum_are_found_through_the_hash_index() {
        let mut pool = TermPool::with_max_nodes(HARD_LIMIT);
        // 512 raw products of 64 factors that share a 63-factor prefix. They
        // are narrow, so each one is split into its factor list, and the lists
        // differ only in their last factor: the case where a linear scan costs
        // the most. Every product appears twice, so every term is merged.
        let distinct = 512;
        let vars = bv32_vars(&mut pool, (MAX_NARY - 1 + distinct) as u32);
        let products: Vec<TermId> = (0..distinct)
            .map(|index| {
                let mut factors = vars[..MAX_NARY - 1].to_vec();
                factors.push(vars[MAX_NARY - 1 + index]);
                pool.build_raw(Op::Mul, &factors).unwrap()
            })
            .collect();
        let operands: Vec<TermId> = products
            .iter()
            .chain(products.iter().rev())
            .copied()
            .collect();
        assert_eq!(operands.len(), crate::sym::term::MAX_ARGS);

        let before = scanned_factor_lists();
        let sum = pool.build(Op::Add, &operands).unwrap();
        let scanned = scanned_factor_lists() - before;
        // With the index, only the first SCAN_LIMIT terms are ever scanned. A
        // scan that never switched would compare about 1024^2 / 4 = 262,144
        // factor lists of 64 entries each.
        let linear_bound = (SCAN_LIMIT * operands.len()) as u64;
        assert!(
            scanned <= linear_bound,
            "collecting {} like terms scanned {scanned} factor lists (bound {linear_bound})",
            operands.len()
        );

        // The hashed path merges correctly: 512 terms, each with coefficient 2.
        let two = pool.bv_const(32, 2).unwrap();
        assert_eq!(pool.op(sum), Op::Add);
        assert_eq!(pool.args(sum).len(), distinct);
        for &term in pool.args(sum) {
            assert_eq!(pool.op(term), Op::Mul);
            assert_eq!(pool.args(term).len(), MAX_NARY + 1);
            assert_eq!(pool.args(term).last(), Some(&two));
        }
        let mut shuffled = operands.clone();
        shuffled.rotate_left(300);
        assert_eq!(pool.build(Op::Add, &shuffled).unwrap(), sum);
        let raw = pool.build_raw(Op::Add, &operands).unwrap();
        assert_same_values(&pool, &[raw, sum]);
    }

    #[test]
    fn eq_offset_normalizes_a_rest_that_flattening_can_now_splice() {
        let mut pool = TermPool::with_max_nodes(HARD_LIMIT);
        let vars = bv32_vars(&mut pool, MAX_NARY as u32 + 1);
        let k = |pool: &mut TermPool, value: u128| pool.bv_const(32, value).unwrap();
        let (five, seven, twelve) = (k(&mut pool, 5), k(&mut pool, 7), k(&mut pool, 12));

        // `inner + z + 5`: splicing the 63-operand inner sum would give 65
        // operands, so it stays nested. Dropping the constant frees the slot,
        // and the canonical `inner + z` is one flat sum of 64 operands.
        let inner = pool.build(Op::Add, &vars[..MAX_NARY - 1]).unwrap();
        assert_eq!(pool.args(inner).len(), MAX_NARY - 1);
        let z = vars[MAX_NARY - 1];
        let offset_sum = pool.build(Op::Add, &[inner, z, five]).unwrap();
        assert_eq!(pool.args(offset_sum).len(), 3, "inner stays nested");
        let flat = pool.build(Op::Add, &[inner, z]).unwrap();
        assert_eq!(pool.args(flat).len(), MAX_NARY);

        let via_offset = pool.build(Op::Eq, &[offset_sum, twelve]).unwrap();
        let direct = pool.build(Op::Eq, &[flat, seven]).unwrap();
        assert_eq!(
            via_offset, direct,
            "`x + 5 == 12` and `x == 7` share one id"
        );
        let simplified = pool
            .simplify(via_offset, &RewriteBudget::default())
            .unwrap();
        assert_eq!((simplified.term, simplified.rounds), (via_offset, 1));
        let raw_sum = pool.build_raw(Op::Add, &[inner, z, five]).unwrap();
        let raw = pool.build_raw(Op::Eq, &[raw_sum, twelve]).unwrap();
        assert_same_values(&pool, &[raw, via_offset]);

        // A rest that still cannot be spliced keeps the cheap path, and that
        // path is canonical too: 64 + 1 operands would pass the cap.
        let full = pool.build(Op::Add, &vars[..MAX_NARY]).unwrap();
        let w = vars[MAX_NARY];
        let offset_sum = pool.build(Op::Add, &[full, w, five]).unwrap();
        let rest = pool.build(Op::Add, &[full, w]).unwrap();
        assert_eq!(pool.args(rest).len(), 2, "64 + 1 operands stay nested");
        assert_eq!(
            pool.build(Op::Eq, &[offset_sum, twelve]).unwrap(),
            pool.build(Op::Eq, &[rest, seven]).unwrap()
        );
    }
}
