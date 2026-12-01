//! Concrete evaluation of terms (T09 section 4.2).
//!
//! [`apply_bits`] is the one semantics table for every interpreted operation;
//! constant folding in [`super::rewrite`] calls it too, so folding and
//! evaluation cannot disagree. Semantics follow SMT-LIB `QF_BV`: division by
//! zero gives all ones (`udiv`) or the dividend (`urem`, `srem`), signed
//! division truncates toward zero, and shift counts are full-width unsigned
//! values (a count at or past the width shifts everything out). Rotate counts
//! are taken modulo the width. Adapters add x86 fault conditions and count
//! masking themselves.
//!
//! A [`Program`] is a term DAG flattened once into post-order, so many
//! assignments can be evaluated without re-walking the pool. Compilation and
//! evaluation are iterative and allocate in proportion to the DAG, never to its
//! tree size.

use super::term::{Op, Sort, TermError, TermId, TermPool, UfId, VarId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// All ones in the low `width` bits.
pub const fn mask(width: u8) -> u128 {
    if width >= 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    }
}

/// Interprets the low `width` bits of `bits` as two's complement.
pub fn sign_extend(bits: u128, width: u8) -> i128 {
    let shift = 128 - u32::from(width.clamp(1, 128));
    ((bits << shift) as i128) >> shift
}

const fn msb(bits: u128, width: u8) -> bool {
    (bits >> (width - 1)) & 1 == 1
}

fn rotate_left(bits: u128, count: u32, width: u8) -> u128 {
    if count == 0 {
        bits
    } else {
        ((bits << count) | (bits >> (u32::from(width) - count))) & mask(width)
    }
}

fn signed_div(a: u128, b: u128, width: u8) -> u128 {
    let m = mask(width);
    let (neg_a, neg_b) = (msb(a, width), msb(b, width));
    let ua = if neg_a { a.wrapping_neg() & m } else { a };
    let ub = if neg_b { b.wrapping_neg() & m } else { b };
    let quotient = ua.checked_div(ub).unwrap_or(m);
    if neg_a != neg_b {
        quotient.wrapping_neg() & m
    } else {
        quotient
    }
}

fn signed_rem(a: u128, b: u128, width: u8) -> u128 {
    let m = mask(width);
    let (neg_a, neg_b) = (msb(a, width), msb(b, width));
    let ua = if neg_a { a.wrapping_neg() & m } else { a };
    let ub = if neg_b { b.wrapping_neg() & m } else { b };
    let remainder = if ub == 0 { ua } else { ua % ub };
    if neg_a {
        remainder.wrapping_neg() & m
    } else {
        remainder
    }
}

/// Applies an interpreted operation to operand bits. `w0` and `w1` are the
/// widths of the first two operands (1 for `Bool`); `Bool` values are 0 or 1.
/// Operands must already fit their widths. Returns `None` for leaves and
/// uninterpreted functions.
pub fn apply_bits(op: Op, w0: u8, w1: u8, args: &[u128]) -> Option<u128> {
    let w0 = w0.clamp(1, 128);
    let m = mask(w0);
    let a = args.first().copied().unwrap_or(0);
    let b = args.get(1).copied().unwrap_or(0);
    Some(match op {
        Op::BvConst { .. } | Op::BoolConst(_) | Op::Var(_) | Op::Apply(_) => return None,
        Op::Not => !a & m,
        Op::Neg => a.wrapping_neg() & m,
        Op::Add => args.iter().fold(0u128, |sum, &v| sum.wrapping_add(v)) & m,
        Op::Mul => {
            args.iter()
                .fold(1u128, |product, &v| product.wrapping_mul(v))
                & m
        }
        Op::And => args.iter().fold(m, |acc, &v| acc & v),
        Op::Or => args.iter().fold(0, |acc, &v| acc | v) & m,
        Op::Xor => args.iter().fold(0, |acc, &v| acc ^ v) & m,
        Op::UDiv => a.checked_div(b).unwrap_or(m),
        Op::URem => a.checked_rem(b).unwrap_or(a),
        Op::SDiv => signed_div(a, b, w0),
        Op::SRem => signed_rem(a, b, w0),
        Op::Shl => {
            if b >= u128::from(w0) {
                0
            } else {
                (a << b) & m
            }
        }
        Op::LShr => {
            if b >= u128::from(w0) {
                0
            } else {
                a >> b
            }
        }
        Op::AShr => ((sign_extend(a, w0) >> b.min(127) as u32) as u128) & m,
        Op::RotL => rotate_left(a, (b % u128::from(w0)) as u32, w0),
        Op::RotR => {
            let count = (b % u128::from(w0)) as u32;
            rotate_left(a, (u32::from(w0) - count) % u32::from(w0), w0)
        }
        Op::Extract { hi, lo } => (a >> lo) & mask(hi.saturating_sub(lo).saturating_add(1)),
        Op::Concat => (a << w1.min(127)) | b,
        Op::ZeroExt { .. } => a,
        Op::SignExt { width } => (sign_extend(a, w0) as u128) & mask(width),
        Op::Eq => u128::from(a == b),
        Op::Ult => u128::from(a < b),
        Op::Ule => u128::from(a <= b),
        Op::Slt => u128::from(sign_extend(a, w0) < sign_extend(b, w0)),
        Op::Sle => u128::from(sign_extend(a, w0) <= sign_extend(b, w0)),
        Op::BoolAnd => u128::from(args.iter().all(|&v| v != 0)),
        Op::BoolOr => u128::from(args.iter().any(|&v| v != 0)),
        Op::BoolXor => args.iter().fold(0, |acc, &v| acc ^ (v & 1)),
        Op::BoolNot => u128::from(a == 0),
        Op::Ite => {
            if a != 0 {
                b
            } else {
                args.get(2).copied().unwrap_or(0)
            }
        }
    })
}

/// A concrete value of a term.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "sort", rename_all = "snake_case")]
pub enum Value {
    Bool {
        value: bool,
    },
    Bv {
        width: u8,
        #[serde(with = "super::hex128")]
        bits: u128,
    },
}

impl Value {
    fn from_bits(sort: Sort, bits: u128) -> Self {
        match sort {
            Sort::Bool => Self::Bool { value: bits != 0 },
            Sort::Bv(width) => Self::Bv { width, bits },
        }
    }

    /// The value as bits (`Bool` as 0 or 1).
    pub const fn bits(self) -> u128 {
        match self {
            Self::Bool { value } => value as u128,
            Self::Bv { bits, .. } => bits,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvalError {
    #[error("variable v{0} has no value")]
    Unassigned(u32),
    #[error("the value given for variable v{0} does not fit its sort")]
    ValueTooWide(u32),
    #[error("function f{0} has no interpretation")]
    Uninterpreted(u32),
    #[error(transparent)]
    Term(#[from] TermError),
}

/// Supplies variable values and, optionally, interpretations of
/// uninterpreted functions.
pub trait Environment {
    fn value(&self, var: VarId, sort: Sort) -> Option<u128>;

    fn apply(&self, _function: UfId, _args: &[u128], _result: Sort) -> Option<u128> {
        None
    }
}

/// Variable values indexed by [`VarId`], with an optional seeded, deterministic
/// interpretation of every uninterpreted function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Assignment {
    values: Vec<Option<u128>>,
    function_seed: Option<u64>,
}

impl Assignment {
    pub fn new() -> Self {
        Self::default()
    }

    /// Interprets every uninterpreted function as a fixed pseudo-random
    /// function of its arguments, chosen by `seed`.
    pub fn with_hashed_functions(seed: u64) -> Self {
        Self {
            values: Vec::new(),
            function_seed: Some(seed),
        }
    }

    /// Sets a variable. Values are checked against the sort when evaluated.
    pub fn set(&mut self, var: VarId, bits: u128) {
        let index = var.index();
        if index >= self.values.len() {
            self.values.resize(index + 1, None);
        }
        self.values[index] = Some(bits);
    }

    pub fn get(&self, var: VarId) -> Option<u128> {
        self.values.get(var.index()).copied().flatten()
    }
}

impl Environment for Assignment {
    fn value(&self, var: VarId, _sort: Sort) -> Option<u128> {
        self.get(var)
    }

    fn apply(&self, function: UfId, args: &[u128], result: Sort) -> Option<u128> {
        let seed = self.function_seed?;
        let mut state = SplitMix64::new(seed ^ u64::from(function.raw()).rotate_left(32));
        let mut acc = state.next_u64();
        for &arg in args {
            state = SplitMix64::new(acc ^ (arg as u64) ^ ((arg >> 64) as u64).rotate_left(17));
            acc = state.next_u64();
        }
        let wide = (u128::from(acc) << 64) | u128::from(state.next_u64());
        Some(wide & mask(result.bits()))
    }
}

/// SplitMix64, the seeded stream used for reproducible sampling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitMix64(u64);

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_u128(&mut self) -> u128 {
        (u128::from(self.next_u64()) << 64) | u128::from(self.next_u64())
    }

    /// A value in `0..bound`, or 0 when `bound` is 0.
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }
}

#[derive(Debug, Clone)]
struct Instr {
    op: Op,
    sort: Sort,
    w0: u8,
    w1: u8,
    start: u32,
    len: u32,
    value: u128,
}

/// A term DAG in post-order, ready to evaluate under many assignments.
#[derive(Debug, Clone)]
pub struct Program {
    instrs: Vec<Instr>,
    operands: Vec<u32>,
    roots: Vec<u32>,
    vars: Vec<(VarId, Sort)>,
}

impl Program {
    /// Flattens the DAG under `roots`.
    pub fn compile(pool: &TermPool, roots: &[TermId]) -> Result<Self, TermError> {
        let mut slots: HashMap<TermId, u32> = HashMap::new();
        let mut instrs = Vec::new();
        let mut operands = Vec::new();
        let mut vars = Vec::new();
        let mut stack: Vec<(TermId, bool)> = Vec::new();
        let mut root_slots = Vec::with_capacity(roots.len());
        for &root in roots {
            pool.check(root)?;
            stack.push((root, false));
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
                let start = operands.len() as u32;
                operands.extend(args.iter().map(|arg| slots[arg]));
                let op = pool.op(term);
                if let Op::Var(var) = op {
                    vars.push((var, pool.sort(term)));
                }
                instrs.push(Instr {
                    op,
                    sort: pool.sort(term),
                    w0: args.first().map_or(1, |&arg| pool.sort(arg).bits()),
                    w1: args.get(1).map_or(1, |&arg| pool.sort(arg).bits()),
                    start,
                    len: args.len() as u32,
                    value: pool.const_bits(term),
                });
                slots.insert(term, (instrs.len() - 1) as u32);
            }
            root_slots.push(slots[&root]);
        }
        Ok(Self {
            instrs,
            operands,
            roots: root_slots,
            vars,
        })
    }

    pub fn len(&self) -> usize {
        self.instrs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.instrs.is_empty()
    }

    /// The variables the program reads, in first-occurrence order.
    pub fn variables(&self) -> &[(VarId, Sort)] {
        &self.vars
    }

    /// Evaluates every node into `values`, reusing its allocation.
    pub fn run_into(&self, env: &dyn Environment, values: &mut Vec<u128>) -> Result<(), EvalError> {
        values.clear();
        values.reserve(self.instrs.len());
        let mut buffer: Vec<u128> = Vec::new();
        for instr in &self.instrs {
            let value = match instr.op {
                Op::BvConst { .. } | Op::BoolConst(_) => instr.value,
                Op::Var(var) => {
                    let bits = env
                        .value(var, instr.sort)
                        .ok_or(EvalError::Unassigned(var.raw()))?;
                    if bits > mask(instr.sort.bits()) {
                        return Err(EvalError::ValueTooWide(var.raw()));
                    }
                    bits
                }
                op => {
                    buffer.clear();
                    let start = instr.start as usize;
                    let end = start + instr.len as usize;
                    buffer.extend(
                        self.operands[start..end]
                            .iter()
                            .map(|&slot| values[slot as usize]),
                    );
                    if let Op::Apply(function) = op {
                        let bits = env
                            .apply(function, &buffer, instr.sort)
                            .ok_or(EvalError::Uninterpreted(function.raw()))?;
                        bits & mask(instr.sort.bits())
                    } else {
                        apply_bits(op, instr.w0, instr.w1, &buffer).unwrap_or(0)
                    }
                }
            };
            values.push(value);
        }
        Ok(())
    }

    /// Value of root `index` after [`Program::run_into`].
    pub fn root_bits(&self, values: &[u128], index: usize) -> Option<u128> {
        let slot = *self.roots.get(index)? as usize;
        values.get(slot).copied()
    }

    /// Evaluates the program and returns one value per root.
    pub fn run(&self, env: &dyn Environment) -> Result<Vec<Value>, EvalError> {
        let mut values = Vec::new();
        self.run_into(env, &mut values)?;
        Ok(self
            .roots
            .iter()
            .map(|&slot| {
                let instr = &self.instrs[slot as usize];
                Value::from_bits(instr.sort, values[slot as usize])
            })
            .collect())
    }
}

/// Evaluates one term.
pub fn evaluate(pool: &TermPool, root: TermId, env: &dyn Environment) -> Result<Value, EvalError> {
    let program = Program::compile(pool, &[root])?;
    let values = program.run(env)?;
    Ok(values[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sym::term::VarOrigin;

    fn sext(bits: u128, width: u8) -> i64 {
        let shift = 64 - u32::from(width);
        ((bits as u64) << shift) as i64 >> shift
    }

    fn bit(value: u128, index: u32) -> u128 {
        (value >> index) & 1
    }

    /// Reference results written bit by bit or through `i64`, separately from
    /// `apply_bits`.
    fn reference(op: Op, width: u8, a: u128, b: u128) -> u128 {
        let m = mask(width);
        let w = u32::from(width);
        match op {
            Op::UDiv => a.checked_div(b).unwrap_or(m),
            Op::URem => {
                if b == 0 {
                    a
                } else {
                    a % b
                }
            }
            Op::SDiv => {
                let (s, t) = (sext(a, width), sext(b, width));
                let q = if t == 0 {
                    if s < 0 { 1 } else { -1 }
                } else {
                    s / t
                };
                (q as u128) & m
            }
            Op::SRem => {
                let (s, t) = (sext(a, width), sext(b, width));
                let r = if t == 0 { s } else { s % t };
                (r as u128) & m
            }
            Op::Shl => (0..w)
                .filter(|&i| u128::from(i) >= b && bit(a, i - b.min(u128::from(i)) as u32) == 1)
                .fold(0, |acc, i| acc | (1 << i)),
            Op::LShr => (0..w)
                .filter(|&i| u128::from(i) + b < u128::from(w) && bit(a, i + b as u32) == 1)
                .fold(0, |acc, i| acc | (1 << i)),
            Op::AShr => {
                let sign = bit(a, w - 1);
                (0..w)
                    .filter(|&i| {
                        let source = u128::from(i) + b;
                        if source < u128::from(w) {
                            bit(a, source as u32) == 1
                        } else {
                            sign == 1
                        }
                    })
                    .fold(0, |acc, i| acc | (1 << i))
            }
            Op::RotL => {
                let k = (b % u128::from(w)) as u32;
                (0..w)
                    .filter(|&i| bit(a, i) == 1)
                    .fold(0, |acc, i| acc | (1 << ((i + k) % w)))
            }
            Op::RotR => {
                let k = (b % u128::from(w)) as u32;
                (0..w)
                    .filter(|&i| bit(a, i) == 1)
                    .fold(0, |acc, i| acc | (1 << ((i + w - k) % w)))
            }
            Op::Slt => u128::from(sext(a, width) < sext(b, width)),
            Op::Sle => u128::from(sext(a, width) <= sext(b, width)),
            Op::Ult => u128::from(a < b),
            Op::Ule => u128::from(a <= b),
            Op::Add => (a + b) & m,
            Op::Mul => (a * b) & m,
            op => unreachable!("no reference for {op:?}"),
        }
    }

    #[test]
    fn semantics_table_matches_independent_reference_at_widths_1_to_8() {
        let ops = [
            Op::UDiv,
            Op::URem,
            Op::SDiv,
            Op::SRem,
            Op::Shl,
            Op::LShr,
            Op::AShr,
            Op::RotL,
            Op::RotR,
            Op::Slt,
            Op::Sle,
            Op::Ult,
            Op::Ule,
            Op::Add,
            Op::Mul,
        ];
        for width in 1..=8u8 {
            for a in 0..=mask(width) {
                for b in 0..=mask(width) {
                    for op in ops {
                        assert_eq!(
                            apply_bits(op, width, width, &[a, b]),
                            Some(reference(op, width, a, b)),
                            "{op:?} width {width} a {a:#x} b {b:#x}"
                        );
                    }
                }
                let s = sext(a, width);
                assert_eq!(
                    apply_bits(Op::SignExt { width: 16 }, width, 1, &[a]),
                    Some((s as u128) & 0xffff)
                );
                assert_eq!(
                    apply_bits(Op::Neg, width, 1, &[a]),
                    Some((0u128.wrapping_sub(a)) & mask(width))
                );
                for lo in 0..width {
                    for hi in lo..width {
                        let expected =
                            (lo..=hi).fold(0, |acc, i| acc | (bit(a, u32::from(i)) << (i - lo)));
                        assert_eq!(
                            apply_bits(Op::Extract { hi, lo }, width, 1, &[a]),
                            Some(expected)
                        );
                    }
                }
            }
        }
        assert_eq!(apply_bits(Op::Concat, 4, 4, &[0xa, 0x5]), Some(0xa5));
        assert_eq!(apply_bits(Op::Shl, 128, 128, &[1, 127]), Some(1 << 127));
        assert_eq!(apply_bits(Op::Shl, 128, 128, &[1, 128]), Some(0));
        assert_eq!(
            apply_bits(Op::AShr, 128, 128, &[1 << 127, u128::MAX]),
            Some(u128::MAX)
        );
        assert_eq!(apply_bits(Op::RotL, 128, 128, &[1 << 127, 1]), Some(1));
        assert_eq!(
            apply_bits(Op::SDiv, 128, 128, &[1 << 127, u128::MAX]),
            Some(1 << 127),
            "MIN / -1 wraps"
        );
        assert_eq!(apply_bits(Op::BoolConst(true), 1, 1, &[]), None);
    }

    #[test]
    fn evaluation_checks_assignments_and_functions() {
        let mut pool = TermPool::new();
        let x = pool
            .var(Sort::Bv(8), VarOrigin::Input { label: 0 })
            .unwrap();
        let f = pool
            .declare_function("probe", &[Sort::Bv(8)], Sort::Bv(4))
            .unwrap();
        let applied = pool.build_raw(Op::Apply(f), &[x]).unwrap();
        let var = pool.var_of(x).unwrap();
        assert_eq!(
            evaluate(&pool, x, &Assignment::new()),
            Err(EvalError::Unassigned(var.raw()))
        );
        let mut env = Assignment::new();
        env.set(var, 0x100);
        assert_eq!(
            evaluate(&pool, x, &env),
            Err(EvalError::ValueTooWide(var.raw()))
        );
        env.set(var, 0x42);
        assert_eq!(
            evaluate(&pool, x, &env),
            Ok(Value::Bv {
                width: 8,
                bits: 0x42
            })
        );
        assert_eq!(
            evaluate(&pool, applied, &env),
            Err(EvalError::Uninterpreted(f.raw()))
        );
        let mut hashed = Assignment::with_hashed_functions(7);
        hashed.set(var, 0x42);
        let first = evaluate(&pool, applied, &hashed).unwrap();
        assert_eq!(evaluate(&pool, applied, &hashed).unwrap(), first);
        assert!(first.bits() <= 0xf);
        let json = serde_json::to_string(&Value::Bv {
            width: 128,
            bits: u128::MAX,
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"sort":"bv","width":128,"bits":"0xffffffffffffffffffffffffffffffff"}"#
        );
        assert_eq!(
            serde_json::from_str::<Value>(&json).unwrap(),
            Value::Bv {
                width: 128,
                bits: u128::MAX
            }
        );
    }
}
