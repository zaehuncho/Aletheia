//! Hash-consed symbolic terms (T09 section 4.2).
//!
//! A [`TermPool`] is an append-only arena. Every node is interned through a
//! `HashMap` that uses std's randomly keyed hasher, so equal structure always
//! yields the same [`TermId`] and constants chosen by a sample cannot flood the
//! table. The map is never iterated, so ids depend only on the order in which
//! terms are built.
//!
//! Sorts follow SMT-LIB: `Bool` and bit-vectors of 1 to 128 bits. The meaning
//! of every operation is defined once, in [`super::eval`]; constant folding in
//! [`super::rewrite`] uses that same table.
//!
//! [`TermPool::build`] applies the canonical rewrites of [`super::rewrite`].
//! [`TermPool::build_raw`] interns a node exactly as given, which tests and
//! exact DAG import need. Each node records its sort, a 64-bit structural hash
//! (used only to order commutative operands), a saturating tree size, its
//! depth, and whether it contains variables.
//!
//! Variables are identified by `(sort, origin, ordinal)`, never by a name
//! taken from the sample, so two pools that create the same variables in a
//! different order still give the same structural and canonical hashes.
//!
//! Limits: the pool refuses to grow past its node budget with
//! [`TermError::Budget`]. Every traversal here is iterative. A [`TermId`] is
//! only meaningful in the pool that created it; ids from another pool are
//! rejected when they are out of range, but an in-range foreign id is not
//! detectable.

use super::eval::mask;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::num::NonZeroU32;

/// Widest bit-vector sort.
pub const MAX_WIDTH: u8 = 128;
/// Default node budget of a pool (section 4.13).
pub const DEFAULT_MAX_NODES: u32 = 200_000;
/// Hard cap on the node budget of any pool (section 4.13).
pub const HARD_MAX_NODES: u32 = 2_000_000;
/// Most operands one node may have.
pub const MAX_ARGS: usize = 1_024;
/// Most uninterpreted functions one pool may declare.
pub const MAX_FUNCTIONS: usize = 4_096;
/// Most parameters of one uninterpreted function.
pub const MAX_FUNCTION_ARITY: usize = 16;
/// Longest uninterpreted function name.
pub const MAX_FUNCTION_NAME: usize = 64;

const HASH_SEED: u64 = 0x5EED_A1E7_4E1A_0001;

/// The sort of a term: a Boolean or a bit-vector of 1 to 128 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sort {
    Bool,
    Bv(u8),
}

impl Sort {
    /// A bit-vector sort, rejecting widths outside `1..=128`.
    pub fn bv(width: u32) -> Result<Self, TermError> {
        if (1..=u32::from(MAX_WIDTH)).contains(&width) {
            Ok(Self::Bv(width as u8))
        } else {
            Err(TermError::Width { width })
        }
    }

    pub const fn width(self) -> Option<u8> {
        match self {
            Self::Bv(width) => Some(width),
            Self::Bool => None,
        }
    }

    pub const fn is_bool(self) -> bool {
        matches!(self, Self::Bool)
    }

    /// Bits needed to hold a value of this sort (1 for `Bool`).
    pub const fn bits(self) -> u8 {
        match self {
            Self::Bool => 1,
            Self::Bv(width) => width,
        }
    }

    /// Checks a sort that came from outside the pool, such as JSON.
    pub fn validate(self) -> Result<Self, TermError> {
        match self {
            Self::Bool => Ok(self),
            Self::Bv(width) => Self::bv(u32::from(width)),
        }
    }

    pub(super) const fn code(self) -> u8 {
        match self {
            Self::Bool => 0,
            Self::Bv(width) => width,
        }
    }
}

/// A node in one [`TermPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TermId(NonZeroU32);

impl TermId {
    const PAD: Self = Self(NonZeroU32::MIN);

    /// Position of the node in its pool, in construction order.
    pub const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }

    pub const fn raw(self) -> u32 {
        self.0.get()
    }

    fn from_index(index: usize) -> Self {
        Self(NonZeroU32::MIN.saturating_add(index as u32))
    }
}

/// A variable of one pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VarId(u32);

impl VarId {
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// An uninterpreted function declared in one pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UfId(u32);

impl UfId {
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Where a variable comes from. Together with the sort and an ordinal it is the
/// variable's identity; it never holds text from the sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VarOrigin {
    EntryRegister { index: u8 },
    EntryXmm { index: u8, lane: u8 },
    EntryMask { index: u8 },
    EntryMxcsr,
    EntryFlag { flag: u8 },
    EntryMemory { region: u32, offset: i64, width: u8 },
    Load { at: u64 },
    CallResult { at: u64 },
    Havoc { at: u64, reason: HavocReason },
    UndefinedFlag { at: u64, flag: u8 },
    Input { label: u32 },
}

/// Why a value was replaced by a fresh variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HavocReason {
    UnknownEffects,
    UnmodeledOperation,
    CallClobber,
    ApiOutput,
    MemoryWidened,
}

impl HavocReason {
    const fn code(self) -> u8 {
        match self {
            Self::UnknownEffects => 1,
            Self::UnmodeledOperation => 2,
            Self::CallClobber => 3,
            Self::ApiOutput => 4,
            Self::MemoryWidened => 5,
        }
    }
}

impl VarOrigin {
    /// Stable binary encoding used by structural and canonical hashes.
    pub(super) fn encode(&self, sink: &mut dyn Sink) {
        match *self {
            Self::EntryRegister { index } => sink.put(&[1, index]),
            Self::EntryXmm { index, lane } => sink.put(&[2, index, lane]),
            Self::EntryMask { index } => sink.put(&[3, index]),
            Self::EntryMxcsr => sink.put(&[4]),
            Self::EntryFlag { flag } => sink.put(&[5, flag]),
            Self::EntryMemory {
                region,
                offset,
                width,
            } => {
                sink.put(&[6]);
                sink.put(&region.to_le_bytes());
                sink.put(&offset.to_le_bytes());
                sink.put(&[width]);
            }
            Self::Load { at } => {
                sink.put(&[7]);
                sink.put(&at.to_le_bytes());
            }
            Self::CallResult { at } => {
                sink.put(&[8]);
                sink.put(&at.to_le_bytes());
            }
            Self::Havoc { at, reason } => {
                sink.put(&[9]);
                sink.put(&at.to_le_bytes());
                sink.put(&[reason.code()]);
            }
            Self::UndefinedFlag { at, flag } => {
                sink.put(&[10]);
                sink.put(&at.to_le_bytes());
                sink.put(&[flag]);
            }
            Self::Input { label } => {
                sink.put(&[11]);
                sink.put(&label.to_le_bytes());
            }
        }
    }
}

/// The operation at a node. Constants keep their value outside the operation;
/// read it with [`TermPool::bv_value`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    BvConst { width: u8 },
    BoolConst(bool),
    Var(VarId),
    Not,
    Neg,
    Add,
    Mul,
    And,
    Or,
    Xor,
    UDiv,
    URem,
    SDiv,
    SRem,
    Shl,
    LShr,
    AShr,
    RotL,
    RotR,
    Extract { hi: u8, lo: u8 },
    Concat,
    ZeroExt { width: u8 },
    SignExt { width: u8 },
    Eq,
    Ult,
    Ule,
    Slt,
    Sle,
    BoolAnd,
    BoolOr,
    BoolXor,
    BoolNot,
    Ite,
    Apply(UfId),
}

impl Op {
    /// Name used in DAG JSON and diagnostics.
    pub const fn name(self) -> &'static str {
        match self {
            Self::BvConst { .. } => "bv_const",
            Self::BoolConst(true) => "true",
            Self::BoolConst(false) => "false",
            Self::Var(_) => "var",
            Self::Not => "not",
            Self::Neg => "neg",
            Self::Add => "add",
            Self::Mul => "mul",
            Self::And => "and",
            Self::Or => "or",
            Self::Xor => "xor",
            Self::UDiv => "udiv",
            Self::URem => "urem",
            Self::SDiv => "sdiv",
            Self::SRem => "srem",
            Self::Shl => "shl",
            Self::LShr => "lshr",
            Self::AShr => "ashr",
            Self::RotL => "rotl",
            Self::RotR => "rotr",
            Self::Extract { .. } => "extract",
            Self::Concat => "concat",
            Self::ZeroExt { .. } => "zero_ext",
            Self::SignExt { .. } => "sign_ext",
            Self::Eq => "eq",
            Self::Ult => "ult",
            Self::Ule => "ule",
            Self::Slt => "slt",
            Self::Sle => "sle",
            Self::BoolAnd => "bool_and",
            Self::BoolOr => "bool_or",
            Self::BoolXor => "bool_xor",
            Self::BoolNot => "bool_not",
            Self::Ite => "ite",
            Self::Apply(_) => "apply",
        }
    }

    /// Stable numeric code used by structural and canonical hashes.
    pub(super) const fn code(self) -> u8 {
        match self {
            Self::BvConst { .. } => 1,
            Self::BoolConst(_) => 2,
            Self::Var(_) => 3,
            Self::Not => 4,
            Self::Neg => 5,
            Self::Add => 6,
            Self::Mul => 7,
            Self::And => 8,
            Self::Or => 9,
            Self::Xor => 10,
            Self::UDiv => 11,
            Self::URem => 12,
            Self::SDiv => 13,
            Self::SRem => 14,
            Self::Shl => 15,
            Self::LShr => 16,
            Self::AShr => 17,
            Self::RotL => 18,
            Self::RotR => 19,
            Self::Extract { .. } => 20,
            Self::Concat => 21,
            Self::ZeroExt { .. } => 22,
            Self::SignExt { .. } => 23,
            Self::Eq => 24,
            Self::Ult => 25,
            Self::Ule => 26,
            Self::Slt => 27,
            Self::Sle => 28,
            Self::BoolAnd => 29,
            Self::BoolOr => 30,
            Self::BoolXor => 31,
            Self::BoolNot => 32,
            Self::Ite => 33,
            Self::Apply(_) => 34,
        }
    }

    pub const fn is_leaf(self) -> bool {
        matches!(
            self,
            Self::BvConst { .. } | Self::BoolConst(_) | Self::Var(_)
        )
    }
}

/// Which budget stopped an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetResource {
    Nodes,
    Visits,
    Ordinals,
    Functions,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TermError {
    #[error("term budget exceeded: {resource:?} limit {limit}")]
    Budget {
        resource: BudgetResource,
        limit: u64,
    },
    #[error("bit-vector width {width} is outside 1..=128")]
    Width { width: u32 },
    #[error("{op} expects {expected} operands, got {found}")]
    Arity {
        op: &'static str,
        expected: &'static str,
        found: usize,
    },
    #[error("{op}: {detail}")]
    Sort {
        op: &'static str,
        detail: &'static str,
    },
    #[error("constant 0x{value:x} does not fit in {width} bits")]
    ConstantTooWide { width: u8, value: u128 },
    #[error("term id {0} is not in this pool")]
    UnknownTerm(u32),
    #[error("function id {0} is not declared in this pool")]
    UnknownFunction(u32),
    #[error("invalid function declaration: {0}")]
    Function(&'static str),
    #[error(
        "constants and variables are built with bv_const, bool_const, and the variable constructors"
    )]
    Leaf,
}

/// Byte sink for the stable node encoding.
pub(super) trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// Deterministic, unkeyed 64-bit mixer. It only orders operands; it never keys
/// a hash table.
struct Mixer(u64);

impl Mixer {
    fn word(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(23) ^ word).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }

    fn finish(&self) -> u64 {
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl Sink for Mixer {
    fn put(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.word(u64::from_le_bytes(word) ^ ((chunk.len() as u64) << 59));
        }
    }
}

/// Operands of a node, or the value of a bit-vector constant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Args {
    Inline { len: u8, ids: [TermId; 3] },
    Heap(Box<[TermId]>),
    Const(u64, u64),
}

impl Args {
    const EMPTY: Self = Self::Inline {
        len: 0,
        ids: [TermId::PAD; 3],
    };

    fn new(args: &[TermId]) -> Self {
        if args.len() <= 3 {
            let mut ids = [TermId::PAD; 3];
            ids[..args.len()].copy_from_slice(args);
            Self::Inline {
                len: args.len() as u8,
                ids,
            }
        } else {
            Self::Heap(args.into())
        }
    }

    fn constant(value: u128) -> Self {
        Self::Const(value as u64, (value >> 64) as u64)
    }

    pub(super) fn as_slice(&self) -> &[TermId] {
        match self {
            Self::Inline { len, ids } => &ids[..usize::from(*len)],
            Self::Heap(ids) => ids,
            Self::Const(..) => &[],
        }
    }

    fn value(&self) -> Option<u128> {
        match *self {
            Self::Const(lo, hi) => Some(u128::from(lo) | (u128::from(hi) << 64)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Key {
    op: Op,
    args: Args,
}

#[derive(Debug, Clone)]
struct NodeData {
    key: Key,
    sort: Sort,
    has_vars: bool,
    hash: u64,
    size: u32,
    weight: u32,
    nonlinear: u32,
    depth: u32,
}

/// Facts about one variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarInfo {
    pub sort: Sort,
    pub origin: VarOrigin,
    pub ordinal: u32,
    pub term: TermId,
}

/// Signature of an uninterpreted function. The name comes from Aletheia's own
/// operation tables, never from the sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfDecl {
    pub name: String,
    pub params: Vec<Sort>,
    pub result: Sort,
}

/// The rewrite measure (section 4.3): the tree size not counting constants or
/// `Extract` nodes, then the number of non-linear nodes. Both saturate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Measure {
    pub size: u32,
    pub nonlinear: u32,
}

/// Append-only, hash-consed term arena.
#[derive(Debug, Clone)]
pub struct TermPool {
    nodes: Vec<NodeData>,
    table: HashMap<Key, TermId>,
    vars: Vec<VarInfo>,
    var_index: HashMap<(Sort, VarOrigin, u32), VarId>,
    var_next: HashMap<(Sort, VarOrigin), u32>,
    ufs: Vec<UfDecl>,
    uf_index: HashMap<String, UfId>,
    max_nodes: u32,
    heap_bytes: usize,
    pub(super) fired: u64,
    pub(super) rewrite_depth: u32,
    pub(super) pushdown_depth: u32,
    pub(super) pushdown_fuel: u32,
}

impl Default for TermPool {
    fn default() -> Self {
        Self::new()
    }
}

impl TermPool {
    /// An empty pool with the default node budget.
    pub fn new() -> Self {
        Self::with_max_nodes(DEFAULT_MAX_NODES)
    }

    /// An empty pool whose node budget is `max_nodes`, capped at
    /// [`HARD_MAX_NODES`].
    pub fn with_max_nodes(max_nodes: u32) -> Self {
        Self {
            nodes: Vec::new(),
            table: HashMap::new(),
            vars: Vec::new(),
            var_index: HashMap::new(),
            var_next: HashMap::new(),
            ufs: Vec::new(),
            uf_index: HashMap::new(),
            max_nodes: max_nodes.min(HARD_MAX_NODES),
            heap_bytes: 0,
            fired: 0,
            rewrite_depth: 0,
            pushdown_depth: 0,
            pushdown_fuel: 0,
        }
    }

    pub fn max_nodes(&self) -> u32 {
        self.max_nodes
    }

    /// Number of nodes, including raw and superseded ones.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn var_count(&self) -> usize {
        self.vars.len()
    }

    pub fn function_count(&self) -> usize {
        self.ufs.len()
    }

    /// A bit-vector constant; `value` must fit in `width` bits.
    pub fn bv_const(&mut self, width: u8, value: u128) -> Result<TermId, TermError> {
        let sort = Sort::bv(u32::from(width))?;
        if value > mask(width) {
            return Err(TermError::ConstantTooWide { width, value });
        }
        self.intern(
            Key {
                op: Op::BvConst { width },
                args: Args::constant(value),
            },
            sort,
        )
    }

    pub fn bool_const(&mut self, value: bool) -> Result<TermId, TermError> {
        self.intern(
            Key {
                op: Op::BoolConst(value),
                args: Args::EMPTY,
            },
            Sort::Bool,
        )
    }

    /// A new variable with the next unused ordinal for `(sort, origin)`.
    pub fn fresh_var(&mut self, sort: Sort, origin: VarOrigin) -> Result<TermId, TermError> {
        let sort = sort.validate()?;
        let ordinal = self.var_next.get(&(sort, origin)).copied().unwrap_or(0);
        if self.var_index.contains_key(&(sort, origin, ordinal)) {
            return Err(TermError::Budget {
                resource: BudgetResource::Ordinals,
                limit: u64::from(u32::MAX),
            });
        }
        self.new_var(sort, origin, ordinal)
    }

    /// The variable with ordinal 0 for `(sort, origin)`, created on first use.
    pub fn var(&mut self, sort: Sort, origin: VarOrigin) -> Result<TermId, TermError> {
        self.var_with_ordinal(sort, origin, 0)
    }

    /// The variable with this exact identity, created on first use.
    pub fn var_with_ordinal(
        &mut self,
        sort: Sort,
        origin: VarOrigin,
        ordinal: u32,
    ) -> Result<TermId, TermError> {
        let sort = sort.validate()?;
        if let Some(&var) = self.var_index.get(&(sort, origin, ordinal)) {
            return Ok(self.vars[var.index()].term);
        }
        self.new_var(sort, origin, ordinal)
    }

    fn new_var(
        &mut self,
        sort: Sort,
        origin: VarOrigin,
        ordinal: u32,
    ) -> Result<TermId, TermError> {
        if self.nodes.len() >= self.max_nodes as usize {
            return Err(self.node_budget());
        }
        let var = VarId(self.vars.len() as u32);
        let term = TermId::from_index(self.nodes.len());
        self.vars.push(VarInfo {
            sort,
            origin,
            ordinal,
            term,
        });
        let data = self.node_data(
            Key {
                op: Op::Var(var),
                args: Args::EMPTY,
            },
            sort,
        );
        self.nodes.push(data);
        self.var_index.insert((sort, origin, ordinal), var);
        let next = self.var_next.entry((sort, origin)).or_insert(0);
        *next = (*next).max(ordinal.saturating_add(1));
        Ok(term)
    }

    /// Declares an uninterpreted function, or returns the existing one with the
    /// same name and signature.
    pub fn declare_function(
        &mut self,
        name: &str,
        params: &[Sort],
        result: Sort,
    ) -> Result<UfId, TermError> {
        let valid_name = !name.is_empty()
            && name.len() <= MAX_FUNCTION_NAME
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.');
        if !valid_name {
            return Err(TermError::Function(
                "names are 1 to 64 ASCII letters, digits, '_' or '.'",
            ));
        }
        if params.len() > MAX_FUNCTION_ARITY {
            return Err(TermError::Function("at most 16 parameters"));
        }
        for param in params {
            param.validate()?;
        }
        result.validate()?;
        if let Some(&id) = self.uf_index.get(name) {
            let decl = &self.ufs[id.index()];
            if decl.params == params && decl.result == result {
                return Ok(id);
            }
            return Err(TermError::Function(
                "name already declared with another signature",
            ));
        }
        if self.ufs.len() >= MAX_FUNCTIONS {
            return Err(TermError::Budget {
                resource: BudgetResource::Functions,
                limit: MAX_FUNCTIONS as u64,
            });
        }
        let id = UfId(self.ufs.len() as u32);
        self.ufs.push(UfDecl {
            name: name.to_owned(),
            params: params.to_vec(),
            result,
        });
        self.uf_index.insert(name.to_owned(), id);
        Ok(id)
    }

    /// Builds a node through the canonical rewrites.
    pub fn build(&mut self, op: Op, args: &[TermId]) -> Result<TermId, TermError> {
        self.canonical(op, args)
    }

    /// Interns a node exactly as given, after checking sorts and arity.
    pub fn build_raw(&mut self, op: Op, args: &[TermId]) -> Result<TermId, TermError> {
        let sort = self.infer(op, args)?;
        self.intern_node(op, args, sort)
    }

    /// `a - b`, as `a + (-b)`.
    pub fn sub(&mut self, a: TermId, b: TermId) -> Result<TermId, TermError> {
        let negated = self.build(Op::Neg, &[b])?;
        self.build(Op::Add, &[a, negated])
    }

    pub fn extract(&mut self, hi: u8, lo: u8, term: TermId) -> Result<TermId, TermError> {
        self.build(Op::Extract { hi, lo }, &[term])
    }

    pub fn zero_ext(&mut self, term: TermId, width: u8) -> Result<TermId, TermError> {
        self.build(Op::ZeroExt { width }, &[term])
    }

    pub fn sign_ext(&mut self, term: TermId, width: u8) -> Result<TermId, TermError> {
        self.build(Op::SignExt { width }, &[term])
    }

    pub fn ite(&mut self, cond: TermId, then: TermId, other: TermId) -> Result<TermId, TermError> {
        self.build(Op::Ite, &[cond, then, other])
    }

    pub fn check(&self, id: TermId) -> Result<(), TermError> {
        if id.index() < self.nodes.len() {
            Ok(())
        } else {
            Err(TermError::UnknownTerm(id.raw()))
        }
    }

    fn node(&self, id: TermId) -> &NodeData {
        &self.nodes[id.index()]
    }

    pub fn op(&self, id: TermId) -> Op {
        self.node(id).key.op
    }

    pub fn args(&self, id: TermId) -> &[TermId] {
        self.node(id).key.args.as_slice()
    }

    pub fn sort(&self, id: TermId) -> Sort {
        self.node(id).sort
    }

    pub fn bv_value(&self, id: TermId) -> Option<u128> {
        let node = self.node(id);
        match node.key.op {
            Op::BvConst { .. } => node.key.args.value(),
            _ => None,
        }
    }

    pub fn bool_value(&self, id: TermId) -> Option<bool> {
        match self.op(id) {
            Op::BoolConst(value) => Some(value),
            _ => None,
        }
    }

    pub fn is_const(&self, id: TermId) -> bool {
        matches!(self.op(id), Op::BvConst { .. } | Op::BoolConst(_))
    }

    /// Value of a constant as bits (`Bool` as 0 or 1).
    pub(super) fn const_bits(&self, id: TermId) -> u128 {
        match self.op(id) {
            Op::BoolConst(value) => u128::from(value),
            _ => self.bv_value(id).unwrap_or(0),
        }
    }

    pub fn var_of(&self, id: TermId) -> Option<VarId> {
        match self.op(id) {
            Op::Var(var) => Some(var),
            _ => None,
        }
    }

    /// Every variable of the pool, in creation order.
    pub fn var_ids(&self) -> impl Iterator<Item = VarId> + '_ {
        (0..self.vars.len() as u32).map(VarId)
    }

    pub fn var_info(&self, var: VarId) -> Option<&VarInfo> {
        self.vars.get(var.index())
    }

    pub fn function(&self, id: UfId) -> Option<&UfDecl> {
        self.ufs.get(id.index())
    }

    pub fn structural_hash(&self, id: TermId) -> u64 {
        self.node(id).hash
    }

    /// Size of the term as a tree, saturating at `u32::MAX`.
    pub fn size(&self, id: TermId) -> u32 {
        self.node(id).size
    }

    pub fn depth(&self, id: TermId) -> u32 {
        self.node(id).depth
    }

    pub fn has_vars(&self, id: TermId) -> bool {
        self.node(id).has_vars
    }

    pub fn measure(&self, id: TermId) -> Measure {
        let node = self.node(id);
        Measure {
            size: node.weight,
            nonlinear: node.nonlinear,
        }
    }

    /// Total order on terms that does not depend on construction order:
    /// structural hash, then operation, sort, and payload, then operands
    /// left to right. Distinct ids never compare equal. Runs in O(depth).
    pub fn cmp_terms(&self, a: TermId, b: TermId) -> Ordering {
        let (mut a, mut b) = (a, b);
        loop {
            if a == b {
                return Ordering::Equal;
            }
            let (left, right) = (self.node(a), self.node(b));
            let order = left
                .hash
                .cmp(&right.hash)
                .then_with(|| self.cmp_local(left, right))
                .then_with(|| {
                    left.key
                        .args
                        .as_slice()
                        .len()
                        .cmp(&right.key.args.as_slice().len())
                });
            if order != Ordering::Equal {
                return order;
            }
            let differing = left
                .key
                .args
                .as_slice()
                .iter()
                .zip(right.key.args.as_slice())
                .find(|(x, y)| x != y);
            match differing {
                Some((&x, &y)) => {
                    a = x;
                    b = y;
                }
                None => return Ordering::Equal,
            }
        }
    }

    fn cmp_local(&self, left: &NodeData, right: &NodeData) -> Ordering {
        let order = left
            .key
            .op
            .code()
            .cmp(&right.key.op.code())
            .then(left.sort.cmp(&right.sort));
        if order != Ordering::Equal {
            return order;
        }
        match (left.key.op, right.key.op) {
            (Op::BvConst { .. }, Op::BvConst { .. }) => {
                left.key.args.value().cmp(&right.key.args.value())
            }
            (Op::BoolConst(x), Op::BoolConst(y)) => x.cmp(&y),
            (Op::Var(x), Op::Var(y)) => {
                let (x, y) = (&self.vars[x.index()], &self.vars[y.index()]);
                (x.origin, x.ordinal).cmp(&(y.origin, y.ordinal))
            }
            (Op::Extract { hi: h1, lo: l1 }, Op::Extract { hi: h2, lo: l2 }) => {
                (h1, l1).cmp(&(h2, l2))
            }
            (Op::ZeroExt { width: x }, Op::ZeroExt { width: y })
            | (Op::SignExt { width: x }, Op::SignExt { width: y }) => x.cmp(&y),
            (Op::Apply(x), Op::Apply(y)) => {
                let (x, y) = (&self.ufs[x.index()], &self.ufs[y.index()]);
                (&x.name, &x.params, x.result).cmp(&(&y.name, &y.params, y.result))
            }
            _ => Ordering::Equal,
        }
    }

    /// Heap bytes the pool holds, as its allocations request them: each
    /// vector's capacity times its element size, padding included; each hash
    /// table by its bucket count, as std's table allocates it (see
    /// `table_bytes`); and the operand lists of nodes with more than three
    /// operands, which the node and its table key each hold. An allocator
    /// that counts requests reports the same figure: 137.6 bytes per node for
    /// a 200,000-node pool, and 153.1 for 1M or 2M nodes, where both the node
    /// vector and the table have just doubled. A pool at the 2M hard cap
    /// therefore holds about 306 MB, and one at the 1M desktop cap 153 MB.
    pub fn memory_estimate(&self) -> usize {
        let uf_bytes: usize = self
            .ufs
            .iter()
            .map(|decl| {
                // The name is held twice: in the declaration and as the key
                // of `uf_index`.
                2 * decl.name.capacity() + decl.params.capacity() * size_of::<Sort>()
            })
            .sum();
        vec_bytes(&self.nodes)
            + table_bytes::<Key, TermId>(self.table.capacity())
            + self.heap_bytes
            + vec_bytes(&self.vars)
            + table_bytes::<(Sort, VarOrigin, u32), VarId>(self.var_index.capacity())
            + table_bytes::<(Sort, VarOrigin), u32>(self.var_next.capacity())
            + vec_bytes(&self.ufs)
            + uf_bytes
            + table_bytes::<String, UfId>(self.uf_index.capacity())
    }

    /// Writes the node's local data (operation, sort, payload, arity) in the
    /// stable encoding shared by structural and canonical hashes.
    pub(super) fn encode_local(&self, id: TermId, sink: &mut dyn Sink) {
        let node = self.node(id);
        self.encode_parts(
            node.key.op,
            node.sort,
            node.key.args.value(),
            node.key.args.as_slice().len(),
            sink,
        );
    }

    fn encode_parts(
        &self,
        op: Op,
        sort: Sort,
        value: Option<u128>,
        arity: usize,
        sink: &mut dyn Sink,
    ) {
        sink.put(&[op.code(), sort.code()]);
        match op {
            Op::BvConst { .. } => sink.put(&value.unwrap_or(0).to_le_bytes()),
            Op::BoolConst(value) => sink.put(&[u8::from(value)]),
            Op::Var(var) => {
                if let Some(info) = self.vars.get(var.index()) {
                    info.origin.encode(sink);
                    sink.put(&info.ordinal.to_le_bytes());
                }
            }
            Op::Extract { hi, lo } => sink.put(&[hi, lo]),
            Op::ZeroExt { width } | Op::SignExt { width } => sink.put(&[width]),
            Op::Apply(id) => {
                if let Some(decl) = self.ufs.get(id.index()) {
                    sink.put(&[decl.name.len() as u8]);
                    sink.put(decl.name.as_bytes());
                    sink.put(&[decl.params.len() as u8]);
                    for param in &decl.params {
                        sink.put(&[param.code()]);
                    }
                    sink.put(&[decl.result.code()]);
                }
            }
            _ => {}
        }
        sink.put(&(arity as u32).to_le_bytes());
    }

    /// Result sort of `op` over `args`, or why the node is ill-formed.
    pub(super) fn infer(&self, op: Op, args: &[TermId]) -> Result<Sort, TermError> {
        for &arg in args {
            self.check(arg)?;
        }
        let name = op.name();
        let arity = |expected: &'static str, ok: bool| {
            if ok {
                Ok(())
            } else {
                Err(TermError::Arity {
                    op: name,
                    expected,
                    found: args.len(),
                })
            }
        };
        let bv = |id: TermId| match self.sort(id) {
            Sort::Bv(width) => Ok(width),
            Sort::Bool => Err(TermError::Sort {
                op: name,
                detail: "operand must be a bit-vector",
            }),
        };
        let boolean = |id: TermId| {
            if self.sort(id).is_bool() {
                Ok(())
            } else {
                Err(TermError::Sort {
                    op: name,
                    detail: "operand must be Bool",
                })
            }
        };
        let same = |width: u8, id: TermId| {
            if self.sort(id) == Sort::Bv(width) {
                Ok(())
            } else {
                Err(TermError::Sort {
                    op: name,
                    detail: "operands must have the same width",
                })
            }
        };
        let nary = (2..=MAX_ARGS).contains(&args.len());
        match op {
            Op::BvConst { .. } | Op::BoolConst(_) | Op::Var(_) => Err(TermError::Leaf),
            Op::Not | Op::Neg => {
                arity("1", args.len() == 1)?;
                Ok(Sort::Bv(bv(args[0])?))
            }
            Op::Add | Op::Mul | Op::And | Op::Or | Op::Xor => {
                arity("2 to 1024", nary)?;
                let width = bv(args[0])?;
                for &arg in &args[1..] {
                    same(width, arg)?;
                }
                Ok(Sort::Bv(width))
            }
            Op::UDiv
            | Op::URem
            | Op::SDiv
            | Op::SRem
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::RotL
            | Op::RotR => {
                arity("2", args.len() == 2)?;
                let width = bv(args[0])?;
                same(width, args[1])?;
                Ok(Sort::Bv(width))
            }
            Op::Extract { hi, lo } => {
                arity("1", args.len() == 1)?;
                let width = bv(args[0])?;
                if lo > hi || hi >= width {
                    return Err(TermError::Sort {
                        op: name,
                        detail: "extract range must satisfy lo <= hi < width",
                    });
                }
                Ok(Sort::Bv(hi - lo + 1))
            }
            Op::Concat => {
                arity("2", args.len() == 2)?;
                let total = u32::from(bv(args[0])?) + u32::from(bv(args[1])?);
                Sort::bv(total)
            }
            Op::ZeroExt { width } | Op::SignExt { width } => {
                arity("1", args.len() == 1)?;
                let from = bv(args[0])?;
                if width < from || width > MAX_WIDTH {
                    return Err(TermError::Sort {
                        op: name,
                        detail: "extension width must be at least the operand width and at most 128",
                    });
                }
                Ok(Sort::Bv(width))
            }
            Op::Eq => {
                arity("2", args.len() == 2)?;
                if self.sort(args[0]) != self.sort(args[1]) {
                    return Err(TermError::Sort {
                        op: name,
                        detail: "operands must have the same sort",
                    });
                }
                Ok(Sort::Bool)
            }
            Op::Ult | Op::Ule | Op::Slt | Op::Sle => {
                arity("2", args.len() == 2)?;
                let width = bv(args[0])?;
                same(width, args[1])?;
                Ok(Sort::Bool)
            }
            Op::BoolAnd | Op::BoolOr | Op::BoolXor => {
                arity("2 to 1024", nary)?;
                for &arg in args {
                    boolean(arg)?;
                }
                Ok(Sort::Bool)
            }
            Op::BoolNot => {
                arity("1", args.len() == 1)?;
                boolean(args[0])?;
                Ok(Sort::Bool)
            }
            Op::Ite => {
                arity("3", args.len() == 3)?;
                boolean(args[0])?;
                if self.sort(args[1]) != self.sort(args[2]) {
                    return Err(TermError::Sort {
                        op: name,
                        detail: "both arms must have the same sort",
                    });
                }
                Ok(self.sort(args[1]))
            }
            Op::Apply(id) => {
                let decl = self
                    .ufs
                    .get(id.index())
                    .ok_or(TermError::UnknownFunction(id.raw()))?;
                arity("the declared count of", args.len() == decl.params.len())?;
                for (&arg, &param) in args.iter().zip(&decl.params) {
                    if self.sort(arg) != param {
                        return Err(TermError::Sort {
                            op: name,
                            detail: "argument sort differs from the declaration",
                        });
                    }
                }
                Ok(decl.result)
            }
        }
    }

    /// Interns `op(args)` with an already inferred sort, without rewriting.
    pub(super) fn intern_node(
        &mut self,
        op: Op,
        args: &[TermId],
        sort: Sort,
    ) -> Result<TermId, TermError> {
        self.intern(
            Key {
                op,
                args: Args::new(args),
            },
            sort,
        )
    }

    fn intern(&mut self, key: Key, sort: Sort) -> Result<TermId, TermError> {
        if let Some(&id) = self.table.get(&key) {
            return Ok(id);
        }
        if self.nodes.len() >= self.max_nodes as usize {
            return Err(self.node_budget());
        }
        if let Args::Heap(args) = &key.args {
            self.heap_bytes = self
                .heap_bytes
                .saturating_add(2 * args.len() * size_of::<TermId>());
        }
        let data = self.node_data(key.clone(), sort);
        let id = TermId::from_index(self.nodes.len());
        self.nodes.push(data);
        self.table.insert(key, id);
        Ok(id)
    }

    fn node_budget(&self) -> TermError {
        TermError::Budget {
            resource: BudgetResource::Nodes,
            limit: u64::from(self.max_nodes),
        }
    }

    fn node_data(&self, key: Key, sort: Sort) -> NodeData {
        let mut mixer = Mixer(HASH_SEED);
        let args = key.args.as_slice();
        self.encode_parts(key.op, sort, key.args.value(), args.len(), &mut mixer);
        let own_weight = u32::from(!matches!(
            key.op,
            Op::BvConst { .. } | Op::BoolConst(_) | Op::Extract { .. }
        ));
        let mut size = 1u32;
        let mut weight = own_weight;
        let mut nonlinear = u32::from(self.is_nonlinear(key.op, args));
        let mut depth = 0u32;
        let mut has_vars = matches!(key.op, Op::Var(_));
        for &arg in args {
            let child = self.node(arg);
            mixer.word(child.hash);
            size = size.saturating_add(child.size);
            weight = weight.saturating_add(child.weight);
            nonlinear = nonlinear.saturating_add(child.nonlinear);
            depth = depth.max(child.depth);
            has_vars |= child.has_vars;
        }
        NodeData {
            hash: mixer.finish(),
            size,
            weight,
            nonlinear,
            depth: depth.saturating_add(1),
            has_vars,
            key,
            sort,
        }
    }

    fn is_nonlinear(&self, op: Op, args: &[TermId]) -> bool {
        match op {
            Op::Mul => args.iter().filter(|&&arg| !self.is_const(arg)).count() >= 2,
            Op::UDiv
            | Op::URem
            | Op::SDiv
            | Op::SRem
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::RotL
            | Op::RotR => args.get(1).is_some_and(|&count| !self.is_const(count)),
            _ => false,
        }
    }
}

fn vec_bytes<T>(items: &Vec<T>) -> usize {
    items.capacity() * size_of::<T>()
}

/// Bytes std's hash table allocates for a `HashMap<K, V>` whose
/// [`capacity`](HashMap::capacity) is `capacity`. The table (hashbrown's
/// SwissTable) has a power of two of buckets, 7/8 of them usable once there
/// are 8 or more, so the capacity gives the bucket count back exactly while
/// nothing is removed, as in a pool. One allocation holds the buckets, each a
/// padded `(K, V)`, rounded up to the control alignment, then one control byte
/// per bucket and one trailing group of control bytes.
fn table_bytes<K, V>(capacity: usize) -> usize {
    const GROUP: usize = if cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
        16
    } else {
        8
    };
    let buckets = match capacity {
        0 => return 0,
        1..=7 => capacity + 1,
        _ => capacity / 7 * 8,
    };
    let align = GROUP.max(align_of::<(K, V)>());
    (buckets * size_of::<(K, V)>()).next_multiple_of(align) + buckets + GROUP
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(label: u32) -> VarOrigin {
        VarOrigin::Input { label }
    }

    #[test]
    fn sorts_reject_widths_outside_the_supported_range() {
        assert!(matches!(Sort::bv(0), Err(TermError::Width { width: 0 })));
        assert!(matches!(
            Sort::bv(129),
            Err(TermError::Width { width: 129 })
        ));
        assert_eq!(Sort::bv(128), Ok(Sort::Bv(128)));
        assert!(Sort::Bv(200).validate().is_err());
        let mut pool = TermPool::new();
        assert!(matches!(
            pool.bv_const(8, 0x100),
            Err(TermError::ConstantTooWide { .. })
        ));
        assert_eq!(
            pool.bv_const(128, u128::MAX).map(|id| pool.bv_value(id)),
            Ok(Some(u128::MAX))
        );
    }

    #[test]
    fn interning_shares_equal_nodes_and_keeps_variables_apart() {
        let mut pool = TermPool::new();
        let x = pool.var(Sort::Bv(32), input(0)).unwrap();
        let fresh = pool.fresh_var(Sort::Bv(32), input(0)).unwrap();
        assert_ne!(x, fresh);
        assert_eq!(pool.var(Sort::Bv(32), input(0)).unwrap(), x);
        let one = pool.bv_const(32, 1).unwrap();
        let a = pool.build_raw(Op::Add, &[x, one]).unwrap();
        let b = pool.build_raw(Op::Add, &[x, one]).unwrap();
        assert_eq!(a, b);
        assert_eq!(pool.bv_const(32, 1).unwrap(), one);
        assert_ne!(pool.bv_const(16, 1).unwrap(), one);
        assert_eq!(pool.size(a), 3);
        assert_eq!(pool.depth(a), 2);
        assert!(pool.has_vars(a));
        assert!(!pool.has_vars(one));
    }

    #[test]
    fn ill_formed_nodes_are_errors() {
        let mut pool = TermPool::new();
        let x = pool.var(Sort::Bv(8), input(0)).unwrap();
        let y = pool.var(Sort::Bv(16), input(1)).unwrap();
        let b = pool.var(Sort::Bool, input(2)).unwrap();
        assert!(matches!(
            pool.build_raw(Op::Add, &[x, y]),
            Err(TermError::Sort { .. })
        ));
        assert!(matches!(
            pool.build_raw(Op::Add, &[x]),
            Err(TermError::Arity { .. })
        ));
        assert!(matches!(
            pool.build_raw(Op::Not, &[b]),
            Err(TermError::Sort { .. })
        ));
        assert!(pool.build_raw(Op::Extract { hi: 8, lo: 0 }, &[x]).is_err());
        assert!(pool.build_raw(Op::Extract { hi: 2, lo: 3 }, &[x]).is_err());
        assert!(pool.build_raw(Op::ZeroExt { width: 4 }, &[x]).is_err());
        assert!(matches!(
            pool.build_raw(Op::Var(VarId(0)), &[]),
            Err(TermError::Leaf)
        ));
        let wide = pool.var(Sort::Bv(128), input(3)).unwrap();
        assert!(matches!(
            pool.build_raw(Op::Concat, &[wide, x]),
            Err(TermError::Width { width: 136 })
        ));
        let foreign = TermId::from_index(10_000);
        assert!(matches!(
            pool.build_raw(Op::Not, &[foreign]),
            Err(TermError::UnknownTerm(_))
        ));
        assert!(pool.declare_function("bad name", &[], Sort::Bool).is_err());
        let f = pool
            .declare_function("addss.w32.l0", &[Sort::Bv(32)], Sort::Bv(32))
            .unwrap();
        assert_eq!(
            pool.declare_function("addss.w32.l0", &[Sort::Bv(32)], Sort::Bv(32)),
            Ok(f)
        );
        assert!(
            pool.declare_function("addss.w32.l0", &[], Sort::Bv(32))
                .is_err()
        );
        assert!(pool.build_raw(Op::Apply(f), &[x]).is_err());
    }

    #[test]
    fn node_budget_overrun_is_an_error_not_a_panic() {
        let mut pool = TermPool::with_max_nodes(64);
        let x = pool.var(Sort::Bv(64), input(0)).unwrap();
        let mut term = x;
        let mut error = None;
        for _ in 0..1_000 {
            match pool.build_raw(Op::Add, &[term, x]) {
                Ok(next) => term = next,
                Err(err) => {
                    error = Some(err);
                    break;
                }
            }
        }
        assert_eq!(
            error,
            Some(TermError::Budget {
                resource: BudgetResource::Nodes,
                limit: 64
            })
        );
        assert_eq!(pool.len(), 64);
        assert!(matches!(
            pool.bv_const(64, 7),
            Err(TermError::Budget { .. })
        ));
        assert!(pool.fresh_var(Sort::Bool, input(1)).is_err());
        assert_eq!(
            TermPool::with_max_nodes(u32::MAX).max_nodes(),
            HARD_MAX_NODES
        );
    }

    fn canonical_chain(nodes: usize) -> TermPool {
        let mut chain = TermPool::with_max_nodes(HARD_MAX_NODES);
        let x = chain.var(Sort::Bv(64), input(0)).unwrap();
        let one = chain.bv_const(64, 1).unwrap();
        let mut term = x;
        while chain.len() < nodes {
            let square = chain.build(Op::Mul, &[term, term]).unwrap();
            term = chain.build(Op::Add, &[square, one]).unwrap();
        }
        chain
    }

    /// 64 variables, then distinct raw `xor` nodes of eight operands, which
    /// keep their operand lists on the heap.
    fn wide_xor_pool(nodes: usize) -> TermPool {
        let mut pool = TermPool::with_max_nodes(HARD_MAX_NODES);
        let vars: Vec<TermId> = (0..64)
            .map(|label| pool.var(Sort::Bv(32), input(label)).unwrap())
            .collect();
        let mut index = 0usize;
        while pool.len() < nodes {
            let args: Vec<TermId> = (0..8)
                .map(|i| match i {
                    0 => vars[index % 64],
                    1 => vars[(index / 64) % 64],
                    2 => vars[(index / 4096) % 64],
                    _ => vars[i % 64],
                })
                .collect();
            pool.build_raw(Op::Xor, &args).unwrap();
            index += 1;
        }
        pool
    }

    /// The reference figures were measured by a counting global allocator
    /// around these same constructions (the T09-P1 review measured the chain
    /// figures independently): an empty pool allocates nothing, the canonical
    /// chain holds 137.6 bytes per node at 200,000 nodes and 153.1 at 1M, and
    /// a pool of 8-operand nodes 201.7 at 200,000. The previous estimate,
    /// which priced a table entry at 37 bytes by capacity, gave 126.3 and
    /// 135.0 for the chain.
    #[test]
    fn bytes_per_node_match_what_the_allocator_measured() {
        assert_eq!(TermPool::new().memory_estimate(), 0);
        if !cfg!(target_arch = "x86_64") {
            return;
        }
        assert_eq!(size_of::<NodeData>(), 64);
        assert_eq!(size_of::<(Key, TermId)>(), 40, "a table bucket, padded");
        let pools = [
            ("canonical chain", canonical_chain(200_000), 137.6),
            ("canonical chain", canonical_chain(1_000_000), 153.1),
            ("8-operand xor", wide_xor_pool(200_000), 201.7),
        ];
        for (name, pool, measured) in pools {
            let bytes = pool.memory_estimate() as f64 / pool.len() as f64;
            println!("{name}, {} nodes: {bytes:.1} bytes per node", pool.len());
            assert!(
                (bytes - measured).abs() < 0.1,
                "{name}, {} nodes: estimate {bytes:.2} bytes per node, allocator {measured}",
                pool.len()
            );
        }
        assert_eq!(table_bytes::<u64, u64>(0), 0);
        assert_eq!(table_bytes::<u64, u64>(3), 4 * 16 + 4 + 16);
        assert_eq!(table_bytes::<u64, u64>(14), 16 * 16 + 16 + 16);
        assert_eq!(table_bytes::<(Key, TermId), ()>(229_376), 262_144 * 41 + 16);
    }

    #[test]
    fn term_order_is_total_and_independent_of_construction_order() {
        let mut first = TermPool::new();
        let mut second = TermPool::new();
        let a1 = first.var(Sort::Bv(8), input(0)).unwrap();
        let b1 = first.var(Sort::Bv(8), input(1)).unwrap();
        let b2 = second.var(Sort::Bv(8), input(1)).unwrap();
        let a2 = second.var(Sort::Bv(8), input(0)).unwrap();
        assert_eq!(first.structural_hash(a1), second.structural_hash(a2));
        assert_eq!(first.cmp_terms(a1, b1), second.cmp_terms(a2, b2));
        assert_eq!(first.cmp_terms(a1, b1), first.cmp_terms(b1, a1).reverse());
        assert_ne!(first.cmp_terms(a1, b1), Ordering::Equal);
        let n1 = first.build_raw(Op::Not, &[a1]).unwrap();
        let n2 = second.build_raw(Op::Not, &[a2]).unwrap();
        assert_eq!(first.structural_hash(n1), second.structural_hash(n2));
    }
}
