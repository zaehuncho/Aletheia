//! DAG interchange format and canonical hashes (T09 section 4.2).
//!
//! Terms are serialized as DAGs, never as expanded trees: an ordered list of
//! nodes in which every operand refers to an earlier node, plus the roots.
//! Constants are hex strings. The node order is canonical (post-order, operands
//! left to right), so equal terms from different pools export identical JSON.
//!
//! [`canonical_hash`] is SHA-256 over the same canonical node order in a stable
//! binary encoding, truncated to 128 bits, prefixed with
//! [`super::SCHEMA_VERSION`] and [`super::rewrite::REWRITE_VERSION`]. Variables
//! enter it by `(sort, origin, ordinal)`, never by pool id, so it is the
//! cross-pool key T10 and T12 use. An equal hash only nominates an equivalence
//! class; `prove_equivalent` (T09-M2) confirms it.
//!
//! Import validates everything: schema, sizes, operand order (which also rules
//! out cycles), sorts, field presence per operation, and hex syntax. Every
//! traversal is iterative.
//!
//! Parsing is bounded before anything is built. Deserialization streams the
//! JSON and stops as soon as a [`DagLimits`] count is passed: nodes, operand
//! references (per node and in total), variables, roots, and functions; strings
//! are capped at the longest valid value (a string with escapes is unescaped
//! into the parser's scratch buffer first, so it can use up to its own input
//! length before the cap rejects it), and unknown or duplicate fields are
//! rejected before their values are read. A hostile file therefore allocates
//! about as much as the pool it targets would hold, not a multiple of its own
//! size. Every `Deserialize` impl here applies these bounds, with the default
//! limits when called directly.

use super::rewrite::REWRITE_VERSION;
use super::term::{
    HARD_MAX_NODES, HavocReason, MAX_ARGS, MAX_FUNCTION_ARITY, MAX_FUNCTION_NAME, MAX_FUNCTIONS,
    Op, Sink, Sort, TermError, TermId, TermPool, UfId, VarId, VarOrigin,
};
use super::{SCHEMA_VERSION, hex128};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::marker::PhantomData;

/// Largest DAG JSON text [`from_json`] accepts.
pub const MAX_DAG_JSON_BYTES: usize = 256 * 1024 * 1024;
/// Average operand references per node that [`DagLimits`] allows. Flattening
/// caps n-ary nodes at 64 operands and most nodes have two or fewer, so real
/// DAGs stay far below it.
pub const MAX_OPERANDS_PER_NODE: usize = 8;
/// Longest `bv_const` value text: `0x` and 32 hex digits.
const MAX_VALUE_TEXT: usize = 34;

/// Counts that bound a DAG while it is parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagLimits {
    /// Most nodes; also the most variables and the most roots.
    pub max_nodes: usize,
    /// Most operand references across all nodes.
    pub max_operands: usize,
}

impl DagLimits {
    /// Limits for a pool of `max_nodes` nodes (at most [`HARD_MAX_NODES`]):
    /// that many nodes and [`MAX_OPERANDS_PER_NODE`] operands per node, plus
    /// room for one node of [`MAX_ARGS`] operands.
    pub fn for_max_nodes(max_nodes: u32) -> Self {
        let max_nodes = max_nodes.min(HARD_MAX_NODES) as usize;
        Self {
            max_nodes,
            max_operands: max_nodes * MAX_OPERANDS_PER_NODE + MAX_ARGS,
        }
    }

    /// Limits matching the node budget of `pool`.
    pub fn for_pool(pool: &TermPool) -> Self {
        Self::for_max_nodes(pool.max_nodes())
    }

    /// These limits with every count lowered to the hard caps of
    /// [`DagLimits::default`]. Parsing always applies it, so public fields
    /// set higher by hand do not lift the caps.
    pub fn clamped(self) -> Self {
        let hard = Self::default();
        Self {
            max_nodes: self.max_nodes.min(hard.max_nodes),
            max_operands: self.max_operands.min(hard.max_operands),
        }
    }
}

impl Default for DagLimits {
    /// The limits for [`HARD_MAX_NODES`].
    fn default() -> Self {
        Self::for_max_nodes(HARD_MAX_NODES)
    }
}

/// A serialized term DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dag {
    pub schema: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vars: Vec<DagVar>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<DagFunction>,
    pub nodes: Vec<DagNode>,
    pub roots: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DagVar {
    pub sort: Sort,
    pub origin: VarOrigin,
    pub ordinal: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DagFunction {
    pub name: String,
    pub params: Vec<Sort>,
    pub result: Sort,
}

/// Operation names, the same strings as [`Op::name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DagOp {
    BvConst,
    True,
    False,
    Var,
    Not,
    Neg,
    Add,
    Mul,
    And,
    Or,
    Xor,
    #[serde(rename = "udiv")]
    UDiv,
    #[serde(rename = "urem")]
    URem,
    #[serde(rename = "sdiv")]
    SDiv,
    #[serde(rename = "srem")]
    SRem,
    Shl,
    #[serde(rename = "lshr")]
    LShr,
    #[serde(rename = "ashr")]
    AShr,
    #[serde(rename = "rotl")]
    RotL,
    #[serde(rename = "rotr")]
    RotR,
    Extract,
    Concat,
    ZeroExt,
    SignExt,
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
    Apply,
}

/// One node. `args` index earlier nodes; the other fields appear only for the
/// operations that use them (`width` for `bv_const`, `zero_ext`, `sign_ext`;
/// `hi` and `lo` for `extract`; `value` for `bv_const`; `var` for `var`;
/// `function` for `apply`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DagNode {
    pub op: DagOp,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hi: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lo: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub var: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<u32>,
}

impl DagNode {
    fn new(op: DagOp, args: Vec<u32>) -> Self {
        Self {
            op,
            args,
            width: None,
            hi: None,
            lo: None,
            value: None,
            var: None,
            function: None,
        }
    }
}

/// How [`import`] builds nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    /// Intern every node exactly as written ([`TermPool::build_raw`]).
    Exact,
    /// Rebuild every node through the canonical rewrites ([`TermPool::build`]).
    Canonical,
}

#[derive(Debug, thiserror::Error)]
pub enum DagError {
    #[error("DAG schema {found} is not supported (expected {expected})")]
    Schema { found: u32, expected: u32 },
    #[error("DAG has {count} {what}, over the limit of {limit}")]
    TooLarge {
        what: &'static str,
        count: usize,
        limit: usize,
    },
    #[error("DAG node {index}: {reason}")]
    Node { index: usize, reason: &'static str },
    #[error("DAG node {index}: {source}")]
    Term { index: usize, source: TermError },
    #[error("DAG variable {index}: {source}")]
    Var { index: usize, source: TermError },
    #[error("DAG function {index}: {source}")]
    Function { index: usize, source: TermError },
    #[error("DAG root {index} refers to a missing node")]
    Root { index: usize },
    #[error("DAG JSON is {size} bytes, over the limit of {limit}")]
    JsonTooLarge { size: usize, limit: usize },
    /// Parsing stopped as soon as a [`DagLimits`] count was passed.
    #[error("DAG JSON has more than {limit} {what}")]
    TooMany { what: &'static str, limit: usize },
    #[error("DAG JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// A 128-bit canonical term hash, written as 32 lowercase hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CanonicalHash(pub [u8; 16]);

impl fmt::Display for CanonicalHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for CanonicalHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CanonicalHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let invalid = || serde::de::Error::custom("expected 32 hex digits");
        if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let mut bytes = [0u8; 16];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte =
                u8::from_str_radix(&text[2 * index..2 * index + 2], 16).map_err(|_| invalid())?;
        }
        Ok(Self(bytes))
    }
}

struct HashSink(Sha256);

impl Sink for HashSink {
    fn put(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

/// Post-order of the DAG under `roots`, operands left to right, each node once.
fn canonical_order(
    pool: &TermPool,
    roots: &[TermId],
) -> Result<(Vec<TermId>, HashMap<TermId, u32>), TermError> {
    let mut order = Vec::new();
    let mut index: HashMap<TermId, u32> = HashMap::new();
    let mut stack: Vec<(TermId, bool)> = Vec::new();
    for &root in roots {
        pool.check(root)?;
        stack.push((root, false));
        while let Some((term, expanded)) = stack.pop() {
            if index.contains_key(&term) {
                continue;
            }
            let args = pool.args(term);
            if !expanded && !args.is_empty() {
                stack.push((term, true));
                for &arg in args.iter().rev() {
                    if !index.contains_key(&arg) {
                        stack.push((arg, false));
                    }
                }
                continue;
            }
            index.insert(term, order.len() as u32);
            order.push(term);
        }
    }
    Ok((order, index))
}

/// SHA-256 of the canonical DAG encoding of `root`, truncated to 128 bits.
pub fn canonical_hash(pool: &TermPool, root: TermId) -> Result<CanonicalHash, TermError> {
    let (order, index) = canonical_order(pool, &[root])?;
    let mut sink = HashSink(Sha256::new());
    sink.put(b"aletheia.sym.dag\0");
    sink.put(&SCHEMA_VERSION.to_le_bytes());
    sink.put(&REWRITE_VERSION.to_le_bytes());
    sink.put(&(order.len() as u64).to_le_bytes());
    for &term in &order {
        pool.encode_local(term, &mut sink);
        for arg in pool.args(term) {
            sink.put(&index[arg].to_le_bytes());
        }
    }
    let digest = sink.0.finalize();
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&digest[..16]);
    Ok(CanonicalHash(hash))
}

impl TermPool {
    /// See [`canonical_hash`].
    pub fn canonical_hash(&self, root: TermId) -> Result<CanonicalHash, TermError> {
        canonical_hash(self, root)
    }
}

fn dag_op(op: Op) -> DagOp {
    match op {
        Op::BvConst { .. } => DagOp::BvConst,
        Op::BoolConst(true) => DagOp::True,
        Op::BoolConst(false) => DagOp::False,
        Op::Var(_) => DagOp::Var,
        Op::Not => DagOp::Not,
        Op::Neg => DagOp::Neg,
        Op::Add => DagOp::Add,
        Op::Mul => DagOp::Mul,
        Op::And => DagOp::And,
        Op::Or => DagOp::Or,
        Op::Xor => DagOp::Xor,
        Op::UDiv => DagOp::UDiv,
        Op::URem => DagOp::URem,
        Op::SDiv => DagOp::SDiv,
        Op::SRem => DagOp::SRem,
        Op::Shl => DagOp::Shl,
        Op::LShr => DagOp::LShr,
        Op::AShr => DagOp::AShr,
        Op::RotL => DagOp::RotL,
        Op::RotR => DagOp::RotR,
        Op::Extract { .. } => DagOp::Extract,
        Op::Concat => DagOp::Concat,
        Op::ZeroExt { .. } => DagOp::ZeroExt,
        Op::SignExt { .. } => DagOp::SignExt,
        Op::Eq => DagOp::Eq,
        Op::Ult => DagOp::Ult,
        Op::Ule => DagOp::Ule,
        Op::Slt => DagOp::Slt,
        Op::Sle => DagOp::Sle,
        Op::BoolAnd => DagOp::BoolAnd,
        Op::BoolOr => DagOp::BoolOr,
        Op::BoolXor => DagOp::BoolXor,
        Op::BoolNot => DagOp::BoolNot,
        Op::Ite => DagOp::Ite,
        Op::Apply(_) => DagOp::Apply,
    }
}

/// Operations without payload fields.
fn plain_op(op: DagOp) -> Option<Op> {
    Some(match op {
        DagOp::Not => Op::Not,
        DagOp::Neg => Op::Neg,
        DagOp::Add => Op::Add,
        DagOp::Mul => Op::Mul,
        DagOp::And => Op::And,
        DagOp::Or => Op::Or,
        DagOp::Xor => Op::Xor,
        DagOp::UDiv => Op::UDiv,
        DagOp::URem => Op::URem,
        DagOp::SDiv => Op::SDiv,
        DagOp::SRem => Op::SRem,
        DagOp::Shl => Op::Shl,
        DagOp::LShr => Op::LShr,
        DagOp::AShr => Op::AShr,
        DagOp::RotL => Op::RotL,
        DagOp::RotR => Op::RotR,
        DagOp::Concat => Op::Concat,
        DagOp::Eq => Op::Eq,
        DagOp::Ult => Op::Ult,
        DagOp::Ule => Op::Ule,
        DagOp::Slt => Op::Slt,
        DagOp::Sle => Op::Sle,
        DagOp::BoolAnd => Op::BoolAnd,
        DagOp::BoolOr => Op::BoolOr,
        DagOp::BoolXor => Op::BoolXor,
        DagOp::BoolNot => Op::BoolNot,
        DagOp::Ite => Op::Ite,
        DagOp::BvConst
        | DagOp::True
        | DagOp::False
        | DagOp::Var
        | DagOp::Extract
        | DagOp::ZeroExt
        | DagOp::SignExt
        | DagOp::Apply => return None,
    })
}

/// Serializes the DAG under `roots` in canonical node order.
pub fn export(pool: &TermPool, roots: &[TermId]) -> Result<Dag, TermError> {
    let (order, index) = canonical_order(pool, roots)?;
    let mut vars = Vec::new();
    let mut var_slots: HashMap<VarId, u32> = HashMap::new();
    let mut functions = Vec::new();
    let mut function_slots: HashMap<UfId, u32> = HashMap::new();
    let mut nodes = Vec::with_capacity(order.len());
    for &term in &order {
        let op = pool.op(term);
        let args = pool.args(term).iter().map(|arg| index[arg]).collect();
        let mut node = DagNode::new(dag_op(op), args);
        match op {
            Op::BvConst { width } => {
                node.width = Some(width);
                node.value = Some(hex128::format(pool.bv_value(term).unwrap_or(0)));
            }
            Op::Var(var) => {
                let slot = match var_slots.get(&var) {
                    Some(&slot) => slot,
                    None => {
                        let info = pool
                            .var_info(var)
                            .ok_or(TermError::UnknownTerm(term.raw()))?;
                        vars.push(DagVar {
                            sort: info.sort,
                            origin: info.origin,
                            ordinal: info.ordinal,
                        });
                        let slot = (vars.len() - 1) as u32;
                        var_slots.insert(var, slot);
                        slot
                    }
                };
                node.var = Some(slot);
            }
            Op::Extract { hi, lo } => {
                node.hi = Some(hi);
                node.lo = Some(lo);
            }
            Op::ZeroExt { width } | Op::SignExt { width } => node.width = Some(width),
            Op::Apply(id) => {
                let slot = match function_slots.get(&id) {
                    Some(&slot) => slot,
                    None => {
                        let decl = pool
                            .function(id)
                            .ok_or(TermError::UnknownFunction(id.raw()))?;
                        functions.push(DagFunction {
                            name: decl.name.clone(),
                            params: decl.params.clone(),
                            result: decl.result,
                        });
                        let slot = (functions.len() - 1) as u32;
                        function_slots.insert(id, slot);
                        slot
                    }
                };
                node.function = Some(slot);
            }
            _ => {}
        }
        nodes.push(node);
    }
    Ok(Dag {
        schema: SCHEMA_VERSION,
        vars,
        functions,
        nodes,
        roots: roots.iter().map(|root| index[root]).collect(),
    })
}

pub fn to_json(dag: &Dag) -> Result<String, DagError> {
    Ok(serde_json::to_string(dag)?)
}

/// Parses DAG JSON of at most [`MAX_DAG_JSON_BYTES`] under the default
/// [`DagLimits`]. Call [`import`] to validate the contents.
pub fn from_json(text: &str) -> Result<Dag, DagError> {
    from_json_with_limits(text, DagLimits::default())
}

/// Parses DAG JSON, stopping with [`DagError::TooMany`] as soon as a count in
/// `limits` is passed; [`DagLimits::for_pool`] matches a target pool. Limits
/// above the hard caps are [clamped](DagLimits::clamped).
pub fn from_json_with_limits(text: &str, limits: DagLimits) -> Result<Dag, DagError> {
    from_json_capped(text, MAX_DAG_JSON_BYTES, limits)
}

fn from_json_capped(text: &str, max_bytes: usize, limits: DagLimits) -> Result<Dag, DagError> {
    if text.len() > max_bytes {
        return Err(DagError::JsonTooLarge {
            size: text.len(),
            limit: max_bytes,
        });
    }
    let mut budget = ParseBudget::new(limits);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let parsed = DagSeed(&mut budget)
        .deserialize(&mut deserializer)
        .and_then(|dag| deserializer.end().map(|()| dag));
    parsed.map_err(|error| match budget.exceeded {
        Some((what, limit)) => DagError::TooMany { what, limit },
        None => DagError::Json(error),
    })
}

/// What a parse may still allocate, and which limit stopped it.
struct ParseBudget {
    limits: DagLimits,
    operands: usize,
    exceeded: Option<(&'static str, usize)>,
}

impl ParseBudget {
    fn new(limits: DagLimits) -> Self {
        Self {
            limits: limits.clamped(),
            operands: 0,
            exceeded: None,
        }
    }

    fn exceed<E: de::Error>(&mut self, what: &'static str, limit: usize) -> E {
        self.exceeded = Some((what, limit));
        E::custom(format_args!("more than {limit} {what}"))
    }
}

/// Fails on a repeated field before its value is read.
fn once<T, E: de::Error>(slot: &Option<T>, name: &'static str) -> Result<(), E> {
    match slot {
        Some(_) => Err(E::duplicate_field(name)),
        None => Ok(()),
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum DagField {
    Schema,
    Vars,
    Functions,
    Nodes,
    Roots,
}

const DAG_FIELDS: &[&str] = &["schema", "vars", "functions", "nodes", "roots"];

struct DagSeed<'a>(&'a mut ParseBudget);

impl<'de> DeserializeSeed<'de> for DagSeed<'_> {
    type Value = Dag;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Dag, D::Error> {
        deserializer.deserialize_struct("Dag", DAG_FIELDS, self)
    }
}

impl<'de> Visitor<'de> for DagSeed<'_> {
    type Value = Dag;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a DAG object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Dag, A::Error> {
        let budget = self.0;
        let max_nodes = budget.limits.max_nodes;
        let (mut schema, mut vars, mut functions, mut nodes, mut roots) =
            (None, None, None, None, None);
        while let Some(field) = map.next_key::<DagField>()? {
            match field {
                DagField::Schema => {
                    once(&schema, "schema")?;
                    schema = Some(map.next_value::<u32>()?);
                }
                DagField::Vars => {
                    once(&vars, "vars")?;
                    vars = Some(map.next_value_seed(Bounded::new(
                        &mut *budget,
                        "variables",
                        max_nodes,
                    ))?);
                }
                DagField::Functions => {
                    once(&functions, "functions")?;
                    let seed = Bounded::new(&mut *budget, "functions", MAX_FUNCTIONS);
                    functions = Some(map.next_value_seed(seed)?);
                }
                DagField::Nodes => {
                    once(&nodes, "nodes")?;
                    nodes = Some(map.next_value_seed(NodesSeed(&mut *budget))?);
                }
                DagField::Roots => {
                    once(&roots, "roots")?;
                    roots = Some(map.next_value_seed(Bounded::new(
                        &mut *budget,
                        "roots",
                        max_nodes,
                    ))?);
                }
            }
        }
        Ok(Dag {
            schema: schema.ok_or_else(|| de::Error::missing_field("schema"))?,
            vars: vars.unwrap_or_default(),
            functions: functions.unwrap_or_default(),
            nodes: nodes.ok_or_else(|| de::Error::missing_field("nodes"))?,
            roots: roots.ok_or_else(|| de::Error::missing_field("roots"))?,
        })
    }
}

impl<'de> Deserialize<'de> for Dag {
    /// Parses under the default [`DagLimits`].
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        DagSeed(&mut ParseBudget::new(DagLimits::default())).deserialize(deserializer)
    }
}

/// An array of at most `limit` elements.
struct Bounded<'a, T> {
    budget: &'a mut ParseBudget,
    what: &'static str,
    limit: usize,
    element: PhantomData<T>,
}

impl<'a, T> Bounded<'a, T> {
    fn new(budget: &'a mut ParseBudget, what: &'static str, limit: usize) -> Self {
        Self {
            budget,
            what,
            limit,
            element: PhantomData,
        }
    }
}

impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for Bounded<'_, T> {
    type Value = Vec<T>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Vec<T>, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for Bounded<'_, T> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "an array of at most {} {}",
            self.limit, self.what
        )
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
        let mut out = Vec::new();
        while let Some(element) = seq.next_element::<T>()? {
            if out.len() >= self.limit {
                return Err(self.budget.exceed(self.what, self.limit));
            }
            out.push(element);
        }
        Ok(out)
    }
}

/// The node array, charged against the node and operand limits.
struct NodesSeed<'a>(&'a mut ParseBudget);

impl<'de> DeserializeSeed<'de> for NodesSeed<'_> {
    type Value = Vec<DagNode>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Vec<DagNode>, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for NodesSeed<'_> {
    type Value = Vec<DagNode>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of DAG nodes")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<DagNode>, A::Error> {
        let budget = self.0;
        let limit = budget.limits.max_nodes;
        let mut nodes = Vec::new();
        loop {
            if nodes.len() >= limit {
                // One more element would pass the limit: read nothing more.
                return match seq.next_element::<de::IgnoredAny>()? {
                    Some(_) => Err(budget.exceed("nodes", limit)),
                    None => Ok(nodes),
                };
            }
            match seq.next_element_seed(NodeSeed(&mut *budget))? {
                Some(node) => nodes.push(node),
                None => return Ok(nodes),
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum NodeField {
    Op,
    Args,
    Width,
    Hi,
    Lo,
    Value,
    Var,
    Function,
}

const NODE_FIELDS: &[&str] = &[
    "op", "args", "width", "hi", "lo", "value", "var", "function",
];

struct NodeSeed<'a>(&'a mut ParseBudget);

impl<'de> DeserializeSeed<'de> for NodeSeed<'_> {
    type Value = DagNode;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<DagNode, D::Error> {
        deserializer.deserialize_struct("DagNode", NODE_FIELDS, self)
    }
}

impl<'de> Visitor<'de> for NodeSeed<'_> {
    type Value = DagNode;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a DAG node object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DagNode, A::Error> {
        let budget = self.0;
        let mut op = None;
        let mut args = None;
        let (mut width, mut hi, mut lo, mut var, mut function) = (None, None, None, None, None);
        let mut value = None;
        while let Some(field) = map.next_key::<NodeField>()? {
            match field {
                NodeField::Op => {
                    once(&op, "op")?;
                    op = Some(map.next_value::<DagOp>()?);
                }
                NodeField::Args => {
                    once(&args, "args")?;
                    args = Some(map.next_value_seed(OperandsSeed(&mut *budget))?);
                }
                NodeField::Width => {
                    once(&width, "width")?;
                    width = Some(map.next_value::<Option<u8>>()?);
                }
                NodeField::Hi => {
                    once(&hi, "hi")?;
                    hi = Some(map.next_value::<Option<u8>>()?);
                }
                NodeField::Lo => {
                    once(&lo, "lo")?;
                    lo = Some(map.next_value::<Option<u8>>()?);
                }
                NodeField::Value => {
                    once(&value, "value")?;
                    value = Some(map.next_value_seed(OptionalText {
                        what: "bv_const value",
                        max: MAX_VALUE_TEXT,
                    })?);
                }
                NodeField::Var => {
                    once(&var, "var")?;
                    var = Some(map.next_value::<Option<u32>>()?);
                }
                NodeField::Function => {
                    once(&function, "function")?;
                    function = Some(map.next_value::<Option<u32>>()?);
                }
            }
        }
        Ok(DagNode {
            op: op.ok_or_else(|| de::Error::missing_field("op"))?,
            args: args.unwrap_or_default(),
            width: width.flatten(),
            hi: hi.flatten(),
            lo: lo.flatten(),
            value: value.flatten(),
            var: var.flatten(),
            function: function.flatten(),
        })
    }
}

impl<'de> Deserialize<'de> for DagNode {
    /// Parses one node of at most [`MAX_ARGS`] operands.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let limits = DagLimits {
            max_nodes: 1,
            max_operands: MAX_ARGS,
        };
        NodeSeed(&mut ParseBudget::new(limits)).deserialize(deserializer)
    }
}

/// The operand list of one node, charged against the operand limits.
struct OperandsSeed<'a>(&'a mut ParseBudget);

impl<'de> DeserializeSeed<'de> for OperandsSeed<'_> {
    type Value = Vec<u32>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Vec<u32>, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for OperandsSeed<'_> {
    type Value = Vec<u32>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of node indices")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u32>, A::Error> {
        let budget = self.0;
        let mut args = Vec::new();
        while let Some(arg) = seq.next_element::<u32>()? {
            if args.len() >= MAX_ARGS {
                return Err(budget.exceed("operands in one node", MAX_ARGS));
            }
            if budget.operands >= budget.limits.max_operands {
                let limit = budget.limits.max_operands;
                return Err(budget.exceed("operands", limit));
            }
            budget.operands += 1;
            args.push(arg);
        }
        Ok(args)
    }
}

/// A string of at most `max` bytes, or null.
struct OptionalText {
    what: &'static str,
    max: usize,
}

impl<'de> DeserializeSeed<'de> for OptionalText {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for OptionalText {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "a {} of at most {} bytes", self.what, self.max)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer
            .deserialize_str(Text {
                what: self.what,
                max: self.max,
            })
            .map(Some)
    }
}

/// A string of at most `max` bytes, checked before it is copied into the
/// result. A string with escapes is unescaped into serde_json's scratch buffer
/// before this check sees it, so it can take scratch memory up to its own
/// length in the input before it is rejected.
struct Text {
    what: &'static str,
    max: usize,
}

impl<'de> Visitor<'de> for Text {
    type Value = String;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "a {} of at most {} bytes", self.what, self.max)
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<String, E> {
        if text.len() > self.max {
            return Err(E::custom(format_args!(
                "{} is longer than {} bytes",
                self.what, self.max
            )));
        }
        Ok(text.to_owned())
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum VarField {
    Sort,
    Origin,
    Ordinal,
}

impl<'de> Deserialize<'de> for DagVar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct VarVisitor;

        impl<'de> Visitor<'de> for VarVisitor {
            type Value = DagVar;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a DAG variable object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DagVar, A::Error> {
                let (mut sort, mut origin, mut ordinal) = (None, None, None);
                while let Some(field) = map.next_key::<VarField>()? {
                    match field {
                        VarField::Sort => {
                            once(&sort, "sort")?;
                            sort = Some(map.next_value::<Sort>()?);
                        }
                        VarField::Origin => {
                            once(&origin, "origin")?;
                            origin = Some(map.next_value_seed(OriginSeed)?);
                        }
                        VarField::Ordinal => {
                            once(&ordinal, "ordinal")?;
                            ordinal = Some(map.next_value::<u32>()?);
                        }
                    }
                }
                Ok(DagVar {
                    sort: sort.ok_or_else(|| de::Error::missing_field("sort"))?,
                    origin: origin.ok_or_else(|| de::Error::missing_field("origin"))?,
                    ordinal: ordinal.ok_or_else(|| de::Error::missing_field("ordinal"))?,
                })
            }
        }

        deserializer.deserialize_struct("DagVar", &["sort", "origin", "ordinal"], VarVisitor)
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum OriginField {
    Kind,
    Index,
    Lane,
    Flag,
    Region,
    Offset,
    Width,
    At,
    Reason,
    Label,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OriginKind {
    EntryRegister,
    EntryXmm,
    EntryMask,
    EntryMxcsr,
    EntryFlag,
    EntryMemory,
    Load,
    CallResult,
    Havoc,
    UndefinedFlag,
    Input,
}

const ORIGIN_FIELDS: &[&str] = &[
    "kind", "index", "lane", "flag", "region", "offset", "width", "at", "reason", "label",
];

/// A [`VarOrigin`] read field by field. The derived, internally tagged form
/// would buffer the whole object, unknown fields included, before looking at
/// `kind`; this reads only the known scalar fields, in any order, and rejects
/// anything else at once.
struct OriginSeed;

impl<'de> DeserializeSeed<'de> for OriginSeed {
    type Value = VarOrigin;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<VarOrigin, D::Error> {
        deserializer.deserialize_struct("VarOrigin", ORIGIN_FIELDS, self)
    }
}

impl<'de> Visitor<'de> for OriginSeed {
    type Value = VarOrigin;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a variable origin object with a kind")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<VarOrigin, A::Error> {
        let mut kind: Option<OriginKind> = None;
        let (mut index, mut lane, mut flag, mut width) = (None, None, None, None);
        let (mut region, mut label) = (None::<u32>, None::<u32>);
        let mut offset = None::<i64>;
        let mut at = None::<u64>;
        let mut reason = None::<HavocReason>;
        let mut present = Vec::new();
        while let Some(field) = map.next_key::<OriginField>()? {
            let name = match field {
                OriginField::Kind => {
                    once(&kind, "kind")?;
                    kind = Some(map.next_value()?);
                    continue;
                }
                OriginField::Index => {
                    once(&index, "index")?;
                    index = Some(map.next_value::<u8>()?);
                    "index"
                }
                OriginField::Lane => {
                    once(&lane, "lane")?;
                    lane = Some(map.next_value::<u8>()?);
                    "lane"
                }
                OriginField::Flag => {
                    once(&flag, "flag")?;
                    flag = Some(map.next_value::<u8>()?);
                    "flag"
                }
                OriginField::Width => {
                    once(&width, "width")?;
                    width = Some(map.next_value::<u8>()?);
                    "width"
                }
                OriginField::Region => {
                    once(&region, "region")?;
                    region = Some(map.next_value()?);
                    "region"
                }
                OriginField::Label => {
                    once(&label, "label")?;
                    label = Some(map.next_value()?);
                    "label"
                }
                OriginField::Offset => {
                    once(&offset, "offset")?;
                    offset = Some(map.next_value()?);
                    "offset"
                }
                OriginField::At => {
                    once(&at, "at")?;
                    at = Some(map.next_value()?);
                    "at"
                }
                OriginField::Reason => {
                    once(&reason, "reason")?;
                    reason = Some(map.next_value()?);
                    "reason"
                }
            };
            present.push(name);
        }
        let kind = kind.ok_or_else(|| de::Error::missing_field("kind"))?;
        let (origin, expected): (Option<VarOrigin>, &'static [&'static str]) = match kind {
            OriginKind::EntryRegister => (
                index.map(|index| VarOrigin::EntryRegister { index }),
                &["index"],
            ),
            OriginKind::EntryXmm => (
                index
                    .zip(lane)
                    .map(|(index, lane)| VarOrigin::EntryXmm { index, lane }),
                &["index", "lane"],
            ),
            OriginKind::EntryMask => (
                index.map(|index| VarOrigin::EntryMask { index }),
                &["index"],
            ),
            OriginKind::EntryMxcsr => (Some(VarOrigin::EntryMxcsr), &[]),
            OriginKind::EntryFlag => (flag.map(|flag| VarOrigin::EntryFlag { flag }), &["flag"]),
            OriginKind::EntryMemory => (
                region
                    .zip(offset)
                    .zip(width)
                    .map(|((region, offset), width)| VarOrigin::EntryMemory {
                        region,
                        offset,
                        width,
                    }),
                &["region", "offset", "width"],
            ),
            OriginKind::Load => (at.map(|at| VarOrigin::Load { at }), &["at"]),
            OriginKind::CallResult => (at.map(|at| VarOrigin::CallResult { at }), &["at"]),
            OriginKind::Havoc => (
                at.zip(reason)
                    .map(|(at, reason)| VarOrigin::Havoc { at, reason }),
                &["at", "reason"],
            ),
            OriginKind::UndefinedFlag => (
                at.zip(flag)
                    .map(|(at, flag)| VarOrigin::UndefinedFlag { at, flag }),
                &["at", "flag"],
            ),
            OriginKind::Input => (label.map(|label| VarOrigin::Input { label }), &["label"]),
        };
        if let Some(stray) = present
            .iter()
            .copied()
            .find(|name| !expected.contains(name))
        {
            return Err(de::Error::unknown_field(stray, expected));
        }
        origin.ok_or_else(|| {
            let missing = expected
                .iter()
                .copied()
                .find(|name| !present.contains(name))
                .unwrap_or("kind");
            de::Error::missing_field(missing)
        })
    }
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum FunctionField {
    Name,
    Params,
    Result,
}

/// The parameter sorts of one function, at most [`MAX_FUNCTION_ARITY`].
struct ParamsSeed;

impl<'de> DeserializeSeed<'de> for ParamsSeed {
    type Value = Vec<Sort>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Vec<Sort>, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ParamsSeed {
    type Value = Vec<Sort>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "at most {MAX_FUNCTION_ARITY} parameter sorts")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<Sort>, A::Error> {
        let mut params = Vec::new();
        while let Some(sort) = seq.next_element::<Sort>()? {
            if params.len() >= MAX_FUNCTION_ARITY {
                return Err(de::Error::custom(format_args!(
                    "a function has more than {MAX_FUNCTION_ARITY} parameters"
                )));
            }
            params.push(sort);
        }
        Ok(params)
    }
}

impl<'de> Deserialize<'de> for DagFunction {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FunctionVisitor;

        impl<'de> Visitor<'de> for FunctionVisitor {
            type Value = DagFunction;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a DAG function object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DagFunction, A::Error> {
                let (mut name, mut params, mut result) = (None, None, None);
                while let Some(field) = map.next_key::<FunctionField>()? {
                    match field {
                        FunctionField::Name => {
                            once(&name, "name")?;
                            let text = Text {
                                what: "function name",
                                max: MAX_FUNCTION_NAME,
                            };
                            name = Some(map.next_value_seed(TextSeed(text))?);
                        }
                        FunctionField::Params => {
                            once(&params, "params")?;
                            params = Some(map.next_value_seed(ParamsSeed)?);
                        }
                        FunctionField::Result => {
                            once(&result, "result")?;
                            result = Some(map.next_value::<Sort>()?);
                        }
                    }
                }
                Ok(DagFunction {
                    name: name.ok_or_else(|| de::Error::missing_field("name"))?,
                    params: params.ok_or_else(|| de::Error::missing_field("params"))?,
                    result: result.ok_or_else(|| de::Error::missing_field("result"))?,
                })
            }
        }

        deserializer.deserialize_struct(
            "DagFunction",
            &["name", "params", "result"],
            FunctionVisitor,
        )
    }
}

/// A required string of bounded length.
struct TextSeed(Text);

impl<'de> DeserializeSeed<'de> for TextSeed {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_str(self.0)
    }
}

const FIELD_WIDTH: u8 = 1;
const FIELD_HI: u8 = 2;
const FIELD_LO: u8 = 4;
const FIELD_VALUE: u8 = 8;
const FIELD_VAR: u8 = 16;
const FIELD_FUNCTION: u8 = 32;

fn present_fields(node: &DagNode) -> u8 {
    let mut fields = 0;
    let flags = [
        (node.width.is_some(), FIELD_WIDTH),
        (node.hi.is_some(), FIELD_HI),
        (node.lo.is_some(), FIELD_LO),
        (node.value.is_some(), FIELD_VALUE),
        (node.var.is_some(), FIELD_VAR),
        (node.function.is_some(), FIELD_FUNCTION),
    ];
    for (present, flag) in flags {
        if present {
            fields |= flag;
        }
    }
    fields
}

/// Builds the DAG's nodes into `pool` and returns its roots.
pub fn import(pool: &mut TermPool, dag: &Dag, mode: ImportMode) -> Result<Vec<TermId>, DagError> {
    if dag.schema != SCHEMA_VERSION {
        return Err(DagError::Schema {
            found: dag.schema,
            expected: SCHEMA_VERSION,
        });
    }
    let limits = [
        ("nodes", dag.nodes.len(), HARD_MAX_NODES as usize),
        ("variables", dag.vars.len(), dag.nodes.len()),
        ("functions", dag.functions.len(), MAX_FUNCTIONS),
        ("roots", dag.roots.len(), dag.nodes.len()),
    ];
    for (what, count, limit) in limits {
        if count > limit {
            return Err(DagError::TooLarge { what, count, limit });
        }
    }
    let mut functions = Vec::with_capacity(dag.functions.len());
    for (index, function) in dag.functions.iter().enumerate() {
        let id = pool
            .declare_function(&function.name, &function.params, function.result)
            .map_err(|source| DagError::Function { index, source })?;
        functions.push(id);
    }
    let mut vars = Vec::with_capacity(dag.vars.len());
    for (index, var) in dag.vars.iter().enumerate() {
        let term = pool
            .var_with_ordinal(var.sort, var.origin, var.ordinal)
            .map_err(|source| DagError::Var { index, source })?;
        vars.push(term);
    }
    let mut ids = Vec::with_capacity(dag.nodes.len());
    for (index, node) in dag.nodes.iter().enumerate() {
        let id = import_node(pool, node, index, &ids, &vars, &functions, mode)?;
        ids.push(id);
    }
    dag.roots
        .iter()
        .enumerate()
        .map(|(index, &root)| {
            ids.get(root as usize)
                .copied()
                .ok_or(DagError::Root { index })
        })
        .collect()
}

fn import_node(
    pool: &mut TermPool,
    node: &DagNode,
    index: usize,
    ids: &[TermId],
    vars: &[TermId],
    functions: &[UfId],
    mode: ImportMode,
) -> Result<TermId, DagError> {
    let bad = |reason: &'static str| DagError::Node { index, reason };
    let built = |result: Result<TermId, TermError>| {
        result.map_err(|source| DagError::Term { index, source })
    };
    if node.args.len() > MAX_ARGS {
        return Err(bad("too many operands"));
    }
    let mut args = Vec::with_capacity(node.args.len());
    for &arg in &node.args {
        let arg = arg as usize;
        if arg >= index {
            return Err(bad("an operand must refer to an earlier node"));
        }
        args.push(ids[arg]);
    }
    let allowed = match node.op {
        DagOp::BvConst => FIELD_WIDTH | FIELD_VALUE,
        DagOp::Var => FIELD_VAR,
        DagOp::Extract => FIELD_HI | FIELD_LO,
        DagOp::ZeroExt | DagOp::SignExt => FIELD_WIDTH,
        DagOp::Apply => FIELD_FUNCTION,
        _ => 0,
    };
    if present_fields(node) & !allowed != 0 {
        return Err(bad("a field does not belong to this operation"));
    }
    let leaf = matches!(
        node.op,
        DagOp::BvConst | DagOp::True | DagOp::False | DagOp::Var
    );
    if leaf && !args.is_empty() {
        return Err(bad("constants and variables take no operands"));
    }
    let op = match node.op {
        DagOp::BvConst => {
            let width = node.width.ok_or(bad("bv_const needs a width"))?;
            let value = node
                .value
                .as_deref()
                .and_then(hex128::parse)
                .ok_or(bad("bv_const needs a value of 0x and 1 to 32 hex digits"))?;
            return built(pool.bv_const(width, value));
        }
        DagOp::True | DagOp::False => return built(pool.bool_const(node.op == DagOp::True)),
        DagOp::Var => {
            let slot = node.var.ok_or(bad("var needs a variable index"))?;
            return vars
                .get(slot as usize)
                .copied()
                .ok_or(bad("variable index out of range"));
        }
        DagOp::Extract => Op::Extract {
            hi: node.hi.ok_or(bad("extract needs hi"))?,
            lo: node.lo.ok_or(bad("extract needs lo"))?,
        },
        DagOp::ZeroExt => Op::ZeroExt {
            width: node.width.ok_or(bad("zero_ext needs a width"))?,
        },
        DagOp::SignExt => Op::SignExt {
            width: node.width.ok_or(bad("sign_ext needs a width"))?,
        },
        DagOp::Apply => {
            let slot = node.function.ok_or(bad("apply needs a function index"))?;
            Op::Apply(
                functions
                    .get(slot as usize)
                    .copied()
                    .ok_or(bad("function index out of range"))?,
            )
        }
        other => plain_op(other).ok_or(bad("unsupported operation"))?,
    };
    built(match mode {
        ImportMode::Exact => pool.build_raw(op, &args),
        ImportMode::Canonical => pool.build(op, &args),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sym::eval::{Assignment, Program};
    use crate::sym::rewrite::RewriteBudget;
    use crate::sym::rewrite::tests::RawTerms;

    #[test]
    fn dag_json_round_trips_and_hashes_agree_across_pools() {
        let mut pool = TermPool::with_max_nodes(HARD_MAX_NODES);
        let mut raw = RawTerms::new(&mut pool, 0xDA6);
        let roots: Vec<TermId> = (0..400)
            .map(|_| {
                let sort = raw.random_sort();
                raw.term(&mut pool, sort, 5)
            })
            .collect();
        let dag = export(&pool, &roots).unwrap();
        let json = to_json(&dag).unwrap();
        let parsed = from_json(&json).unwrap();
        assert_eq!(parsed, dag);

        let mut copy = TermPool::with_max_nodes(HARD_MAX_NODES);
        let copied = import(&mut copy, &parsed, ImportMode::Exact).unwrap();
        let again = export(&copy, &copied).unwrap();
        assert_eq!(again, dag);
        assert_eq!(to_json(&again).unwrap(), json);
        for (&original, &imported) in roots.iter().zip(&copied) {
            assert_eq!(
                canonical_hash(&pool, original).unwrap(),
                canonical_hash(&copy, imported).unwrap()
            );
        }

        let budget = RewriteBudget::default();
        let mut canonical = TermPool::with_max_nodes(HARD_MAX_NODES);
        let rebuilt = import(&mut canonical, &parsed, ImportMode::Canonical).unwrap();
        for (&original, &imported) in roots.iter().zip(&rebuilt) {
            let expected = pool.simplify(original, &budget).unwrap().term;
            let finished = canonical.simplify(imported, &budget).unwrap().term;
            assert_eq!(
                canonical_hash(&pool, expected).unwrap(),
                canonical_hash(&canonical, finished).unwrap()
            );
        }

        let hash = canonical_hash(&pool, roots[0]).unwrap();
        let text = serde_json::to_string(&hash).unwrap();
        assert_eq!(text.len(), 34);
        assert_eq!(serde_json::from_str::<CanonicalHash>(&text).unwrap(), hash);
        assert!(serde_json::from_str::<CanonicalHash>("\"00\"").is_err());
    }

    #[test]
    fn malformed_dags_are_rejected() {
        let var = r#"{"sort":{"bv":8},"origin":{"kind":"input","label":0},"ordinal":0}"#;
        let cases = [
            (r#"{"schema":2,"nodes":[],"roots":[]}"#, "schema"),
            (
                r#"{"schema":1,"nodes":[{"op":"not","args":[0]}],"roots":[0]}"#,
                "forward",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bogus"}],"roots":[]}"#,
                "unknown op",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bv_const","width":8,"value":"0x1"},{"op":"neg","args":[0],"width":8}],"roots":[1]}"#,
                "stray field",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bv_const","width":8,"value":"12"}],"roots":[0]}"#,
                "no 0x",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bv_const","width":8,"value":"0xzz"}],"roots":[0]}"#,
                "bad hex",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bv_const","width":128,"value":"0x100000000000000000000000000000000"}],"roots":[0]}"#,
                "33 digits",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bv_const","width":8,"value":"0x100"}],"roots":[0]}"#,
                "too wide",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bv_const","width":0,"value":"0x0"}],"roots":[0]}"#,
                "width 0",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bv_const","width":200,"value":"0x0"}],"roots":[0]}"#,
                "width 200",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"bv_const","width":300,"value":"0x0"}],"roots":[0]}"#,
                "width 300",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"var","var":0}],"roots":[0]}"#,
                "missing var",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"true"}],"roots":[1]}"#,
                "missing root",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"true"}],"roots":[0],"extra":1}"#,
                "unknown field",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"true","args":[]},{"op":"add","args":[0,0]}],"roots":[1]}"#,
                "sort",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"true"},{"op":"extract","args":[0],"hi":0}],"roots":[1]}"#,
                "no lo",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"apply","function":0}],"roots":[0]}"#,
                "missing function",
            ),
            (
                r#"{"schema":1,"nodes":[{"op":"true"},{"op":"true","args":[0]}],"roots":[1]}"#,
                "leaf operands",
            ),
        ];
        for (json, label) in cases {
            let result = from_json(json).and_then(|dag| {
                let mut pool = TermPool::new();
                import(&mut pool, &dag, ImportMode::Exact)
            });
            assert!(result.is_err(), "{label} was accepted");
        }
        let with_var = format!(
            r#"{{"schema":1,"vars":[{var}],"nodes":[{{"op":"var","var":0}},{{"op":"extract","args":[0],"hi":8,"lo":0}}],"roots":[1]}}"#
        );
        let dag = from_json(&with_var).unwrap();
        let mut pool = TermPool::new();
        assert!(matches!(
            import(&mut pool, &dag, ImportMode::Exact),
            Err(DagError::Term { index: 1, .. })
        ));
        let mut small = TermPool::with_max_nodes(1);
        let two = r#"{"schema":1,"nodes":[{"op":"true"},{"op":"false"}],"roots":[1]}"#;
        assert!(matches!(
            import(&mut small, &from_json(two).unwrap(), ImportMode::Exact),
            Err(DagError::Term {
                source: TermError::Budget { .. },
                ..
            })
        ));
        assert!(matches!(
            from_json_capped(two, 8, DagLimits::default()),
            Err(DagError::JsonTooLarge { .. })
        ));
    }

    #[test]
    fn million_node_raw_chain_evaluates_serializes_and_hashes() {
        const NODES: usize = 1_000_000;
        let mut pool = TermPool::with_max_nodes(NODES as u32 + 8);
        let x = pool
            .var(Sort::Bv(64), VarOrigin::Input { label: 0 })
            .unwrap();
        let key = pool.bv_const(64, 0x9E37_79B9_7F4A_7C15).unwrap();
        let mut term = x;
        let mut steps = 0u32;
        while pool.len() < NODES {
            term = if steps.is_multiple_of(2) {
                pool.build_raw(Op::Add, &[term, key]).unwrap()
            } else {
                pool.build_raw(Op::Xor, &[term, x]).unwrap()
            };
            steps += 1;
        }
        assert_eq!(pool.len(), NODES);
        assert!(pool.depth(term) as usize >= NODES - 2);
        let input = 0x0123_4567_89AB_CDEFu64;
        let mut expected = input;
        for step in 0..steps {
            expected = if step.is_multiple_of(2) {
                expected.wrapping_add(0x9E37_79B9_7F4A_7C15)
            } else {
                expected ^ input
            };
        }
        let mut env = Assignment::new();
        env.set(pool.var_of(x).unwrap(), u128::from(input));
        let program = Program::compile(&pool, &[term]).unwrap();
        assert_eq!(program.run(&env).unwrap()[0].bits(), u128::from(expected));

        let hash = canonical_hash(&pool, term).unwrap();
        let json = to_json(&export(&pool, &[term]).unwrap()).unwrap();
        let dag = from_json(&json).unwrap();
        assert_eq!(dag.nodes.len(), NODES);
        let mut copy = TermPool::with_max_nodes(NODES as u32 + 8);
        let imported = import(&mut copy, &dag, ImportMode::Exact).unwrap()[0];
        assert_eq!(canonical_hash(&copy, imported).unwrap(), hash);
        let copy_x = copy
            .var(Sort::Bv(64), VarOrigin::Input { label: 0 })
            .unwrap();
        let mut copy_env = Assignment::new();
        copy_env.set(copy.var_of(copy_x).unwrap(), u128::from(input));
        let copied = Program::compile(&copy, &[imported]).unwrap();
        assert_eq!(
            copied.run(&copy_env).unwrap()[0].bits(),
            u128::from(expected)
        );
        println!("raw chain: {NODES} nodes, JSON {} bytes", json.len());
    }

    #[test]
    fn million_node_canonical_chain_builds_simplifies_and_evaluates() {
        const NODES: usize = 1_000_000;
        let mut pool = TermPool::with_max_nodes(NODES as u32 + 8);
        let x = pool
            .var(Sort::Bv(64), VarOrigin::Input { label: 0 })
            .unwrap();
        let one = pool.bv_const(64, 1).unwrap();
        let mut term = x;
        let mut steps = 0u32;
        while pool.len() + 2 <= NODES {
            let square = pool.build(Op::Mul, &[term, term]).unwrap();
            term = pool.build(Op::Add, &[square, one]).unwrap();
            steps += 1;
        }
        assert!(pool.len() >= NODES - 2);
        let input = 3u64;
        let mut expected = input;
        for _ in 0..steps {
            expected = expected.wrapping_mul(expected).wrapping_add(1);
        }
        let mut env = Assignment::new();
        env.set(pool.var_of(x).unwrap(), u128::from(input));
        let program = Program::compile(&pool, &[term]).unwrap();
        assert_eq!(program.run(&env).unwrap()[0].bits(), u128::from(expected));
        let budget = RewriteBudget {
            max_visits: 2_000_000,
            max_rounds: 2,
        };
        let simplified = pool.simplify(term, &budget).unwrap();
        assert_eq!(
            simplified.term, term,
            "a canonical chain is already a fixpoint"
        );
        assert!(simplified.fixpoint);
        canonical_hash(&pool, term).unwrap();
    }

    fn minimal_nodes(count: usize) -> String {
        let mut text = String::with_capacity(count * 14 + 40);
        text.push_str(r#"{"schema":1,"nodes":["#);
        for index in 0..count {
            if index > 0 {
                text.push(',');
            }
            text.push_str(r#"{"op":"true"}"#);
        }
        text.push_str(r#"],"roots":[0]}"#);
        text
    }

    fn too_many(result: Result<Dag, DagError>) -> Option<(&'static str, usize)> {
        match result {
            Err(DagError::TooMany { what, limit }) => Some((what, limit)),
            _ => None,
        }
    }

    #[test]
    fn dag_json_counts_are_limited_while_parsing() {
        // The hard node cap stops the parse itself. The original parser
        // returned all 2,000,001 nodes (14 bytes of JSON each, 72 in memory)
        // and only import rejected them; at the 256 MiB size cap that was
        // about 19M nodes, or 1.4 GB, before any check.
        let hard = HARD_MAX_NODES as usize;
        let over = minimal_nodes(hard + 1);
        assert_eq!(too_many(from_json(&over)), Some(("nodes", hard)));
        assert!(serde_json::from_str::<Dag>(&over).is_err());
        // Public fields set above the hard caps do not lift them.
        let raised = DagLimits {
            max_nodes: usize::MAX,
            max_operands: usize::MAX,
        };
        assert_eq!(raised.clamped(), DagLimits::default());
        assert_eq!(
            too_many(from_json_with_limits(&over, raised)),
            Some(("nodes", hard))
        );
        drop(over);

        let limits = DagLimits::for_max_nodes(100);
        assert_eq!(limits.max_operands, 100 * MAX_OPERANDS_PER_NODE + MAX_ARGS);
        assert_eq!(DagLimits::for_pool(&TermPool::with_max_nodes(100)), limits);
        assert_eq!(
            DagLimits::for_max_nodes(u32::MAX),
            DagLimits::default(),
            "capped at the hard limit"
        );
        let exact = from_json_with_limits(&minimal_nodes(100), limits).unwrap();
        assert_eq!(exact.nodes.len(), 100);
        assert_eq!(
            too_many(from_json_with_limits(&minimal_nodes(101), limits)),
            Some(("nodes", 100))
        );

        // Operands, per node and in total.
        let and_of = |count: usize| {
            format!(
                r#"{{"op":"bool_and","args":[{}]}}"#,
                vec!["0"; count].join(",")
            )
        };
        let dag_of = |nodes: &[String]| {
            format!(
                r#"{{"schema":1,"nodes":[{{"op":"true"}},{}],"roots":[0]}}"#,
                nodes.join(",")
            )
        };
        let wide = dag_of(&[and_of(MAX_ARGS + 1)]);
        assert_eq!(
            too_many(from_json(&wide)),
            Some(("operands in one node", MAX_ARGS))
        );
        assert!(serde_json::from_str::<DagNode>(&and_of(MAX_ARGS + 1)).is_err());
        assert_eq!(
            serde_json::from_str::<DagNode>(&and_of(2)).unwrap().args,
            [0, 0]
        );
        let widest = dag_of(&[and_of(MAX_ARGS)]);
        assert_eq!(from_json(&widest).unwrap().nodes[1].args.len(), MAX_ARGS);
        let many = dag_of(&[and_of(1_000), and_of(1_000)]);
        assert_eq!(
            too_many(from_json_with_limits(&many, limits)),
            Some(("operands", 100 * MAX_OPERANDS_PER_NODE + MAX_ARGS))
        );
        assert!(from_json(&many).is_ok());

        // Variables and roots are bounded by the node limit, functions by
        // MAX_FUNCTIONS.
        let var = r#"{"sort":"bool","origin":{"kind":"input","label":0},"ordinal":0}"#;
        let vars = format!(
            r#"{{"schema":1,"vars":[{}],"nodes":[],"roots":[]}}"#,
            vec![var; 101].join(",")
        );
        assert_eq!(
            too_many(from_json_with_limits(&vars, limits)),
            Some(("variables", 100))
        );
        let roots = format!(
            r#"{{"schema":1,"nodes":[],"roots":[{}]}}"#,
            vec!["0"; 101].join(",")
        );
        assert_eq!(
            too_many(from_json_with_limits(&roots, limits)),
            Some(("roots", 100))
        );
        let function = r#"{"name":"f","params":[],"result":"bool"}"#;
        let functions = format!(
            r#"{{"schema":1,"functions":[{}],"nodes":[],"roots":[]}}"#,
            vec![function; MAX_FUNCTIONS + 1].join(",")
        );
        assert_eq!(
            too_many(from_json(&functions)),
            Some(("functions", MAX_FUNCTIONS))
        );
    }

    #[test]
    fn dag_json_fields_are_checked_before_values_are_read() {
        let with_origin = |origin: &str| {
            format!(
                r#"{{"schema":1,"vars":[{{"sort":{{"bv":8}},"origin":{origin},"ordinal":3}}],"nodes":[{{"var":0,"op":"var"}}],"roots":[0]}}"#
            )
        };
        // Every origin kind reads back, in any field order.
        let origins = [
            VarOrigin::EntryRegister { index: 3 },
            VarOrigin::EntryXmm { index: 1, lane: 2 },
            VarOrigin::EntryMask { index: 7 },
            VarOrigin::EntryMxcsr,
            VarOrigin::EntryFlag { flag: 6 },
            VarOrigin::EntryMemory {
                region: u32::MAX,
                offset: i64::MIN,
                width: 8,
            },
            VarOrigin::Load { at: u64::MAX },
            VarOrigin::CallResult { at: 0x1400_1000 },
            VarOrigin::Havoc {
                at: 9,
                reason: HavocReason::MemoryWidened,
            },
            VarOrigin::UndefinedFlag { at: 4, flag: 0 },
            VarOrigin::Input { label: 11 },
        ];
        let mut pool = TermPool::new();
        let mut terms = Vec::new();
        for origin in origins {
            let text = serde_json::to_string(&origin).unwrap();
            let dag = from_json(&with_origin(&text)).unwrap();
            assert_eq!(dag.vars[0].origin, origin, "{text}");
            terms.push(pool.var(Sort::Bv(8), origin).unwrap());
        }
        let moved = r#"{"offset":-8,"width":4,"kind":"entry_memory","region":2}"#;
        assert_eq!(
            from_json(&with_origin(moved)).unwrap().vars[0].origin,
            VarOrigin::EntryMemory {
                region: 2,
                offset: -8,
                width: 4
            }
        );
        let exported = export(&pool, &terms).unwrap();
        let parsed = from_json(&to_json(&exported).unwrap()).unwrap();
        assert_eq!(parsed, exported);
        let mut copy = TermPool::new();
        let imported = import(&mut copy, &parsed, ImportMode::Exact).unwrap();
        assert_eq!(export(&copy, &imported).unwrap(), exported);

        // The derived origin buffered unknown fields and ignored them, so
        // the first two were accepted before.
        let bad_origins = [
            r#"{"kind":"input","label":0,"junk":[1,2,3]}"#,
            r#"{"kind":"input","label":0,"at":5}"#,
            r#"{"kind":"input","label":0,"label":1}"#,
            r#"{"kind":"input"}"#,
            r#"{"label":0}"#,
            r#"{"kind":"bogus","label":0}"#,
            r#"{"kind":"havoc","at":1,"reason":"bogus"}"#,
            r#"{"kind":"entry_register","index":256}"#,
        ];
        for origin in bad_origins {
            assert!(
                from_json(&with_origin(origin)).is_err(),
                "{origin} was accepted"
            );
        }

        // Duplicate and unknown fields, and strings longer than any valid
        // value, are errors.
        let long_value = format!("0x{}", "0".repeat(40));
        let long_name = "f".repeat(MAX_FUNCTION_NAME + 1);
        let params = vec![r#""bool""#; MAX_FUNCTION_ARITY + 1].join(",");
        let bad = [
            r#"{"schema":1,"nodes":[{"op":"true","op":"false"}],"roots":[0]}"#.to_owned(),
            r#"{"schema":1,"nodes":[{"op":"true","extra":0}],"roots":[0]}"#.to_owned(),
            r#"{"schema":1,"schema":1,"nodes":[],"roots":[]}"#.to_owned(),
            r#"{"schema":1,"nodes":[]}"#.to_owned(),
            r#"{"schema":1,"nodes":[{"args":[]}],"roots":[]}"#.to_owned(),
            format!(
                r#"{{"schema":1,"nodes":[{{"op":"bv_const","width":8,"value":"{long_value}"}}],"roots":[0]}}"#
            ),
            format!(
                r#"{{"schema":1,"functions":[{{"name":"{long_name}","params":[],"result":"bool"}}],"nodes":[],"roots":[]}}"#
            ),
            format!(
                r#"{{"schema":1,"functions":[{{"name":"f","params":[{params}],"result":"bool"}}],"nodes":[],"roots":[]}}"#
            ),
            r#"{"schema":1,"nodes":[],"roots":[]} trailing"#.to_owned(),
        ];
        for text in &bad {
            assert!(
                matches!(from_json(text), Err(DagError::Json(_))),
                "{text} was accepted"
            );
        }
        let nulls = r#"{"schema":1,"nodes":[{"op":"true","width":null,"value":null,"args":[]}],"roots":[0]}"#;
        assert_eq!(
            from_json(nulls).unwrap().nodes[0],
            DagNode::new(DagOp::True, Vec::new())
        );
    }
}
