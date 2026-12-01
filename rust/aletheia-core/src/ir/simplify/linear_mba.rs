//! Linear mixed Boolean-arithmetic (MBA) simplification proved by the 1-bit
//! theorem (Zhou et al., WISA 2007), with candidate synthesis in the style of
//! SiMBA (Reichenwallner and Meerwald, 2022). No code is reused from either.
//!
//! A linear MBA is a sum of integer coefficients times bitwise functions of
//! the variables. On `w` bits every such expression equals
//! `sum over k of 2^k * g(bit k of each variable)` for one function
//! `g: {0,1}^t -> Z/2^w`. Two linear MBAs therefore agree on every `w`-bit
//! input exactly when they agree on the `2^t` points where each variable is 0
//! or 1. [`signature`] evaluates those points. [`simplify`] synthesizes the
//! cheapest candidate under [`Cost`] with the same signature, checks the
//! signature again, and returns the result with [`Proof::OneBitTheorem`].
//!
//! The search is bounded by a work budget ([`SimplifyLimits`]) and polls a
//! [`Cancellation`] at least every 256 units of work (section 4.8).
//! [`simplify_bounded`] reports a stop as [`SimplifyStop`]; [`simplify`] uses
//! the default budget and returns `None` on a stop.
//!
//! The engine is standalone and reads no IR. T03-M2 builds [`BitExpr`] values
//! from the `mba.rs` traces and maps [`Proof::OneBitTheorem`] onto the pass
//! manager's `ProofMethod::OneBitTheorem`.

use crate::cancellation::{Cancellation, Cancelled};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

/// Variables are indexed `0..MAX_VARIABLES`.
pub const MAX_VARIABLES: u8 = 6;
/// Node limit of one expression, checked before a node is stored.
pub const MAX_NODES: usize = 256;
/// The widest supported bit width. Widths are `1..=MAX_WIDTH`.
pub const MAX_WIDTH: u8 = 64;
/// Work units one [`simplify`] call may spend; see [`SimplifyLimits`].
/// Measured: the generated test MBAs need at most about 500 units, the
/// five- and six-variable bitwise functions in the tests at most about
/// 54,000, and six-variable symmetric functions 125,000 to 580,000, so those
/// stop with [`SimplifyStop::BudgetExhausted`].
pub const DEFAULT_MAX_WORK: u64 = 1 << 16;
/// Cancellation is polled each time the work count crosses a multiple of
/// this, and no single charge is larger.
const CANCEL_INTERVAL: u64 = 256;

/// Truth tables over at most this many variables come from an exact table.
const TABLE_VARIABLES: usize = 3;
/// The largest formula size searched while the exact tables are built.
const MAX_TABLE_SIZE: usize = 32;
/// Distinct residual values that a split into weighted bitwise terms handles.
const MAX_SPLIT_VALUES: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinearMbaError {
    #[error("An expression needs at least one node.")]
    Empty,
    #[error("An expression is limited to {MAX_NODES} nodes.")]
    TooManyNodes,
    #[error("Variable index {0} is outside 0..{MAX_VARIABLES}.")]
    Variable(u8),
    #[error("Width {0} is outside 1..={MAX_WIDTH}.")]
    Width(u8),
    #[error("Constant {value:#x} does not fit in {width} bits.")]
    Constant { value: u64, width: u8 },
    #[error("Node {node} names operand {operand}, which is not an earlier node.")]
    Operand { node: usize, operand: usize },
}

/// The work budget of one simplification. A unit is one one-bit point
/// evaluated, one coefficient choice or candidate split of the residual, one
/// bitwise formula synthesized, or one decomposition tried for it; each costs
/// at most a few thousand machine operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimplifyLimits {
    pub max_work: u64,
}

impl Default for SimplifyLimits {
    fn default() -> Self {
        Self {
            max_work: DEFAULT_MAX_WORK,
        }
    }
}

/// Why [`simplify_bounded`] stopped without an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "stop", rename_all = "snake_case")]
pub enum SimplifyStop {
    #[error("Linear MBA simplification used its budget of {budget} work units.")]
    BudgetExhausted { budget: u64 },
    #[error("Linear MBA simplification was canceled.")]
    Cancelled,
}

impl From<Cancelled> for SimplifyStop {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

type Work<T> = Result<T, SimplifyStop>;

/// Work spent so far against the budget.
struct Meter<'c> {
    used: u64,
    limit: u64,
    cancel: Cancellation<'c>,
}

impl<'c> Meter<'c> {
    fn new(limits: SimplifyLimits, cancel: Cancellation<'c>) -> Self {
        Self {
            used: 0,
            limit: limits.max_work,
            cancel,
        }
    }

    /// Charges `units` (at most [`CANCEL_INTERVAL`]) before the work is done.
    fn spend(&mut self, units: u64) -> Work<()> {
        let before = self.used;
        self.used = before.saturating_add(units);
        if self.used > self.limit {
            return Err(SimplifyStop::BudgetExhausted { budget: self.limit });
        }
        if before / CANCEL_INTERVAL != self.used / CANCEL_INTERVAL {
            self.cancel.check()?;
        }
        Ok(())
    }
}

/// Index of a node inside one [`BitExpr`] or [`Builder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NodeId(u16);

impl NodeId {
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    /// Callers keep `index` below [`MAX_NODES`].
    const fn at(index: usize) -> Self {
        Self(index as u16)
    }
}

/// One operation. Operands always name earlier nodes, so a node list is in
/// evaluation order and cannot contain a cycle. Leaves carry their width; an
/// expression whose leaves disagree is mixed-width and never linear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Node {
    Var {
        index: u8,
        width: u8,
    },
    Const {
        value: u64,
        width: u8,
    },
    Not {
        operand: NodeId,
    },
    Neg {
        operand: NodeId,
    },
    And {
        left: NodeId,
        right: NodeId,
    },
    Or {
        left: NodeId,
        right: NodeId,
    },
    Xor {
        left: NodeId,
        right: NodeId,
    },
    Add {
        left: NodeId,
        right: NodeId,
    },
    Sub {
        left: NodeId,
        right: NodeId,
    },
    /// General product. Only a product with a variable-free operand is linear.
    Mul {
        left: NodeId,
        right: NodeId,
    },
}

impl Node {
    fn operands(self) -> [Option<NodeId>; 2] {
        match self {
            Self::Var { .. } | Self::Const { .. } => [None, None],
            Self::Not { operand } | Self::Neg { operand } => [Some(operand), None],
            Self::And { left, right }
            | Self::Or { left, right }
            | Self::Xor { left, right }
            | Self::Add { left, right }
            | Self::Sub { left, right }
            | Self::Mul { left, right } => [Some(left), Some(right)],
        }
    }

    fn map(self, f: impl Fn(NodeId) -> NodeId) -> Self {
        match self {
            Self::Var { .. } | Self::Const { .. } => self,
            Self::Not { operand } => Self::Not {
                operand: f(operand),
            },
            Self::Neg { operand } => Self::Neg {
                operand: f(operand),
            },
            Self::And { left, right } => Self::And {
                left: f(left),
                right: f(right),
            },
            Self::Or { left, right } => Self::Or {
                left: f(left),
                right: f(right),
            },
            Self::Xor { left, right } => Self::Xor {
                left: f(left),
                right: f(right),
            },
            Self::Add { left, right } => Self::Add {
                left: f(left),
                right: f(right),
            },
            Self::Sub { left, right } => Self::Sub {
                left: f(left),
                right: f(right),
            },
            Self::Mul { left, right } => Self::Mul {
                left: f(left),
                right: f(right),
            },
        }
    }

    /// Checks the node's own fields and that its operands precede `at`.
    fn check(self, at: usize) -> Result<(), LinearMbaError> {
        match self {
            Self::Var { index, width } => {
                check_width(width)?;
                if index >= MAX_VARIABLES {
                    return Err(LinearMbaError::Variable(index));
                }
            }
            Self::Const { value, width } => {
                check_width(width)?;
                if value & !mask(width) != 0 {
                    return Err(LinearMbaError::Constant { value, width });
                }
            }
            _ => {}
        }
        for operand in self.operands().into_iter().flatten() {
            if operand.index() >= at {
                return Err(LinearMbaError::Operand {
                    node: at,
                    operand: operand.index(),
                });
            }
        }
        Ok(())
    }

    const fn is_arithmetic(self) -> bool {
        matches!(
            self,
            Self::Neg { .. } | Self::Add { .. } | Self::Sub { .. } | Self::Mul { .. }
        )
    }

    /// Applies an operator to operand values (`b` is unused by unary ones).
    fn fold(self, a: u64, b: u64, mask: u64) -> u64 {
        let value = match self {
            Self::Var { .. } | Self::Const { .. } => 0,
            Self::Not { .. } => !a,
            Self::Neg { .. } => a.wrapping_neg(),
            Self::And { .. } => a & b,
            Self::Or { .. } => a | b,
            Self::Xor { .. } => a ^ b,
            Self::Add { .. } => a.wrapping_add(b),
            Self::Sub { .. } => a.wrapping_sub(b),
            Self::Mul { .. } => a.wrapping_mul(b),
        };
        value & mask
    }
}

/// A bounded expression DAG over at most [`MAX_VARIABLES`] variables and
/// [`MAX_NODES`] nodes. The root is the last node. Construction validates
/// every node, keeps only nodes reachable from the root, merges identical
/// nodes, and orders them by a left-first post-order walk, so two equal
/// trees always have equal node lists.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawBitExpr", into = "RawBitExpr")]
pub struct BitExpr {
    nodes: Vec<Node>,
}

#[derive(Serialize, Deserialize)]
struct RawBitExpr {
    #[serde(deserialize_with = "bounded_nodes")]
    nodes: Vec<Node>,
}

/// Reads at most [`MAX_NODES`] nodes, failing as soon as one more arrives, so
/// an oversized list is never stored.
fn bounded_nodes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Node>, D::Error> {
    struct Bounded;

    impl<'de> Visitor<'de> for Bounded {
        type Value = Vec<Node>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a list of at most {MAX_NODES} nodes")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Vec<Node>, A::Error> {
            let mut nodes = Vec::with_capacity(sequence.size_hint().unwrap_or(0).min(MAX_NODES));
            while let Some(node) = sequence.next_element()? {
                if nodes.len() == MAX_NODES {
                    return Err(de::Error::custom(LinearMbaError::TooManyNodes));
                }
                nodes.push(node);
            }
            Ok(nodes)
        }
    }

    deserializer.deserialize_seq(Bounded)
}

impl TryFrom<RawBitExpr> for BitExpr {
    type Error = LinearMbaError;

    fn try_from(raw: RawBitExpr) -> Result<Self, Self::Error> {
        Self::from_nodes(&raw.nodes)
    }
}

impl From<BitExpr> for RawBitExpr {
    fn from(expr: BitExpr) -> Self {
        Self { nodes: expr.nodes }
    }
}

/// Size and arithmetic-operator count of the expression tree, compared in
/// that order. Shared nodes count once per use, so a DAG costs what it
/// renders to. Both counts saturate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Cost {
    pub size: u32,
    pub arithmetic: u32,
}

impl BitExpr {
    /// Validates `nodes` (root last) and returns them in canonical form.
    pub fn from_nodes(nodes: &[Node]) -> Result<Self, LinearMbaError> {
        if nodes.is_empty() {
            return Err(LinearMbaError::Empty);
        }
        if nodes.len() > MAX_NODES {
            return Err(LinearMbaError::TooManyNodes);
        }
        for (at, node) in nodes.iter().enumerate() {
            node.check(at)?;
        }
        Ok(Self {
            nodes: canonical(nodes, nodes.len() - 1),
        })
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    pub fn root(&self) -> NodeId {
        NodeId::at(self.nodes.len() - 1)
    }

    /// The common width of every leaf, or `None` for a mixed-width expression.
    pub fn width(&self) -> Option<u8> {
        let mut widths = self.nodes.iter().filter_map(|node| match *node {
            Node::Var { width, .. } | Node::Const { width, .. } => Some(width),
            _ => None,
        });
        let first = widths.next()?;
        widths.all(|width| width == first).then_some(first)
    }

    /// One more than the largest variable index, or 0 without variables.
    pub fn arity(&self) -> u8 {
        self.nodes
            .iter()
            .filter_map(|node| match *node {
                Node::Var { index, .. } => Some(index + 1),
                _ => None,
            })
            .max()
            .unwrap_or(0)
    }

    /// Evaluates the expression with variable `j` set to `inputs[j]`, reduced
    /// modulo `2^width`. `None` for a mixed-width expression or too few inputs.
    pub fn evaluate(&self, inputs: &[u64]) -> Option<u64> {
        let width = self.width()?;
        if inputs.len() < usize::from(self.arity()) {
            return None;
        }
        let mut values = Vec::with_capacity(self.nodes.len());
        Some(evaluate(&self.nodes, mask(width), inputs, &mut values))
    }

    pub fn cost(&self) -> Cost {
        let mut costs: Vec<Cost> = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            let mut cost = Cost {
                size: 1,
                arithmetic: u32::from(node.is_arithmetic()),
            };
            for operand in node.operands().into_iter().flatten() {
                let child = costs[operand.index()];
                cost.size = cost.size.saturating_add(child.size);
                cost.arithmetic = cost.arithmetic.saturating_add(child.arithmetic);
            }
            costs.push(cost);
        }
        costs.last().copied().unwrap_or(Cost {
            size: 0,
            arithmetic: 0,
        })
    }
}

/// Builds a [`BitExpr`] node by node. Identical nodes are merged, and the
/// [`MAX_NODES`] limit is checked before each new node is stored.
#[derive(Debug, Default, Clone)]
pub struct Builder {
    nodes: Vec<Node>,
    index: HashMap<Node, NodeId>,
}

impl Builder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn var(&mut self, index: u8, width: u8) -> Result<NodeId, LinearMbaError> {
        self.push(Node::Var { index, width })
    }

    /// A constant, reduced modulo `2^width`.
    pub fn constant(&mut self, value: u64, width: u8) -> Result<NodeId, LinearMbaError> {
        check_width(width)?;
        self.push(Node::Const {
            value: value & mask(width),
            width,
        })
    }

    pub fn not(&mut self, operand: NodeId) -> Result<NodeId, LinearMbaError> {
        self.push(Node::Not { operand })
    }

    pub fn neg(&mut self, operand: NodeId) -> Result<NodeId, LinearMbaError> {
        self.push(Node::Neg { operand })
    }

    pub fn and(&mut self, left: NodeId, right: NodeId) -> Result<NodeId, LinearMbaError> {
        self.push(Node::And { left, right })
    }

    pub fn or(&mut self, left: NodeId, right: NodeId) -> Result<NodeId, LinearMbaError> {
        self.push(Node::Or { left, right })
    }

    pub fn xor(&mut self, left: NodeId, right: NodeId) -> Result<NodeId, LinearMbaError> {
        self.push(Node::Xor { left, right })
    }

    pub fn add(&mut self, left: NodeId, right: NodeId) -> Result<NodeId, LinearMbaError> {
        self.push(Node::Add { left, right })
    }

    pub fn sub(&mut self, left: NodeId, right: NodeId) -> Result<NodeId, LinearMbaError> {
        self.push(Node::Sub { left, right })
    }

    pub fn mul(&mut self, left: NodeId, right: NodeId) -> Result<NodeId, LinearMbaError> {
        self.push(Node::Mul { left, right })
    }

    /// The expression rooted at `root`. The builder stays usable.
    pub fn finish(&self, root: NodeId) -> Result<BitExpr, LinearMbaError> {
        if root.index() >= self.nodes.len() {
            return Err(LinearMbaError::Operand {
                node: self.nodes.len(),
                operand: root.index(),
            });
        }
        Ok(BitExpr {
            nodes: canonical(&self.nodes, root.index()),
        })
    }

    fn push(&mut self, node: Node) -> Result<NodeId, LinearMbaError> {
        node.check(self.nodes.len())?;
        if let Some(&id) = self.index.get(&node) {
            return Ok(id);
        }
        if self.nodes.len() >= MAX_NODES {
            return Err(LinearMbaError::TooManyNodes);
        }
        let id = NodeId::at(self.nodes.len());
        self.nodes.push(node);
        self.index.insert(node, id);
        Ok(id)
    }
}

/// Values of a linear expression on the `2^arity` one-bit points:
/// `values[p]` is the expression with variable `j` set to bit `j` of `p`
/// (0 or 1), as an integer modulo `2^width`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Signature {
    pub width: u8,
    pub arity: u8,
    pub values: Vec<u64>,
}

/// How a [`simplify`] result is proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proof {
    /// Both sides are linear MBAs with equal signatures.
    OneBitTheorem,
}

/// Whether `expr` is a uniform-width linear MBA as T03 section 4.4 defines
/// it: a sum of integer coefficients times bitwise functions of the
/// variables only.
///
/// Every operand of `not`, `and`, `or`, and `xor` is a bitwise term: a
/// variable, a constant 0 or -1, or a bitwise operator over bitwise terms.
/// Any other constant, and any arithmetic subterm, under a bitwise operator
/// makes the expression non-linear, even a variable-free one such as
/// `x & (0 - 1)` or an identity such as `!(x + y) == -(x + y) - 1`.
/// `neg`, `add`, and `sub` combine any terms, and a product needs one
/// variable-free operand, which may be arithmetic over constants.
pub fn is_linear(expr: &BitExpr) -> bool {
    expr.width()
        .is_some_and(|width| linear(&expr.nodes, mask(width)))
}

/// The one-bit signature of a linear `expr`, or `None` if it is not linear.
pub fn signature(expr: &BitExpr) -> Option<Signature> {
    let width = expr.width()?;
    let mask = mask(width);
    if !linear(&expr.nodes, mask) {
        return None;
    }
    let arity = expr.arity();
    Some(Signature {
        width,
        arity,
        values: points(&expr.nodes, mask, arity),
    })
}

/// The cheapest expression found with the same signature as `expr`, when
/// `expr` is linear and the result is strictly cheaper under [`Cost`].
///
/// Candidates, all over the variables the signature depends on, are: sums of
/// single variables (coefficients 0, 1, -1, or the variable's conjunction
/// coefficient) plus up to two weighted bitwise functions and a constant,
/// and the sum over the conjunction basis. Bitwise functions of up to three
/// variables use an exact minimum-size table; wider ones are split by
/// disjoint-support and Shannon decomposition. A candidate whose cost bound
/// (a formula over `m` variables has at least `2m - 1` nodes) cannot beat
/// the best so far is skipped before its formulas are built, which never
/// changes the result. The chosen result is
/// re-checked: it is returned only if it is linear and has the same values
/// on every one-bit point, which the 1-bit theorem turns into equality on
/// every `width`-bit input.
///
/// The search runs under [`SimplifyLimits::default`] and cannot be
/// canceled. A search that runs out of budget returns `None`;
/// [`simplify_bounded`] reports that stop instead.
pub fn simplify(expr: &BitExpr) -> Option<(BitExpr, Proof)> {
    simplify_bounded(expr, SimplifyLimits::default(), Cancellation::NEVER)
        .ok()
        .flatten()
}

/// [`simplify`] under an explicit work budget and cancellation. `Ok(None)`
/// means `expr` is not linear or nothing strictly cheaper was found. A stop
/// is an error, and every work unit is charged before it is done, so the
/// call never runs much past the budget.
pub fn simplify_bounded(
    expr: &BitExpr,
    limits: SimplifyLimits,
    cancel: Cancellation<'_>,
) -> Result<Option<(BitExpr, Proof)>, SimplifyStop> {
    simplify_metered(expr, &mut Meter::new(limits, cancel))
}

fn simplify_metered(expr: &BitExpr, meter: &mut Meter<'_>) -> Work<Option<(BitExpr, Proof)>> {
    meter.cancel.check()?;
    let Some(width) = expr.width() else {
        return Ok(None);
    };
    let mask = mask(width);
    if !linear(&expr.nodes, mask) {
        return Ok(None);
    }
    let arity = expr.arity();
    let point_count = 1_u64 << arity.min(MAX_VARIABLES);
    meter.spend(point_count)?;
    let signature = Signature {
        width,
        arity,
        values: points(&expr.nodes, mask, arity),
    };
    let Some(result) = synthesize(&signature, meter)? else {
        return Ok(None);
    };
    if result.cost() >= expr.cost() || result.width() != Some(width) || !linear(&result.nodes, mask)
    {
        return Ok(None);
    }
    meter.spend(point_count)?;
    if points(&result.nodes, mask, arity) != signature.values {
        return Ok(None);
    }
    Ok(Some((result, Proof::OneBitTheorem)))
}

fn check_width(width: u8) -> Result<(), LinearMbaError> {
    if (1..=MAX_WIDTH).contains(&width) {
        Ok(())
    } else {
        Err(LinearMbaError::Width(width))
    }
}

/// `width` is in `1..=MAX_WIDTH`.
const fn mask(width: u8) -> u64 {
    u64::MAX >> (64 - width as u32)
}

/// A mask of `2^variables` truth-table bits, for `variables <= 6`.
const fn table_mask(variables: usize) -> u64 {
    u64::MAX >> (64 - (1_u32 << variables))
}

/// Places bit `i` of `compact` at bit `positions[i]`.
fn spread(compact: usize, positions: &[usize]) -> usize {
    positions
        .iter()
        .enumerate()
        .filter(|&(i, _)| compact >> i & 1 == 1)
        .fold(0, |point, (_, &position)| point | 1 << position)
}

fn canonical(nodes: &[Node], root: usize) -> Vec<Node> {
    let mut mapped: Vec<Option<NodeId>> = vec![None; nodes.len()];
    let mut seen: HashMap<Node, NodeId> = HashMap::new();
    let mut out: Vec<Node> = Vec::new();
    // Each node is expanded once and pushed once per incoming edge, so the
    // stack stays within three entries per node.
    let mut stack = vec![(root, false)];
    while let Some((at, expanded)) = stack.pop() {
        if mapped[at].is_some() {
            continue;
        }
        let node = nodes[at];
        if !expanded {
            stack.push((at, true));
            for operand in node.operands().into_iter().rev().flatten() {
                if mapped[operand.index()].is_none() {
                    stack.push((operand.index(), false));
                }
            }
            continue;
        }
        let node = node.map(|id| mapped[id.index()].unwrap_or(id));
        let id = *seen.entry(node).or_insert_with(|| {
            out.push(node);
            NodeId::at(out.len() - 1)
        });
        mapped[at] = Some(id);
    }
    out
}

/// `nodes` are valid and in evaluation order; `inputs` shorter than the
/// arity read as 0.
fn evaluate(nodes: &[Node], mask: u64, inputs: &[u64], values: &mut Vec<u64>) -> u64 {
    values.clear();
    for node in nodes {
        let value = match *node {
            Node::Var { index, .. } => inputs.get(usize::from(index)).copied().unwrap_or(0) & mask,
            Node::Const { value, .. } => value,
            _ => {
                let [left, right] = node.operands();
                let a = left.map_or(0, |id| values[id.index()]);
                let b = right.map_or(0, |id| values[id.index()]);
                node.fold(a, b, mask)
            }
        };
        values.push(value);
    }
    values.last().copied().unwrap_or(0)
}

fn points(nodes: &[Node], mask: u64, arity: u8) -> Vec<u64> {
    let mut inputs = [0_u64; MAX_VARIABLES as usize];
    let mut values = Vec::with_capacity(nodes.len());
    (0..1_usize << arity.min(MAX_VARIABLES))
        .map(|point| {
            for (j, input) in inputs.iter_mut().enumerate() {
                *input = (point >> j & 1) as u64;
            }
            evaluate(nodes, mask, &inputs, &mut values)
        })
        .collect()
}

#[derive(Debug, Clone, Copy)]
enum Class {
    /// Built from variables, 0, -1, and bitwise operators only: a bitwise
    /// function. `Some` holds the value when no variable occurs.
    Bitwise(Option<u64>),
    /// Variable-free with an arithmetic operator or another constant, with
    /// its value. It may scale a term but is never a bitwise operand.
    Constant(u64),
    /// A linear combination of bitwise functions.
    Arithmetic,
}

impl Class {
    /// The value of a variable-free term.
    const fn constant(self) -> Option<u64> {
        match self {
            Self::Bitwise(value) => value,
            Self::Constant(value) => Some(value),
            Self::Arithmetic => None,
        }
    }
}

fn linear(nodes: &[Node], mask: u64) -> bool {
    let mut classes: Vec<Class> = Vec::with_capacity(nodes.len());
    for node in nodes {
        let [left, right] = node.operands().map(|id| id.map(|id| classes[id.index()]));
        let class = match (*node, left, right) {
            (Node::Var { .. }, ..) => Class::Bitwise(None),
            (Node::Const { value, .. }, ..) if value == 0 || value == mask => {
                Class::Bitwise(Some(value))
            }
            (Node::Const { value, .. }, ..) => Class::Constant(value),
            (Node::Not { .. }, Some(Class::Bitwise(a)), None) => {
                Class::Bitwise(a.map(|a| node.fold(a, 0, mask)))
            }
            (
                Node::And { .. } | Node::Or { .. } | Node::Xor { .. },
                Some(Class::Bitwise(a)),
                Some(Class::Bitwise(b)),
            ) => Class::Bitwise(a.zip(b).map(|(a, b)| node.fold(a, b, mask))),
            (Node::Neg { .. }, Some(a), None) => match a.constant() {
                Some(a) => Class::Constant(node.fold(a, 0, mask)),
                None => Class::Arithmetic,
            },
            (Node::Add { .. } | Node::Sub { .. }, Some(a), Some(b)) => {
                match (a.constant(), b.constant()) {
                    (Some(a), Some(b)) => Class::Constant(node.fold(a, b, mask)),
                    _ => Class::Arithmetic,
                }
            }
            (Node::Mul { .. }, Some(a), Some(b)) => match (a.constant(), b.constant()) {
                (Some(a), Some(b)) => Class::Constant(node.fold(a, b, mask)),
                (Some(_), None) | (None, Some(_)) => Class::Arithmetic,
                (None, None) => return false,
            },
            _ => return false,
        };
        classes.push(class);
    }
    true
}

/// A bitwise formula as a flat post-order gate list; the root is last and
/// every gate is used once, so the length is the tree size.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Formula(Vec<Gate>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    Zero,
    Ones,
    Var(u8),
    Not(u16),
    And(u16, u16),
    Or(u16, u16),
    Xor(u16, u16),
}

impl Gate {
    fn shifted(self, offset: u16) -> Self {
        match self {
            Self::Zero | Self::Ones | Self::Var(_) => self,
            Self::Not(a) => Self::Not(a + offset),
            Self::And(a, b) => Self::And(a + offset, b + offset),
            Self::Or(a, b) => Self::Or(a + offset, b + offset),
            Self::Xor(a, b) => Self::Xor(a + offset, b + offset),
        }
    }
}

impl Formula {
    fn leaf(gate: Gate) -> Self {
        Self(vec![gate])
    }

    fn len(&self) -> u32 {
        self.0.len() as u32
    }

    fn root(&self) -> u16 {
        (self.0.len() - 1) as u16
    }

    fn not(mut self) -> Self {
        let root = self.root();
        self.0.push(Gate::Not(root));
        self
    }

    fn join(mut self, op: fn(u16, u16) -> Gate, other: &Self) -> Self {
        let left = self.root();
        let offset = self.0.len() as u16;
        self.0
            .extend(other.0.iter().map(|gate| gate.shifted(offset)));
        self.0.push(op(left, offset + other.root()));
        self
    }

    /// AND of the variables, left-associated in the given order.
    fn conjunction(variables: &[u8]) -> Option<Self> {
        let (&first, rest) = variables.split_first()?;
        Some(
            rest.iter()
                .fold(Self::leaf(Gate::Var(first)), |formula, &v| {
                    formula.join(Gate::And, &Self::leaf(Gate::Var(v)))
                }),
        )
    }
}

fn keep_shorter(best: &mut Option<Formula>, candidate: Option<Formula>) {
    if let Some(candidate) = candidate
        && best
            .as_ref()
            .is_none_or(|best| candidate.len() < best.len())
    {
        *best = Some(candidate);
    }
}

#[derive(Debug, Clone, Copy)]
enum Recipe {
    Zero,
    Ones,
    Var(u8),
    Not(u8),
    And(u8, u8),
    Or(u8, u8),
    Xor(u8, u8),
}

/// Exact minimum-size tables for 1, 2, and 3 variables, built once.
fn tables() -> &'static [Vec<Option<Recipe>>] {
    static TABLES: OnceLock<Vec<Vec<Option<Recipe>>>> = OnceLock::new();
    TABLES.get_or_init(|| (1..=TABLE_VARIABLES).map(exact_table).collect())
}

/// Minimum-size formulas over variables, 0, -1, `not`, `and`, `or`, and `xor`
/// for every truth table over `variables <= 3`. A size-`s` formula is a
/// negation of a size `s - 1` formula or joins two whose sizes sum to
/// `s - 1`, and a minimal formula only needs minimal subformulas, so
/// assigning each truth table at the first size it appears is exact.
fn exact_table(variables: usize) -> Vec<Option<Recipe>> {
    fn assign(recipes: &mut [Option<Recipe>], level: &mut Vec<u8>, table: u8, recipe: Recipe) {
        let slot = &mut recipes[usize::from(table)];
        if slot.is_none() {
            *slot = Some(recipe);
            level.push(table);
        }
    }
    let count = 1_usize << (1 << variables);
    let full = table_mask(variables) as u8;
    let mut recipes = vec![None; count];
    let mut first = Vec::new();
    for v in 0..variables {
        let pattern = variable_pattern(v, variables) as u8;
        assign(&mut recipes, &mut first, pattern, Recipe::Var(v as u8));
    }
    assign(&mut recipes, &mut first, 0, Recipe::Zero);
    assign(&mut recipes, &mut first, full, Recipe::Ones);
    let mut total = first.len();
    let mut levels: Vec<Vec<u8>> = vec![Vec::new(), first];
    for size in 2..=MAX_TABLE_SIZE {
        if total == count {
            break;
        }
        let mut level = Vec::new();
        for &a in &levels[size - 1] {
            assign(&mut recipes, &mut level, !a & full, Recipe::Not(a));
        }
        for left in 1..=(size - 1) / 2 {
            let right = size - 1 - left;
            for (i, &a) in levels[left].iter().enumerate() {
                let from = if left == right { i + 1 } else { 0 };
                for &b in levels[right].iter().skip(from) {
                    assign(&mut recipes, &mut level, a & b, Recipe::And(a, b));
                    assign(&mut recipes, &mut level, a | b, Recipe::Or(a, b));
                    assign(&mut recipes, &mut level, a ^ b, Recipe::Xor(a, b));
                }
            }
        }
        total += level.len();
        levels.push(level);
    }
    recipes
}

/// The truth table of variable `v` over `variables` variables.
fn variable_pattern(v: usize, variables: usize) -> u64 {
    (0..1_usize << variables)
        .filter(|point| point >> v & 1 == 1)
        .fold(0, |table, point| table | 1 << point)
}

fn table_formula(table: u64, variables: &[u8]) -> Option<Formula> {
    let recipes = tables().get(variables.len().checked_sub(1)?)?;
    let mut gates = Vec::new();
    emit_recipe(recipes, u8::try_from(table).ok()?, variables, &mut gates)?;
    Some(Formula(gates))
}

/// Recursion depth is bounded by the largest table formula, because each
/// operand has a strictly smaller recipe.
fn emit_recipe(
    recipes: &[Option<Recipe>],
    table: u8,
    variables: &[u8],
    gates: &mut Vec<Gate>,
) -> Option<u16> {
    let gate = match (*recipes.get(usize::from(table))?)? {
        Recipe::Zero => Gate::Zero,
        Recipe::Ones => Gate::Ones,
        Recipe::Var(v) => Gate::Var(*variables.get(usize::from(v))?),
        Recipe::Not(a) => Gate::Not(emit_recipe(recipes, a, variables, gates)?),
        Recipe::And(a, b) => {
            let a = emit_recipe(recipes, a, variables, gates)?;
            Gate::And(a, emit_recipe(recipes, b, variables, gates)?)
        }
        Recipe::Or(a, b) => {
            let a = emit_recipe(recipes, a, variables, gates)?;
            Gate::Or(a, emit_recipe(recipes, b, variables, gates)?)
        }
        Recipe::Xor(a, b) => {
            let a = emit_recipe(recipes, a, variables, gates)?;
            Gate::Xor(a, emit_recipe(recipes, b, variables, gates)?)
        }
    };
    gates.push(gate);
    u16::try_from(gates.len() - 1).ok()
}

/// The truth table over `n - 1` positions with position `at` fixed.
fn cofactor(table: u64, n: usize, at: usize, value: bool) -> u64 {
    (0..1_usize << (n - 1)).fold(0, |out, q| {
        let low = q & ((1 << at) - 1);
        let point = low | usize::from(value) << at | (q >> at) << (at + 1);
        out | (table >> point & 1) << q
    })
}

fn project(table: u64, positions: &[usize]) -> u64 {
    (0..1_usize << positions.len()).fold(0, |out, compact| {
        out | (table >> spread(compact, positions) & 1) << compact
    })
}

/// Memoized bitwise synthesis for one [`simplify`] call. Recursion only
/// moves to strictly fewer variables, so it is at most [`MAX_VARIABLES`]
/// deep. Each memo entry is charged as one unit of work when it is built, so
/// the memo is bounded by the budget.
struct Synth<'m, 'c> {
    memo: HashMap<(u64, Vec<u8>), Option<Formula>>,
    meter: &'m mut Meter<'c>,
}

impl Synth<'_, '_> {
    /// A small formula for `table` over `variables` (at most 6, position `i`
    /// is truth-table bit `i`).
    fn formula(&mut self, table: u64, variables: &[u8]) -> Work<Option<Formula>> {
        let n = variables.len();
        if n > usize::from(MAX_VARIABLES) {
            return Ok(None);
        }
        let table = table & table_mask(n);
        let essential: Vec<usize> = (0..n)
            .filter(|&at| cofactor(table, n, at, false) != cofactor(table, n, at, true))
            .collect();
        let table = project(table, &essential);
        let variables: Vec<u8> = essential.iter().map(|&at| variables[at]).collect();
        let key = (table, variables);
        if let Some(found) = self.memo.get(&key) {
            return Ok(found.clone());
        }
        self.meter.spend(1)?;
        let found = self.build(key.0, &key.1)?;
        self.memo.insert(key, found.clone());
        Ok(found)
    }

    /// `table` depends on every one of `variables`.
    fn build(&mut self, table: u64, variables: &[u8]) -> Work<Option<Formula>> {
        Ok(match variables.len() {
            0 => Some(Formula::leaf(if table & 1 == 1 {
                Gate::Ones
            } else {
                Gate::Zero
            })),
            1..=TABLE_VARIABLES => table_formula(table, variables),
            _ => {
                let mut best = None;
                self.disjoint(table, variables, &mut best)?;
                self.shannon(table, variables, &mut best)?;
                best
            }
        })
    }

    /// `f(s, t) = A(s) op B(t)` over a split of the variables into two
    /// non-empty sets. Position 0 stays in the first set, because every
    /// `op` here is commutative.
    fn disjoint(&mut self, table: u64, variables: &[u8], best: &mut Option<Formula>) -> Work<()> {
        let n = variables.len();
        for split in (1_usize..(1 << n) - 1).filter(|split| split & 1 == 1) {
            self.meter.spend(1)?;
            let first: Vec<usize> = (0..n).filter(|&at| split >> at & 1 == 1).collect();
            let second: Vec<usize> = (0..n).filter(|&at| split >> at & 1 == 0).collect();
            let rows: Vec<u64> = (0..1_usize << first.len())
                .map(|s| {
                    (0..1_usize << second.len()).fold(0, |row, t| {
                        let point = spread(s, &first) | spread(t, &second);
                        row | (table >> point & 1) << t
                    })
                })
                .collect();
            let full = table_mask(second.len());
            let first_vars: Vec<u8> = first.iter().map(|&at| variables[at]).collect();
            let second_vars: Vec<u8> = second.iter().map(|&at| variables[at]).collect();
            let indicator = |test: &dyn Fn(u64) -> bool| {
                rows.iter()
                    .enumerate()
                    .filter(|&(_, &row)| test(row))
                    .fold(0_u64, |table, (s, _)| table | 1 << s)
            };
            let other = |excluded: u64| {
                let mut found = rows.iter().copied().filter(|&row| row != excluded);
                let row = found.next()?;
                found.all(|next| next == row).then_some(row)
            };
            let base = rows[0];
            if rows.iter().all(|&row| row == base || row == !base & full) {
                let a = indicator(&|row| row != base);
                let joined = self.joined(Gate::Xor, (a, &first_vars), (base, &second_vars))?;
                keep_shorter(best, joined);
            }
            if let Some(row) = other(0) {
                let a = indicator(&|r| r != 0);
                let joined = self.joined(Gate::And, (a, &first_vars), (row, &second_vars))?;
                keep_shorter(best, joined);
            }
            if let Some(row) = other(full) {
                let a = indicator(&|r| r == full);
                let joined = self.joined(Gate::Or, (a, &first_vars), (row, &second_vars))?;
                keep_shorter(best, joined);
            }
        }
        Ok(())
    }

    fn joined(
        &mut self,
        op: fn(u16, u16) -> Gate,
        (a, a_vars): (u64, &[u8]),
        (b, b_vars): (u64, &[u8]),
    ) -> Work<Option<Formula>> {
        let Some(a) = self.formula(a, a_vars)? else {
            return Ok(None);
        };
        Ok(self.formula(b, b_vars)?.map(|b| a.join(op, &b)))
    }

    /// `f = x ? f1 : f0`, with the special forms where a cofactor is
    /// constant or the cofactors are complements or nested.
    fn shannon(&mut self, table: u64, variables: &[u8], best: &mut Option<Formula>) -> Work<()> {
        let n = variables.len();
        let full = table_mask(n - 1);
        for at in 0..n {
            self.meter.spend(1)?;
            let rest: Vec<u8> = (0..n)
                .filter(|&other| other != at)
                .map(|other| variables[other])
                .collect();
            let f0 = cofactor(table, n, at, false);
            let f1 = cofactor(table, n, at, true);
            let x = Formula::leaf(Gate::Var(variables[at]));
            let (Some(g0), Some(g1)) = (self.formula(f0, &rest)?, self.formula(f1, &rest)?) else {
                continue;
            };
            if f0 == 0 {
                keep_shorter(best, Some(x.clone().join(Gate::And, &g1)));
            }
            if f1 == 0 {
                keep_shorter(best, Some(x.clone().not().join(Gate::And, &g0)));
            }
            if f1 == full {
                keep_shorter(best, Some(x.clone().join(Gate::Or, &g0)));
            }
            if f0 == full {
                keep_shorter(best, Some(x.clone().not().join(Gate::Or, &g1)));
            }
            if f1 == !f0 & full {
                keep_shorter(best, Some(x.clone().join(Gate::Xor, &g0)));
            }
            if f0 & !f1 == 0 {
                // f0 implies f1: f = f0 | (x & f1).
                let inner = x.clone().join(Gate::And, &g1);
                keep_shorter(best, Some(g0.clone().join(Gate::Or, &inner)));
            }
            if f1 & !f0 == 0 {
                // f1 implies f0: f = f1 | (!x & f0).
                let inner = x.clone().not().join(Gate::And, &g0);
                keep_shorter(best, Some(g1.clone().join(Gate::Or, &inner)));
            }
            let high = x.clone().join(Gate::And, &g1);
            let low = x.clone().not().join(Gate::And, &g0);
            keep_shorter(best, Some(high.join(Gate::Or, &low)));
            if let Some(difference) = self.formula(f0 ^ f1, &rest)? {
                let inner = x.join(Gate::And, &difference);
                keep_shorter(best, Some(g0.join(Gate::Xor, &inner)));
            }
        }
        Ok(())
    }
}

/// `sum of coefficient * formula + constant`, modulo `2^width`.
struct Linear {
    terms: Vec<(u64, Formula)>,
    constant: u64,
}

struct Item<'a> {
    negative: bool,
    magnitude: u64,
    /// `None` for the constant.
    formula: Option<&'a Formula>,
}

impl Item<'_> {
    fn size(&self) -> u32 {
        match self.formula {
            Some(formula) if self.magnitude == 1 => formula.len(),
            Some(formula) => formula.len().saturating_add(2),
            None => 1,
        }
    }
}

/// Splits a value into a sign and magnitude; `2^(width-1)` stays positive.
fn signed(value: u64, mask: u64) -> (bool, u64) {
    let half = (mask >> 1) + 1;
    if value > half {
        (true, value.wrapping_neg() & mask)
    } else {
        (false, value)
    }
}

impl Linear {
    /// Non-zero items in rendering order and the index of the first one,
    /// which is the first positive item when there is one.
    fn items(&self, mask: u64) -> (Vec<Item<'_>>, usize) {
        let mut items: Vec<Item<'_>> = self
            .terms
            .iter()
            .filter(|(coefficient, _)| coefficient & mask != 0)
            .map(|(coefficient, formula)| {
                let (negative, magnitude) = signed(coefficient & mask, mask);
                Item {
                    negative,
                    magnitude,
                    formula: Some(formula),
                }
            })
            .collect();
        if self.constant & mask != 0 {
            let (negative, magnitude) = signed(self.constant & mask, mask);
            items.push(Item {
                negative,
                magnitude,
                formula: None,
            });
        }
        let start = items.iter().position(|item| !item.negative).unwrap_or(0);
        // With no positive item to lead, a non-unit first coefficient costs
        // less as its raw two's-complement value than as a negation.
        if let Some(first) = items.get_mut(start)
            && first.negative
            && first.magnitude != 1
            && first.formula.is_some()
        {
            first.negative = false;
            first.magnitude = first.magnitude.wrapping_neg() & mask;
        }
        (items, start)
    }

    /// Exactly the [`Cost`] of [`Linear::render`]'s output.
    fn cost(&self, mask: u64) -> Cost {
        let (items, start) = self.items(mask);
        if items.len() <= 1 && items.iter().all(|item| item.formula.is_none()) {
            return Cost {
                size: 1,
                arithmetic: 0,
            };
        }
        let joins = items.len() as u32 - 1 + u32::from(items[start].negative);
        let products = items
            .iter()
            .filter(|item| item.formula.is_some() && item.magnitude != 1)
            .count() as u32;
        let size = items
            .iter()
            .fold(joins, |size, item| size.saturating_add(item.size()));
        Cost {
            size,
            arithmetic: joins + products,
        }
    }

    fn render(&self, width: u8) -> Option<BitExpr> {
        let mask = mask(width);
        let (items, start) = self.items(mask);
        let mut builder = Builder::new();
        if items.len() <= 1 && items.iter().all(|item| item.formula.is_none()) {
            let root = builder.constant(self.constant, width).ok()?;
            return builder.finish(root).ok();
        }
        let node = |builder: &mut Builder, item: &Item<'_>| -> Result<NodeId, LinearMbaError> {
            let Some(formula) = item.formula else {
                return builder.constant(item.magnitude, width);
            };
            let value = emit_formula(builder, formula, width)?;
            if item.magnitude == 1 {
                return Ok(value);
            }
            let factor = builder.constant(item.magnitude, width)?;
            builder.mul(value, factor)
        };
        let first = &items[start];
        let mut root = node(&mut builder, first).ok()?;
        if first.negative {
            root = builder.neg(root).ok()?;
        }
        for (at, item) in items.iter().enumerate() {
            if at == start {
                continue;
            }
            let value = node(&mut builder, item).ok()?;
            root = if item.negative {
                builder.sub(root, value)
            } else {
                builder.add(root, value)
            }
            .ok()?;
        }
        builder.finish(root).ok()
    }
}

fn emit_formula(
    builder: &mut Builder,
    formula: &Formula,
    width: u8,
) -> Result<NodeId, LinearMbaError> {
    let mut ids: Vec<NodeId> = Vec::with_capacity(formula.0.len());
    for gate in &formula.0 {
        let operand = |at: u16| ids[usize::from(at)];
        let id = match *gate {
            Gate::Zero => builder.constant(0, width)?,
            Gate::Ones => builder.constant(mask(width), width)?,
            Gate::Var(v) => builder.var(v, width)?,
            Gate::Not(a) => builder.not(operand(a))?,
            Gate::And(a, b) => builder.and(operand(a), operand(b))?,
            Gate::Or(a, b) => builder.or(operand(a), operand(b))?,
            Gate::Xor(a, b) => builder.xor(operand(a), operand(b))?,
        };
        ids.push(id);
    }
    ids.last().copied().ok_or(LinearMbaError::Empty)
}

/// A residual written as `base + sum of coefficient * indicator`, with each
/// indicator a truth table over the essential variables.
struct Split {
    base: u64,
    parts: Vec<(u64, u64)>,
}

/// Splits of a residual with at most [`MAX_SPLIT_VALUES`] distinct values
/// into one or two weighted bitwise indicators, for every choice of base.
fn splits(residual: &[u64], mask: u64) -> Vec<Split> {
    let mut values: Vec<u64> = Vec::new();
    for &value in residual {
        if !values.contains(&value) {
            if values.len() == MAX_SPLIT_VALUES {
                return Vec::new();
            }
            values.push(value);
        }
    }
    let indicator = |set: &[u64]| {
        residual
            .iter()
            .enumerate()
            .filter(|&(_, value)| set.contains(value))
            .fold(0_u64, |table, (point, _)| table | 1 << point)
    };
    let minus = |a: u64, b: u64| a.wrapping_sub(b) & mask;
    let mut out = Vec::new();
    for &base in &values {
        let others: Vec<u64> = values.iter().copied().filter(|&v| v != base).collect();
        match others[..] {
            [] => out.push(Split {
                base,
                parts: Vec::new(),
            }),
            [p] => out.push(Split {
                base,
                parts: vec![(minus(p, base), indicator(&[p]))],
            }),
            [p, q] => {
                let (dp, dq) = (minus(p, base), minus(q, base));
                let both = indicator(&[p, q]);
                for parts in [
                    vec![(dp, indicator(&[p])), (dq, indicator(&[q]))],
                    vec![(dp, both), (minus(dq, dp), indicator(&[q]))],
                    vec![(dq, both), (minus(dp, dq), indicator(&[p]))],
                ] {
                    out.push(Split { base, parts });
                }
            }
            [p, q, r] => {
                let values = [p, q, r];
                let offsets = values.map(|v| minus(v, base));
                for sum in 0..3 {
                    let (a, b) = ((sum + 1) % 3, (sum + 2) % 3);
                    if offsets[sum] == offsets[a].wrapping_add(offsets[b]) & mask {
                        out.push(Split {
                            base,
                            parts: vec![
                                (offsets[a], indicator(&[values[a], values[sum]])),
                                (offsets[b], indicator(&[values[b], values[sum]])),
                            ],
                        });
                    }
                }
            }
            _ => {}
        }
    }
    out
}

struct Search<'a, 'm, 'c> {
    mask: u64,
    essential: &'a [u8],
    synth: Synth<'m, 'c>,
    best: Option<(Cost, Linear)>,
    /// The cost of the conjunction-basis candidate, which is offered last.
    ceiling: Option<Cost>,
}

impl Search<'_, '_, '_> {
    fn offer(&mut self, candidate: Linear) {
        let cost = candidate.cost(self.mask);
        if self.best.as_ref().is_none_or(|(best, _)| cost < *best) {
            self.best = Some((cost, candidate));
        }
    }

    /// Whether a candidate whose cost is at least `lower` can still be
    /// chosen: it must beat the best so far, and may at most tie the
    /// conjunction candidate, which loses ties because it is offered last.
    /// Skipping the others leaves the result unchanged.
    fn may_win(&self, lower: Cost) -> bool {
        self.best.as_ref().is_none_or(|(best, _)| lower < *best)
            && self.ceiling.is_none_or(|ceiling| lower <= ceiling)
    }

    /// A lower bound on the cost of `terms` plus one weighted formula per
    /// split part: a formula over `m` essential variables has at least `m`
    /// leaves and `m - 1` binary gates.
    fn lower_bound(&self, terms: &[(u64, Formula)], split: &Split) -> Cost {
        let n = self.essential.len();
        let mut bound: Vec<(u64, Formula)> = terms.to_vec();
        for &(coefficient, table) in &split.parts {
            let essential = (0..n)
                .filter(|&at| cofactor(table, n, at, false) != cofactor(table, n, at, true))
                .count();
            let size = (2 * essential).saturating_sub(1).max(1);
            bound.push((coefficient, Formula(vec![Gate::Zero; size])));
        }
        Linear {
            terms: bound,
            constant: split.base.wrapping_neg() & self.mask,
        }
        .cost(self.mask)
    }

    /// Single-variable terms plus a split residual. `reduced[c]` is the
    /// one-bit function with essential variable `i` set to bit `i` of `c`.
    fn variable_sums(&mut self, reduced: &[u64]) -> Work<()> {
        let mask = self.mask;
        let options: Vec<Vec<u64>> = (0..self.essential.len())
            .map(|i| {
                let single = reduced[1 << i].wrapping_sub(reduced[0]) & mask;
                let mut options = vec![0];
                for option in [1, mask, single] {
                    if !options.contains(&option) {
                        options.push(option);
                    }
                }
                options
            })
            .collect();
        let mut digits = vec![0_usize; options.len()];
        loop {
            self.synth.meter.spend(1)?;
            let coefficients: Vec<u64> = digits
                .iter()
                .zip(&options)
                .map(|(&digit, options)| options[digit])
                .collect();
            let residual: Vec<u64> = reduced
                .iter()
                .enumerate()
                .map(|(point, &value)| {
                    let part = coefficients
                        .iter()
                        .enumerate()
                        .filter(|&(i, _)| point >> i & 1 == 1)
                        .fold(0_u64, |sum, (_, &c)| sum.wrapping_add(c));
                    value.wrapping_sub(part) & mask
                })
                .collect();
            for split in splits(&residual, mask) {
                self.synth.meter.spend(1)?;
                let mut terms: Vec<(u64, Formula)> = coefficients
                    .iter()
                    .zip(self.essential)
                    .filter(|&(&c, _)| c != 0)
                    .map(|(&c, &v)| (c, Formula::leaf(Gate::Var(v))))
                    .collect();
                if !self.may_win(self.lower_bound(&terms, &split)) {
                    continue;
                }
                let mut complete = true;
                for (coefficient, table) in split.parts {
                    match self.synth.formula(table, self.essential)? {
                        Some(formula) => terms.push((coefficient, formula)),
                        None => complete = false,
                    }
                }
                if complete {
                    self.offer(Linear {
                        terms,
                        constant: split.base.wrapping_neg() & mask,
                    });
                }
            }
            // Mixed-radix increment over at most 4^6 coefficient choices.
            let Some(at) = digits
                .iter()
                .zip(&options)
                .position(|(&digit, options)| digit + 1 < options.len())
            else {
                return Ok(());
            };
            digits[at] += 1;
            for digit in &mut digits[..at] {
                *digit = 0;
            }
        }
    }

    /// `g(b) = sum over S within b of c_S`: conjunction coefficients by the
    /// subset Moebius transform. The empty conjunction is all ones (-1).
    fn conjunctions(&mut self, reduced: &[u64]) -> Work<Linear> {
        self.synth.meter.spend(1)?;
        let mask = self.mask;
        let mut coefficients = reduced.to_vec();
        for i in 0..self.essential.len() {
            let bit = 1 << i;
            for point in (0..coefficients.len()).filter(|point| point & bit != 0) {
                let lower = coefficients[point ^ bit];
                coefficients[point] = coefficients[point].wrapping_sub(lower) & mask;
            }
        }
        let mut subsets: Vec<usize> = (1..coefficients.len()).collect();
        subsets.sort_by_key(|&subset| (subset.count_ones(), subset));
        let mut terms = Vec::new();
        for subset in subsets {
            if coefficients[subset] == 0 {
                continue;
            }
            let variables: Vec<u8> = self
                .essential
                .iter()
                .enumerate()
                .filter(|&(i, _)| subset >> i & 1 == 1)
                .map(|(_, &v)| v)
                .collect();
            let Some(formula) = Formula::conjunction(&variables) else {
                continue;
            };
            terms.push((coefficients[subset], formula));
        }
        Ok(Linear {
            terms,
            constant: coefficients[0].wrapping_neg() & mask,
        })
    }
}

fn synthesize(signature: &Signature, meter: &mut Meter<'_>) -> Work<Option<BitExpr>> {
    let width = signature.width;
    if check_width(width).is_err() {
        return Ok(None);
    }
    let mask = mask(width);
    let arity = usize::from(signature.arity);
    if arity > usize::from(MAX_VARIABLES) || signature.values.len() != 1 << arity {
        return Ok(None);
    }
    // On a one-bit point only bit 0 of each variable is set, so the value is
    // g(b) + g(0) * (2^w - 2); g(0) = -value(0) recovers the one-bit function.
    let origin = signature.values[0].wrapping_mul(2);
    let g: Vec<u64> = signature
        .values
        .iter()
        .map(|&value| value.wrapping_sub(origin) & mask)
        .collect();
    let essential: Vec<usize> = (0..arity)
        .filter(|&j| {
            let bit = 1 << j;
            g.iter()
                .enumerate()
                .any(|(point, &value)| value != g[point ^ bit])
        })
        .collect();
    let reduced: Vec<u64> = (0..1_usize << essential.len())
        .map(|compact| g[spread(compact, &essential)])
        .collect();
    let variables: Vec<u8> = essential.iter().map(|&j| j as u8).collect();
    let mut search = Search {
        mask,
        essential: &variables,
        synth: Synth {
            memo: HashMap::new(),
            meter,
        },
        best: None,
        ceiling: None,
    };
    // The conjunction candidate is built first to bound the search, and
    // offered last, so it loses every tie.
    let conjunctions = search.conjunctions(&reduced)?;
    search.ceiling = Some(conjunctions.cost(mask));
    search.variable_sums(&reduced)?;
    search.offer(conjunctions);
    Ok(search.best.and_then(|(_, best)| best.render(width)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::simplify::{MbaOperator, MbaRule};

    /// xorshift64*, fixed seed: every generated case is reproducible.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    const SEED: u64 = 0x03a4_6d2b_1f7c_9e55;
    const CASES: usize = 2_000;
    const RANDOM_POINTS: usize = 1_024;
    const EXHAUSTIVE_CASES: usize = 256;

    fn mask_of(width: u8) -> u64 {
        if width == 64 {
            u64::MAX
        } else {
            (1_u64 << width) - 1
        }
    }

    /// Test-side expression tree with its own recursive evaluator, so the
    /// generator's ground truth does not depend on the engine.
    #[derive(Debug, Clone)]
    enum R {
        Var(u8),
        Lit(u64),
        Zero,
        Ones,
        Not(Box<R>),
        Neg(Box<R>),
        And(Box<R>, Box<R>),
        Or(Box<R>, Box<R>),
        Xor(Box<R>, Box<R>),
        Add(Box<R>, Box<R>),
        Sub(Box<R>, Box<R>),
        Mul(Box<R>, Box<R>),
    }

    fn not(a: R) -> R {
        R::Not(Box::new(a))
    }
    fn neg(a: R) -> R {
        R::Neg(Box::new(a))
    }
    fn and(a: R, b: R) -> R {
        R::And(Box::new(a), Box::new(b))
    }
    fn or(a: R, b: R) -> R {
        R::Or(Box::new(a), Box::new(b))
    }
    fn xor(a: R, b: R) -> R {
        R::Xor(Box::new(a), Box::new(b))
    }
    fn add(a: R, b: R) -> R {
        R::Add(Box::new(a), Box::new(b))
    }
    fn sub(a: R, b: R) -> R {
        R::Sub(Box::new(a), Box::new(b))
    }
    fn mul(a: R, b: R) -> R {
        R::Mul(Box::new(a), Box::new(b))
    }
    fn x(index: u8) -> R {
        R::Var(index)
    }

    impl R {
        fn eval(&self, inputs: &[u64], m: u64) -> u64 {
            match self {
                R::Var(i) => inputs[usize::from(*i)] & m,
                R::Lit(v) => v & m,
                R::Zero => 0,
                R::Ones => m,
                R::Not(a) => !a.eval(inputs, m) & m,
                R::Neg(a) => a.eval(inputs, m).wrapping_neg() & m,
                R::And(a, b) => a.eval(inputs, m) & b.eval(inputs, m),
                R::Or(a, b) => a.eval(inputs, m) | b.eval(inputs, m),
                R::Xor(a, b) => a.eval(inputs, m) ^ b.eval(inputs, m),
                R::Add(a, b) => a.eval(inputs, m).wrapping_add(b.eval(inputs, m)) & m,
                R::Sub(a, b) => a.eval(inputs, m).wrapping_sub(b.eval(inputs, m)) & m,
                R::Mul(a, b) => a.eval(inputs, m).wrapping_mul(b.eval(inputs, m)) & m,
            }
        }

        fn size(&self) -> usize {
            match self {
                R::Var(_) | R::Lit(_) | R::Zero | R::Ones => 1,
                R::Not(a) | R::Neg(a) => 1 + a.size(),
                R::And(a, b)
                | R::Or(a, b)
                | R::Xor(a, b)
                | R::Add(a, b)
                | R::Sub(a, b)
                | R::Mul(a, b) => 1 + a.size() + b.size(),
            }
        }

        fn emit(&self, b: &mut Builder, width: u8) -> Result<NodeId, LinearMbaError> {
            Ok(match self {
                R::Var(i) => b.var(*i, width)?,
                R::Lit(v) => b.constant(*v, width)?,
                R::Zero => b.constant(0, width)?,
                R::Ones => b.constant(u64::MAX, width)?,
                R::Not(a) => {
                    let a = a.emit(b, width)?;
                    b.not(a)?
                }
                R::Neg(a) => {
                    let a = a.emit(b, width)?;
                    b.neg(a)?
                }
                R::And(l, r)
                | R::Or(l, r)
                | R::Xor(l, r)
                | R::Add(l, r)
                | R::Sub(l, r)
                | R::Mul(l, r) => {
                    let l = l.emit(b, width)?;
                    let r = r.emit(b, width)?;
                    match self {
                        R::And(..) => b.and(l, r)?,
                        R::Or(..) => b.or(l, r)?,
                        R::Xor(..) => b.xor(l, r)?,
                        R::Add(..) => b.add(l, r)?,
                        R::Sub(..) => b.sub(l, r)?,
                        _ => b.mul(l, r)?,
                    }
                }
            })
        }

        fn build(&self, width: u8) -> BitExpr {
            let mut builder = Builder::new();
            let root = self.emit(&mut builder, width).unwrap();
            builder.finish(root).unwrap()
        }
    }

    /// Independent flat evaluator over a public node list.
    fn reference(nodes: &[Node], width: u8, inputs: &[u64], values: &mut Vec<u64>) -> u64 {
        let m = mask_of(width);
        values.clear();
        for node in nodes {
            let v = |id: &NodeId| values[id.index()];
            let value = match node {
                Node::Var { index, .. } => inputs[usize::from(*index)] & m,
                Node::Const { value, .. } => *value,
                Node::Not { operand } => !v(operand) & m,
                Node::Neg { operand } => 0_u64.wrapping_sub(v(operand)) & m,
                Node::And { left, right } => v(left) & v(right),
                Node::Or { left, right } => v(left) | v(right),
                Node::Xor { left, right } => v(left) ^ v(right),
                Node::Add { left, right } => v(left).wrapping_add(v(right)) & m,
                Node::Sub { left, right } => v(left).wrapping_sub(v(right)) & m,
                Node::Mul { left, right } => v(left).wrapping_mul(v(right)) & m,
            };
            values.push(value);
        }
        *values.last().unwrap()
    }

    fn random_bitwise(rng: &mut Rng, vars: &[u8], depth: u32) -> R {
        if depth == 0 || rng.below(3) == 0 {
            return match rng.below(12) {
                0 => R::Zero,
                1 => R::Ones,
                _ => x(vars[rng.below(vars.len() as u64) as usize]),
            };
        }
        match rng.below(4) {
            0 => not(random_bitwise(rng, vars, depth - 1)),
            1 => and(
                random_bitwise(rng, vars, depth - 1),
                random_bitwise(rng, vars, depth - 1),
            ),
            2 => or(
                random_bitwise(rng, vars, depth - 1),
                random_bitwise(rng, vars, depth - 1),
            ),
            _ => xor(
                random_bitwise(rng, vars, depth - 1),
                random_bitwise(rng, vars, depth - 1),
            ),
        }
    }

    /// An equal bitwise formula (De Morgan, xor expansion, double negation).
    fn bitwise_rewrite(rng: &mut Rng, f: &R, depth: u32) -> R {
        if depth == 0 {
            return f.clone();
        }
        let d = depth - 1;
        let flip = rng.below(2) == 0;
        match f {
            R::And(p, q) if flip => not(or(
                not(bitwise_rewrite(rng, p, d)),
                not(bitwise_rewrite(rng, q, d)),
            )),
            R::Or(p, q) if flip => not(and(
                not(bitwise_rewrite(rng, p, d)),
                not(bitwise_rewrite(rng, q, d)),
            )),
            R::Xor(p, q) if flip => {
                let (p, q) = (bitwise_rewrite(rng, p, d), bitwise_rewrite(rng, q, d));
                or(and(p.clone(), not(q.clone())), and(not(p), q))
            }
            R::Not(p) if flip => xor(bitwise_rewrite(rng, p, d), R::Ones),
            R::And(p, q) => and(bitwise_rewrite(rng, p, d), bitwise_rewrite(rng, q, d)),
            R::Or(p, q) => or(bitwise_rewrite(rng, p, d), bitwise_rewrite(rng, q, d)),
            R::Xor(p, q) => xor(bitwise_rewrite(rng, p, d), bitwise_rewrite(rng, q, d)),
            R::Not(p) => not(bitwise_rewrite(rng, p, d)),
            leaf if flip => not(not(leaf.clone())),
            leaf => leaf.clone(),
        }
    }

    /// A linear expression equal to the bitwise formula `f`. Each identity
    /// keeps every bitwise operator over bitwise operands.
    fn arithmetic_rewrite(rng: &mut Rng, f: &R, vars: &[u8]) -> R {
        let pick = rng.below(3);
        match (f, pick) {
            (R::And(p, q), 0) => sub(or(*p.clone(), *q.clone()), xor(*p.clone(), *q.clone())),
            (R::And(p, q), 1) => sub(add(*p.clone(), *q.clone()), or(*p.clone(), *q.clone())),
            (R::And(p, q), _) => sub(or(not(*p.clone()), *q.clone()), not(*p.clone())),
            (R::Or(p, q), 0) => add(xor(*p.clone(), *q.clone()), and(*p.clone(), *q.clone())),
            (R::Or(p, q), 1) => sub(add(*p.clone(), *q.clone()), and(*p.clone(), *q.clone())),
            (R::Or(p, q), _) => add(and(*p.clone(), not(*q.clone())), *q.clone()),
            (R::Xor(p, q), 0) => sub(or(*p.clone(), *q.clone()), and(*p.clone(), *q.clone())),
            (R::Xor(p, q), 1) => sub(
                add(*p.clone(), *q.clone()),
                mul(and(*p.clone(), *q.clone()), R::Lit(2)),
            ),
            (R::Xor(p, q), _) => add(
                and(*p.clone(), not(*q.clone())),
                and(not(*p.clone()), *q.clone()),
            ),
            (R::Not(p), 0) => sub(neg(*p.clone()), R::Lit(1)),
            (_, 1) => {
                let r = random_bitwise(rng, vars, 1);
                sub(or(f.clone(), r.clone()), and(not(f.clone()), r))
            }
            _ => {
                let r = random_bitwise(rng, vars, 1);
                add(and(f.clone(), r.clone()), and(f.clone(), not(r)))
            }
        }
    }

    /// A linear expression equal to zero on every width.
    fn zero(rng: &mut Rng, vars: &[u8]) -> R {
        let p = random_bitwise(rng, vars, 1);
        let q = random_bitwise(rng, vars, 1);
        match rng.below(4) {
            0 => sub(
                sub(or(p.clone(), q.clone()), and(p.clone(), q.clone())),
                xor(p, q),
            ),
            1 => sub(sub(p.clone(), and(p.clone(), q.clone())), and(p, not(q))),
            2 => sub(
                sub(
                    add(
                        xor(p.clone(), q.clone()),
                        mul(and(p.clone(), q.clone()), R::Lit(2)),
                    ),
                    p,
                ),
                q,
            ),
            _ => add(add(not(p.clone()), p), R::Lit(1)),
        }
    }

    fn fold(acc: Option<R>, negative: bool, term: R) -> R {
        match (acc, negative) {
            (None, false) => term,
            (None, true) => neg(term),
            (Some(acc), false) => add(acc, term),
            (Some(acc), true) => sub(acc, term),
        }
    }

    /// `target` is `sum of +-x_j + a * f + c` with `f` bitwise over at most
    /// three variables, written plainly; `obfuscated` is an equal linear MBA.
    struct Case {
        arity: u8,
        target: R,
        obfuscated: R,
    }

    fn case(rng: &mut Rng) -> Case {
        loop {
            let arity = 1 + rng.below(4) as u8;
            let vars: Vec<u8> = (0..arity).collect();
            let signs: Vec<i8> = vars
                .iter()
                .map(|_| match rng.below(4) {
                    0 | 1 => 0,
                    2 => 1,
                    _ => -1,
                })
                .collect();
            let mut f_vars = vars.clone();
            if f_vars.len() > 3 {
                f_vars.remove(rng.below(4) as usize);
            }
            let f = random_bitwise(rng, &f_vars, 2);
            let a = match rng.below(5) {
                0 | 1 => 1,
                2 => u64::MAX,
                3 => 2 + rng.below(6),
                _ => rng.next(),
            };
            let c = match rng.below(3) {
                0 => 0,
                1 => 1 + rng.below(9),
                _ => rng.next(),
            };

            let mut target = None;
            for (j, &sign) in signs.iter().enumerate() {
                if sign != 0 {
                    target = Some(fold(target, sign < 0, x(j as u8)));
                }
            }
            let term = if a == 1 {
                f.clone()
            } else {
                mul(f.clone(), R::Lit(a))
            };
            target = Some(fold(target, false, term));
            if c != 0 {
                target = Some(fold(target, false, R::Lit(c)));
            }
            let target = target.unwrap();

            let mut items: Vec<(bool, R)> = Vec::new();
            for (j, &sign) in signs.iter().enumerate() {
                if sign != 0 {
                    let var = x(j as u8);
                    let term = if rng.below(2) == 0 {
                        arithmetic_rewrite(rng, &var, &vars)
                    } else {
                        var
                    };
                    items.push((sign < 0, term));
                }
            }
            let rewritten = bitwise_rewrite(rng, &f, 2);
            let term = arithmetic_rewrite(rng, &rewritten, &vars);
            let term = if a == 1 {
                term
            } else if rng.below(2) == 0 {
                mul(term, R::Lit(a))
            } else {
                mul(R::Lit(a), term)
            };
            items.push((false, term));
            for _ in 0..1 + rng.below(2) {
                let z = zero(rng, &vars);
                let k = match rng.below(3) {
                    0 => 1,
                    1 => 2 + rng.below(5),
                    _ => rng.next(),
                };
                let z = if k == 1 { z } else { mul(z, R::Lit(k)) };
                items.push((rng.below(2) == 0, z));
            }
            if c != 0 {
                if rng.below(2) == 0 {
                    let part = rng.next();
                    items.push((false, R::Lit(part)));
                    items.push((false, R::Lit(c.wrapping_sub(part))));
                } else {
                    items.push((false, R::Lit(c)));
                }
            }
            for i in (1..items.len()).rev() {
                let j = rng.below(i as u64 + 1) as usize;
                items.swap(i, j);
            }
            let mut obfuscated = None;
            for (negative, term) in items {
                obfuscated = Some(fold(obfuscated, negative, term));
            }
            let obfuscated = obfuscated.unwrap();
            if obfuscated.size() <= 200 {
                return Case {
                    arity,
                    target,
                    obfuscated,
                };
            }
        }
    }

    fn cases(count: usize) -> Vec<Case> {
        let mut rng = Rng(SEED);
        (0..count).map(|_| case(&mut rng)).collect()
    }

    fn simplified(input: &BitExpr) -> BitExpr {
        let (result, proof) = simplify(input).unwrap_or_else(|| panic!("no result for {input:?}"));
        assert_eq!(proof, Proof::OneBitTheorem);
        result
    }

    #[test]
    fn generated_linear_mbas_agree_with_their_results_on_random_points() {
        let mut rng = Rng(SEED ^ 0xffff);
        let mut values = Vec::new();
        for (n, case) in cases(CASES).iter().enumerate() {
            let input = case.obfuscated.build(64);
            assert!(is_linear(&input), "case {n}");
            let result = simplified(&input);
            assert!(result.cost() < input.cost(), "case {n}");
            assert!(
                result.cost() <= case.target.build(64).cost(),
                "case {n}: {result:?} is costlier than {:?}",
                case.target
            );
            for point in 0..RANDOM_POINTS {
                let inputs: Vec<u64> = (0..case.arity).map(|_| rng.next()).collect();
                let expected = case.target.eval(&inputs, u64::MAX);
                if point < 16 {
                    // The generator's identities and the engine's evaluator.
                    assert_eq!(
                        case.obfuscated.eval(&inputs, u64::MAX),
                        expected,
                        "case {n}"
                    );
                    assert_eq!(input.evaluate(&inputs), Some(expected), "case {n}");
                }
                assert_eq!(
                    reference(result.nodes(), 64, &inputs, &mut values),
                    expected,
                    "case {n} at {inputs:x?}: {result:?}"
                );
            }
        }
    }

    fn exhaustive(width: u8, max_arity: u8) -> usize {
        let m = mask_of(width);
        let mut checked = 0;
        let mut values = Vec::new();
        for (n, case) in cases(EXHAUSTIVE_CASES).iter().enumerate() {
            if case.arity > max_arity {
                continue;
            }
            let input = case.obfuscated.build(width);
            let result = simplified(&input);
            assert!(result.cost() < input.cost(), "case {n}");
            let mut inputs = vec![0_u64; usize::from(case.arity)];
            for point in 0..1_u64 << (u32::from(width) * u32::from(case.arity)) {
                for (j, value) in inputs.iter_mut().enumerate() {
                    *value = point >> (j as u32 * u32::from(width)) & m;
                }
                let expected = reference(input.nodes(), width, &inputs, &mut values);
                assert_eq!(
                    reference(result.nodes(), width, &inputs, &mut values),
                    expected,
                    "case {n} at width {width}, {inputs:x?}: {result:?}"
                );
            }
            checked += 1;
        }
        checked
    }

    #[test]
    fn first_generated_mbas_agree_exhaustively_at_width_4() {
        assert_eq!(exhaustive(4, 4), EXHAUSTIVE_CASES);
    }

    #[test]
    fn first_generated_mbas_with_two_variables_agree_exhaustively_at_width_8() {
        let checked = exhaustive(8, 2);
        assert!(checked >= 64, "only {checked} cases with t <= 2");
    }

    fn rule_input(rule: MbaRule, p: R, q: R) -> R {
        let two = || R::Lit(2);
        match rule {
            MbaRule::NotPlusOne => add(not(p), R::Lit(1)),
            MbaRule::XorPlusDoubleAnd => add(xor(p.clone(), q.clone()), mul(and(p, q), two())),
            MbaRule::OrPlusAnd => add(or(p.clone(), q.clone()), and(p, q)),
            MbaRule::DoubleOrMinusXor => sub(mul(two(), or(p.clone(), q.clone())), xor(p, q)),
            MbaRule::XorPlusAnd => add(xor(p.clone(), q.clone()), and(p, q)),
            MbaRule::OrMinusAnd => sub(or(p.clone(), q.clone()), and(p, q)),
            MbaRule::OrMinusXor => sub(or(p.clone(), q.clone()), xor(p, q)),
            MbaRule::OppositeMasks => or(and(p.clone(), not(q.clone())), and(not(p), q)),
            MbaRule::OrAndNotAnd => and(or(p.clone(), q.clone()), not(and(p, q))),
            MbaRule::XorMinusDoubleNotAnd => {
                sub(xor(p.clone(), q.clone()), mul(and(not(p), q), two()))
            }
        }
    }

    #[test]
    fn each_mba_rule_identity_reduces_to_its_operator_form() {
        let rules = [
            MbaRule::NotPlusOne,
            MbaRule::XorPlusDoubleAnd,
            MbaRule::OrPlusAnd,
            MbaRule::DoubleOrMinusXor,
            MbaRule::XorPlusAnd,
            MbaRule::OrMinusAnd,
            MbaRule::OrMinusXor,
            MbaRule::OppositeMasks,
            MbaRule::OrAndNotAnd,
            MbaRule::XorMinusDoubleNotAnd,
        ];
        for width in [4, 8, 16, 32, 64] {
            for (p, q) in [(0, 1), (4, 2)] {
                for rule in rules {
                    let input = rule_input(rule, x(p), x(q)).build(width);
                    let (xp, xq) = (x(p), x(q));
                    let expected = match rule.operator() {
                        MbaOperator::Negate => neg(xp),
                        MbaOperator::Add if p < q => add(xp, xq),
                        MbaOperator::Add => add(xq, xp),
                        MbaOperator::Subtract => sub(xp, xq),
                        MbaOperator::Or if p < q => or(xp, xq),
                        MbaOperator::Or => or(xq, xp),
                        MbaOperator::Xor if p < q => xor(xp, xq),
                        MbaOperator::Xor => xor(xq, xp),
                        MbaOperator::And if p < q => and(xp, xq),
                        MbaOperator::And => and(xq, xp),
                    }
                    .build(width);
                    assert_eq!(simplified(&input), expected, "{rule:?} at width {width}");
                }
            }
        }
    }

    #[test]
    fn non_linear_and_mixed_width_inputs_return_none() {
        let mut b = Builder::new();
        let x64 = b.var(0, 64).unwrap();
        let y64 = b.var(1, 64).unwrap();
        let z64 = b.var(2, 64).unwrap();
        let x32 = b.var(0, 32).unwrap();
        let y32 = b.var(1, 32).unwrap();
        let z32 = b.var(2, 32).unwrap();
        let ff64 = b.constant(0xff, 64).unwrap();
        let ff32 = b.constant(0xff, 32).unwrap();
        let one32 = b.constant(1, 32).unwrap();
        let product = b.mul(x64, y64).unwrap();
        let sum64 = b.add(x64, y64).unwrap();
        let masked_sum64 = b.and(sum64, z64).unwrap();
        let sum32 = b.add(x32, y32).unwrap();
        let masked_sum32 = b.and(sum32, z32).unwrap();
        let low_byte64 = b.and(x64, ff64).unwrap();
        let low_byte32 = b.and(x32, ff32).unwrap();
        let mixed_vars = b.add(x32, y64).unwrap();
        let mixed_index = b.xor(x32, x64).unwrap();
        let mixed_constant = b.add(x64, one32).unwrap();
        let not_masked = b.not(masked_sum64).unwrap();
        let scaled_product = b.add(product, x64).unwrap();
        for root in [
            product,
            masked_sum64,
            masked_sum32,
            low_byte64,
            low_byte32,
            mixed_vars,
            mixed_index,
            mixed_constant,
            not_masked,
            scaled_product,
        ] {
            let expr = b.finish(root).unwrap();
            assert!(!is_linear(&expr), "{expr:?}");
            assert_eq!(signature(&expr), None, "{expr:?}");
            assert_eq!(simplify(&expr), None, "{expr:?}");
        }
        for root in [mixed_vars, mixed_index, mixed_constant] {
            let expr = b.finish(root).unwrap();
            assert_eq!(expr.width(), None);
            assert_eq!(expr.evaluate(&[1, 2]), None);
        }
        // 0xff is -1 at width 8, so there `x & 0xff` is linear and equals x.
        let x8 = b.var(0, 8).unwrap();
        let ff8 = b.constant(0xff, 8).unwrap();
        let low_byte8 = b.and(x8, ff8).unwrap();
        let (result, _) = simplify(&b.finish(low_byte8).unwrap()).unwrap();
        assert_eq!(result, b.finish(x8).unwrap());
    }

    #[test]
    fn signature_lists_values_at_the_one_bit_points() {
        // x + 2*y + 3 at width 8: (0,0)=3, (1,0)=4, (0,1)=5, (1,1)=6.
        let sum = add(add(x(0), mul(R::Lit(2), x(1))), R::Lit(3)).build(8);
        assert_eq!(
            signature(&sum),
            Some(Signature {
                width: 8,
                arity: 2,
                values: vec![3, 4, 5, 6]
            })
        );
        let inverted = not(x(0)).build(8);
        assert_eq!(signature(&inverted).unwrap().values, vec![0xff, 0xfe]);
        // A gap in the indices still spans every lower variable.
        let spaced = xor(x(0), x(2)).build(16);
        assert_eq!(
            signature(&spaced).unwrap().values,
            vec![0, 1, 0, 1, 1, 0, 1, 0]
        );
        let constant = add(R::Lit(2), R::Lit(3)).build(32);
        let folded = signature(&constant).unwrap();
        assert_eq!((folded.arity, folded.values), (0, vec![5]));
        assert_eq!(simplified(&constant), R::Lit(5).build(32));
    }

    #[test]
    fn bitwise_operators_over_arithmetic_subterms_are_not_linear() {
        // Section 4.4: a bitwise operator over an arithmetic subterm, or over
        // a constant other than 0 and -1, makes the expression non-linear,
        // even where an identity such as !e == -e - 1 would apply.
        let non_linear = [
            // A VM-style subtract: !(!x + y) == x - y.
            not(add(not(x(0)), x(1))),
            add(not(add(x(0), x(1))), x(1)),
            not(neg(x(0))),
            not(mul(x(0), R::Lit(3))),
            and(not(add(x(0), x(1))), x(2)),
            // A variable-free arithmetic subterm, even one equal to -1 or 0.
            and(x(0), sub(R::Zero, R::Lit(1))),
            or(x(0), neg(R::Lit(1))),
            xor(x(0), sub(R::Lit(5), R::Lit(5))),
            and(x(0), not(R::Lit(5))),
            and(x(0), and(R::Lit(2), R::Lit(3))),
            not(add(R::Lit(2), R::Lit(3))),
        ];
        for expr in non_linear {
            for width in [8, 64] {
                let built = expr.build(width);
                assert!(!is_linear(&built), "{expr:?} at width {width}");
                assert_eq!(signature(&built), None, "{expr:?}");
                assert_eq!(simplify(&built), None, "{expr:?}");
            }
        }
        // Bitwise operators over variables, 0, -1, and bitwise subterms of
        // them are linear, as is any arithmetic over such terms.
        let one = |a: R| a.build(64);
        for (expr, result) in [
            (and(x(0), R::Ones), x(0)),
            (and(x(0), not(R::Zero)), x(0)),
            (or(x(0), and(R::Zero, R::Ones)), x(0)),
            (add(not(x(0)), R::Lit(1)), neg(x(0))),
            (mul(add(R::Lit(2), R::Lit(3)), x(0)), mul(x(0), R::Lit(5))),
            (mul(or(R::Zero, R::Ones), x(0)), neg(x(0))),
            (sub(neg(not(x(0))), R::Lit(1)), x(0)),
        ] {
            let input = one(expr.clone());
            assert!(is_linear(&input), "{expr:?}");
            assert_eq!(simplified(&input), one(result), "{expr:?}");
        }
    }

    #[test]
    fn every_three_variable_truth_table_is_rebuilt_exactly() {
        let width = 4;
        let m = mask_of(width);
        let mut values = Vec::new();
        for table in 1_u32..256 {
            // A sum of disjoint minterms is the OR of them: linear, and
            // larger than any minimal formula.
            let mut sum = None;
            for point in (0..8).filter(|point| table >> point & 1 == 1) {
                let literal = |v: u8| {
                    if point >> v & 1 == 1 { x(v) } else { not(x(v)) }
                };
                let minterm = and(and(literal(0), literal(1)), literal(2));
                sum = Some(fold(sum, false, minterm));
            }
            // x - x keeps even a single minterm larger than its minimum.
            let input = add(sum.unwrap(), sub(x(0), x(0))).build(width);
            let result = simplified(&input);
            assert_eq!(result.cost().arithmetic, 0, "{table:#x}: {result:?}");
            for point in 0..1_u64 << (3 * width) {
                let inputs = [point & m, point >> 4 & m, point >> 8 & m];
                let expected = (0..width).fold(0, |value, bit| {
                    let row = (0..3).fold(0, |row, v| row | (inputs[v] >> bit & 1) << v);
                    value | u64::from(table >> row & 1) << bit
                });
                assert_eq!(
                    reference(result.nodes(), width, &inputs, &mut values),
                    expected,
                    "{table:#x}"
                );
            }
        }
        for row in tables() {
            assert!(row.iter().all(Option::is_some));
        }
        // Known small formulas bound the table: parity has 5 nodes, majority 9.
        let parity = add(add(x(0), x(1)), x(2));
        let parity = sub(
            parity,
            mul(
                R::Lit(2),
                add(add(and(x(0), x(1)), and(x(0), x(2))), and(x(1), x(2))),
            ),
        );
        let parity = add(parity, mul(R::Lit(4), and(and(x(0), x(1)), x(2))));
        assert_eq!(
            simplified(&parity.build(64)).cost(),
            Cost {
                size: 5,
                arithmetic: 0
            }
        );
        let majority = sub(
            add(add(and(x(0), x(1)), and(x(0), x(2))), and(x(1), x(2))),
            mul(R::Lit(2), and(and(x(0), x(1)), x(2))),
        );
        let result = simplified(&majority.build(64));
        assert!(result.cost().size <= 9 && result.cost().arithmetic == 0);
    }

    #[test]
    fn wider_bitwise_functions_use_disjoint_and_shannon_splits() {
        let mut values = Vec::new();
        // a + b - (a & b) == a | b for bitwise a and b.
        let a = and(x(0), x(1));
        let b = and(x(2), x(3));
        let union = sub(add(a.clone(), b.clone()), and(a.clone(), b.clone()));
        assert_eq!(simplified(&union.build(32)), or(a, b).build(32));

        let a = xor(xor(x(0), x(1)), x(2));
        let b = and(or(x(3), x(4)), x(5));
        let union = sub(add(a.clone(), b.clone()), and(a.clone(), b.clone()));
        let truth = or(a, b);
        for width in [2, 64] {
            let result = simplified(&union.build(width));
            assert_eq!(result.cost().arithmetic, 0);
            assert!(result.cost().size <= 11, "{result:?}");
            let m = mask_of(width);
            let mut rng = Rng(SEED);
            for point in 0..4_096_u64 {
                let inputs: Vec<u64> = if width == 2 {
                    (0..6).map(|j| point >> (2 * j) & m).collect()
                } else {
                    (0..6).map(|_| rng.next()).collect()
                };
                assert_eq!(
                    reference(result.nodes(), width, &inputs, &mut values),
                    truth.eval(&inputs, m)
                );
            }
        }

        // Majority of five has no disjoint split; Shannon still proves a
        // bitwise result. As a sum of indicators it is linear.
        let mut sum = None;
        for point in (0_u32..32).filter(|point| point.count_ones() >= 3) {
            let literal = |v: u8| {
                if point >> v & 1 == 1 { x(v) } else { not(x(v)) }
            };
            let minterm = (1..5).fold(literal(0), |acc, v| and(acc, literal(v)));
            sum = Some(fold(sum, false, minterm));
        }
        let majority = sum.unwrap();
        assert!(majority.size() <= 256);
        let input = majority.build(2);
        let result = simplified(&input);
        assert_eq!(result.cost().arithmetic, 0);
        for point in 0..1_u64 << 10 {
            let inputs: Vec<u64> = (0..5).map(|j| point >> (2 * j) & 3).collect();
            assert_eq!(
                reference(result.nodes(), 2, &inputs, &mut values),
                majority.eval(&inputs, 3)
            );
        }
    }

    #[test]
    fn limits_and_malformed_nodes_are_refused() {
        let mut b = Builder::new();
        assert_eq!(b.var(MAX_VARIABLES, 8), Err(LinearMbaError::Variable(6)));
        assert_eq!(b.var(0, 0), Err(LinearMbaError::Width(0)));
        assert_eq!(b.var(0, 65), Err(LinearMbaError::Width(65)));
        assert_eq!(b.constant(1, 0), Err(LinearMbaError::Width(0)));
        assert!(matches!(
            b.not(NodeId(0)),
            Err(LinearMbaError::Operand { .. })
        ));
        assert!(b.finish(NodeId(0)).is_err());

        let mut root = b.var(0, 64).unwrap();
        for _ in 1..MAX_NODES {
            let one = b.var(0, 64).unwrap();
            root = b.add(root, one).unwrap();
        }
        let one = b.var(0, 64).unwrap();
        assert_eq!(b.add(root, one), Err(LinearMbaError::TooManyNodes));
        // A node that already exists is shared, not counted again.
        assert_eq!(b.var(0, 64), Ok(one));
        let full = b.finish(root).unwrap();
        assert_eq!(full.nodes().len(), MAX_NODES);
        // x + x + ... + x (256 times) is 256 * x.
        let (result, _) = simplify(&full).unwrap();
        assert_eq!(result, mul(x(0), R::Lit(256)).build(64));

        assert_eq!(BitExpr::from_nodes(&[]), Err(LinearMbaError::Empty));
        assert_eq!(
            BitExpr::from_nodes(&[Node::Not { operand: NodeId(0) }]),
            Err(LinearMbaError::Operand {
                node: 0,
                operand: 0
            })
        );
        assert_eq!(
            BitExpr::from_nodes(&[Node::Const {
                value: 0x100,
                width: 8
            }]),
            Err(LinearMbaError::Constant {
                value: 0x100,
                width: 8
            })
        );
        let many = vec![Node::Var { index: 0, width: 8 }; MAX_NODES + 1];
        assert_eq!(
            BitExpr::from_nodes(&many),
            Err(LinearMbaError::TooManyNodes)
        );

        let expr = sub(x(1), and(x(0), x(1))).build(16);
        let json = serde_json::to_string(&expr).unwrap();
        assert_eq!(serde_json::from_str::<BitExpr>(&json).unwrap(), expr);
        assert_eq!(serde_json::to_string(&expr).unwrap(), json);
        let forward = r#"{"nodes":[{"op":"not","operand":1},{"op":"var","index":0,"width":8}]}"#;
        assert!(serde_json::from_str::<BitExpr>(forward).is_err());
        let wide = r#"{"nodes":[{"op":"var","index":9,"width":8}]}"#;
        assert!(serde_json::from_str::<BitExpr>(wide).is_err());
    }

    #[test]
    fn deep_sharing_saturates_cost_and_still_folds() {
        let mut b = Builder::new();
        let mut doubled = b.var(0, 64).unwrap();
        for _ in 0..200 {
            doubled = b.add(doubled, doubled).unwrap();
        }
        let expr = b.finish(doubled).unwrap();
        assert_eq!(expr.cost().size, u32::MAX);
        // 2^200 * x is 0 modulo 2^64.
        let (result, _) = simplify(&expr).unwrap();
        assert_eq!(result, R::Lit(0).build(64));

        let mut b = Builder::new();
        let mut doubled = b.var(3, 64).unwrap();
        for _ in 0..63 {
            doubled = b.add(doubled, doubled).unwrap();
        }
        let (result, _) = simplify(&b.finish(doubled).unwrap()).unwrap();
        assert_eq!(result, mul(x(3), R::Lit(1 << 63)).build(64));
    }

    #[test]
    fn construction_order_does_not_change_the_expression() {
        let mut first = Builder::new();
        let y = first.var(1, 32).unwrap();
        let x0 = first.var(0, 32).unwrap();
        first.not(y).unwrap();
        let sum = first.add(x0, y).unwrap();
        let first = first.finish(sum).unwrap();
        assert_eq!(first, add(x(0), x(1)).build(32));
        assert_eq!(first.root().index(), 2);
        assert_eq!(first.evaluate(&[5, 7]), Some(12));
        assert_eq!(first.evaluate(&[5]), None);

        // (x | y) + (x & y) built leaves first, with a dead node, and built
        // operator by operator: the same expression and the same result.
        let mut second = Builder::new();
        let y = second.var(1, 64).unwrap();
        let x0 = second.var(0, 64).unwrap();
        second.xor(y, x0).unwrap();
        let both = second.and(x0, y).unwrap();
        let either = second.or(x0, y).unwrap();
        let sum = second.add(either, both).unwrap();
        let second = second.finish(sum).unwrap();
        let input = rule_input(MbaRule::OrPlusAnd, x(0), x(1)).build(64);
        assert_eq!(second, input);
        assert_eq!(second.nodes(), input.nodes());
        let expected = add(x(0), x(1)).build(64);
        assert_eq!(simplify(&second).map(|(result, _)| result), Some(expected));
        // Already minimal: nothing cheaper exists.
        assert_eq!(simplify(&first), None);
    }

    /// The symmetric function `truth(popcount)` of `arity` variables written
    /// in the conjunction basis, `sum over S of c_S * AND(S)`, with shared
    /// conjunction prefixes.
    fn symmetric(arity: u8, truth: fn(u32) -> bool, width: u8) -> BitExpr {
        let m = mask_of(width);
        let points = 1_usize << arity;
        let mut coefficients: Vec<u64> = (0..points)
            .map(|point| u64::from(truth(point.count_ones())))
            .collect();
        for i in 0..arity {
            let bit = 1 << i;
            for point in (0..points).filter(|point| point & bit != 0) {
                let lower = coefficients[point ^ bit];
                coefficients[point] = coefficients[point].wrapping_sub(lower) & m;
            }
        }
        let mut b = Builder::new();
        let mut sum: Option<NodeId> = None;
        for (subset, &coefficient) in coefficients.iter().enumerate().skip(1) {
            if coefficient == 0 {
                continue;
            }
            let mut term: Option<NodeId> = None;
            for v in (0..arity).filter(|v| subset >> v & 1 == 1) {
                let var = b.var(v, width).unwrap();
                term = Some(match term {
                    None => var,
                    Some(term) => b.and(term, var).unwrap(),
                });
            }
            let mut term = term.unwrap();
            if coefficient != 1 {
                let factor = b.constant(coefficient, width).unwrap();
                term = b.mul(term, factor).unwrap();
            }
            sum = Some(match sum {
                None => term,
                Some(sum) => b.add(sum, term).unwrap(),
            });
        }
        // The empty conjunction would be a constant term; no caller needs one.
        assert_eq!(coefficients[0], 0);
        b.finish(sum.unwrap()).unwrap()
    }

    #[test]
    fn the_work_budget_bounds_the_search_and_reports_a_stop() {
        let exactly_three = |count: u32| count == 3;
        // "Exactly three of six" has a large minimal bitwise form, and at
        // width 2 every residual splits: about 563,000 units unbounded.
        let hard = symmetric(6, exactly_three, 2);
        assert!(is_linear(&hard));
        let stop = SimplifyStop::BudgetExhausted {
            budget: DEFAULT_MAX_WORK,
        };
        assert_eq!(
            simplify_bounded(&hard, SimplifyLimits::default(), Cancellation::NEVER),
            Err(stop)
        );
        assert_eq!(simplify(&hard), None);
        let mut meter = Meter::new(SimplifyLimits::default(), Cancellation::NEVER);
        assert_eq!(simplify_metered(&hard, &mut meter), Err(stop));
        // The charge that failed was never worked off.
        assert!(
            (DEFAULT_MAX_WORK + 1..=DEFAULT_MAX_WORK + 64).contains(&meter.used),
            "{}",
            meter.used
        );

        // Any budget is honored, and a non-linear input costs nothing.
        let easy = rule_input(MbaRule::OrPlusAnd, x(0), x(1)).build(64);
        for max_work in [0, 3, 10] {
            assert_eq!(
                simplify_bounded(&easy, SimplifyLimits { max_work }, Cancellation::NEVER),
                Err(SimplifyStop::BudgetExhausted { budget: max_work })
            );
        }
        let product = mul(x(0), x(1)).build(64);
        assert_eq!(
            simplify_bounded(
                &product,
                SimplifyLimits { max_work: 0 },
                Cancellation::NEVER
            ),
            Ok(None)
        );

        // With room the same function is synthesized, and the result is the
        // truth table: bit k is set when exactly three inputs have bit k set.
        let wide = symmetric(6, exactly_three, 64);
        let limits = SimplifyLimits { max_work: 1 << 18 };
        let (result, proof) = simplify_bounded(&wide, limits, Cancellation::NEVER)
            .unwrap()
            .unwrap();
        assert_eq!(proof, Proof::OneBitTheorem);
        assert!(result.cost() < wide.cost());
        let mut rng = Rng(SEED ^ 0x3333);
        let mut values = Vec::new();
        for _ in 0..256 {
            let inputs: Vec<u64> = (0..6).map(|_| rng.next()).collect();
            let expected = (0..64).fold(0_u64, |value, bit| {
                let count: u32 = inputs.iter().map(|input| (input >> bit & 1) as u32).sum();
                value | u64::from(exactly_three(count)) << bit
            });
            assert_eq!(
                reference(result.nodes(), 64, &inputs, &mut values),
                expected
            );
        }

        let json = serde_json::to_value(SimplifyStop::BudgetExhausted { budget: 7 }).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"stop": "budget_exhausted", "budget": 7})
        );
    }

    #[test]
    fn cancellation_is_polled_every_256_units() {
        let majority = symmetric(5, |count| count >= 3, 64);
        let polls = std::cell::Cell::new(0_u64);
        let counted = || {
            polls.set(polls.get() + 1);
            false
        };
        let unlimited = SimplifyLimits { max_work: u64::MAX };
        let mut meter = Meter::new(unlimited, Cancellation::new(&counted));
        assert!(simplify_metered(&majority, &mut meter).unwrap().is_some());
        assert!(meter.used > 4 * CANCEL_INTERVAL, "{}", meter.used);
        // Once at the start, then at every multiple of 256 units.
        assert_eq!(polls.get(), 1 + meter.used / CANCEL_INTERVAL);

        // Canceled at the third poll: the search stops within one interval.
        let polls = std::cell::Cell::new(0_u64);
        let third = || {
            polls.set(polls.get() + 1);
            polls.get() >= 3
        };
        let mut meter = Meter::new(SimplifyLimits::default(), Cancellation::new(&third));
        assert_eq!(
            simplify_metered(&majority, &mut meter),
            Err(SimplifyStop::Cancelled)
        );
        assert!(
            (2 * CANCEL_INTERVAL..=2 * CANCEL_INTERVAL + 64).contains(&meter.used),
            "{}",
            meter.used
        );
        let always = || true;
        assert_eq!(
            simplify_bounded(
                &majority,
                SimplifyLimits::default(),
                Cancellation::new(&always)
            ),
            Err(SimplifyStop::Cancelled)
        );
    }

    #[test]
    fn deserialization_stops_at_the_node_limit() {
        let node = r#"{"op":"var","index":0,"width":8}"#;
        let nodes = vec![node; MAX_NODES + 1].join(",");
        // Whatever follows the first node past the limit is never read.
        let text = format!(r#"{{"nodes":[{nodes},{{"op":"bogus"}}]}}"#);
        let error = serde_json::from_str::<BitExpr>(&text).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("limited to {MAX_NODES} nodes")),
            "{error}"
        );
        let nodes = vec![node; MAX_NODES].join(",");
        let at_limit = format!(r#"{{"nodes":[{nodes}]}}"#);
        let expr = serde_json::from_str::<BitExpr>(&at_limit).unwrap();
        assert_eq!(expr.nodes(), [Node::Var { index: 0, width: 8 }]);
    }

    #[test]
    fn linear_cost_matches_the_rendered_cost_and_value() {
        let mut rng = Rng(SEED ^ 0x1234);
        let mut values = Vec::new();
        for width in [1, 4, 64] {
            let m = mask_of(width);
            let pick = |rng: &mut Rng| match rng.below(6) {
                0 => 0,
                1 => 1,
                2 => m,
                3 => 2,
                4 => m.wrapping_sub(1) & m,
                _ => rng.next() & m,
            };
            for _ in 0..512 {
                let count = rng.below(4) as usize;
                let terms: Vec<(u64, Formula)> = (0..count)
                    .map(|_| {
                        let first = rng.below(3) as u8;
                        let formula = if rng.below(2) == 0 {
                            Formula::leaf(Gate::Var(first))
                        } else {
                            Formula::conjunction(&[first, first + 1]).unwrap()
                        };
                        (pick(&mut rng), formula)
                    })
                    .collect();
                let linear = Linear {
                    terms,
                    constant: pick(&mut rng),
                };
                let rendered = linear.render(width).unwrap();
                assert_eq!(rendered.cost(), linear.cost(m), "width {width}");
                let inputs: Vec<u64> = (0..4).map(|_| rng.next() & m).collect();
                let expected = linear.terms.iter().fold(linear.constant, |sum, (c, f)| {
                    let value = match f.0[..] {
                        [Gate::Var(v)] => inputs[usize::from(v)],
                        [Gate::Var(a), Gate::Var(b), Gate::And(0, 1)] => {
                            inputs[usize::from(a)] & inputs[usize::from(b)]
                        }
                        _ => unreachable!(),
                    };
                    sum.wrapping_add(c.wrapping_mul(value))
                }) & m;
                assert_eq!(
                    reference(rendered.nodes(), width, &inputs, &mut values),
                    expected
                );
            }
        }
    }
}
