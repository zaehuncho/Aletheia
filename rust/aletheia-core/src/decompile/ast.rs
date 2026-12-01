//! Experimental, versioned syntax tree for native pseudocode.
//!
//! Arena IDs are local to one function. Persistent variable edits use
//! instruction-relative anchors so they can survive a rebuild of the tree.

mod anchors;
pub mod check;
pub(super) mod compact;
pub mod edits;
pub use anchors::VariableResolution;

use crate::ir::{
    Condition, Gpr, Location, Operation, Register, ScalarWidth, Source, Target, Value, Width,
};
use serde::{Deserialize, Serialize};

pub const AST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StmtId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExprId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LabelId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VarId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionAst {
    pub schema_version: u32,
    pub ir_schema_version: u32,
    pub entry_va: u64,
    pub signature: Signature,
    pub variables: Vec<Variable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register_flow: Option<RegisterFlow>,
    pub labels: Vec<Label>,
    pub stmts: Vec<Stmt>,
    pub exprs: Vec<Expr>,
    pub body: StmtId,
    pub elided: Vec<Elided>,
    pub metrics: Metrics,
    pub passes: Vec<PassReport>,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub name: String,
    pub result: Option<TypeRef>,
    /// A reaching result exists, but its width or value is unresolved.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unresolved_result: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integer_result: Option<Width>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scalar_result: Option<ScalarWidth>,
    pub parameters: Vec<VarId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Variable {
    pub name: String,
    pub anchor: Option<VarAnchor>,
    pub width: Option<Width>,
    pub ty: Option<TypeRef>,
}

/// Recovered variable IDs for the parent registers of the native IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterFlow {
    pub inputs: Vec<RegisterInput>,
    pub accesses: Vec<RegisterAccess>,
    pub phis: Vec<RegisterPhi>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterInput {
    pub register: Gpr,
    pub variable: VarId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<VarId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterAccess {
    pub va: u64,
    pub register: Gpr,
    /// A reaching use, including conservative reads at call and unknown instructions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<VarId>,
    /// The outgoing definition, which can represent a clobber.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<VarId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterPhi {
    pub va: u64,
    pub register: Gpr,
    pub variable: VarId,
    pub inputs: Vec<RegisterPhiInput>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterPhiInput {
    /// The incoming instruction address. The function entry edge has no predecessor.
    pub predecessor_va: Option<u64>,
    pub variable: VarId,
}

/// The provisional AST representation of a type-library reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeRef {
    pub library: u16,
    pub id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VarAnchor {
    Argument { position: u8 },
    Stack { entry_offset: i64, width_bits: u16 },
    Register { gpr: Gpr, first_def_rva: u32 },
    Global { rva: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    pub name: String,
    pub va: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stmt {
    pub kind: StmtKind,
    pub origins: Vec<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate_of: Option<StmtId>,
    /// Extra bytes popped by a native return, in addition to the return slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_stack_adjust: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum StmtKind {
    Block(Vec<StmtId>),
    Assign {
        target: ExprId,
        value: ExprId,
    },
    Eval(ExprId),
    If {
        cond: ExprId,
        then: StmtId,
        otherwise: Option<StmtId>,
    },
    While {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<LabelId>,
        cond: ExprId,
        body: StmtId,
    },
    DoWhile {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<LabelId>,
        body: StmtId,
        /// Effects that run before the condition, including after a continue.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        condition_effects: Option<StmtId>,
        cond: ExprId,
    },
    For {
        init: Option<StmtId>,
        cond: Option<ExprId>,
        step: Option<StmtId>,
        body: StmtId,
    },
    Loop {
        body: StmtId,
    },
    Switch {
        selector: ExprId,
        cases: Vec<Case>,
        default: Option<StmtId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guard: Option<SwitchGuard>,
    },
    Break {
        label: Option<LabelId>,
    },
    Continue {
        label: Option<LabelId>,
    },
    Goto {
        label: LabelId,
        reason: FallbackReason,
    },
    Label(LabelId),
    Return(Option<ExprId>),
    /// A terminal jump to a separate entry whose effects are unavailable.
    TailTransfer {
        target_va: u64,
    },
    /// A direct jump out of this procedure with unproved calling semantics.
    ProcedureJump {
        target_va: u64,
    },
    /// A terminal jump through a preserved Win64 argument value.
    CallbackTailTransfer {
        register: Register,
        incoming: Gpr,
    },
    /// A terminal jump through a named PE import slot without an execution model.
    ImportTailTransfer {
        slot_va: u64,
        library: String,
        symbol: String,
    },
    /// A transfer out of an independently entered exception fragment.
    ExceptionTransfer(ExceptionTransfer),
    Try {
        body: StmtId,
        handlers: Vec<Handler>,
    },
    Asm {
        va: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<String>,
    },
    Unresolved {
        kind: UnresolvedKind,
        va: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<String>,
    },
    Comment(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExceptionTransfer {
    /// Return to the runtime caller using the native return slot.
    Return {
        stack_adjust: u16,
    },
    Jump {
        target_va: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    pub first: u64,
    pub last: Option<u64>,
    pub body: StmtId,
}

/// If the condition is false, execute the switch's default directly. If it
/// is true, run setup, select a case, and use `unresolved` for an unknown case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchGuard {
    pub condition: ExprId,
    pub setup: Option<StmtId>,
    pub unresolved: StmtId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handler {
    pub kind: HandlerKind,
    pub filter: Option<ExprId>,
    pub body: StmtId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<ExceptionHandler>,
}

/// Image addresses of the exception record and its separately decoded code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionHandler {
    pub record_va: u64,
    pub entry_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<ExceptionFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionFilter {
    pub entry_va: u64,
    pub body: StmtId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HandlerKind {
    Except,
    Finally,
    Catch { ty: Option<TypeRef> },
    Unwind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnresolvedKind {
    IndirectTransfer,
    MissingTarget,
    ExceptionEdge,
    UnsupportedEffect,
    Budget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expr {
    pub kind: ExprKind,
    pub width: Option<Width>,
    pub ty: Option<TypeRef>,
    pub origins: Vec<Origin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ExprKind {
    Var(VarId),
    Const {
        bits: u64,
        present: Presentation,
    },
    Str {
        va: u64,
        encoding: StringEncoding,
        text: String,
    },
    Unary {
        op: UnaryOperator,
        a: ExprId,
    },
    Binary {
        op: BinaryOperator,
        a: ExprId,
        b: ExprId,
    },
    Compare {
        op: CompareOperator,
        signed: bool,
        a: ExprId,
        b: ExprId,
    },
    Cast {
        to: TypeRef,
        a: ExprId,
    },
    Load {
        address: ExprId,
        width: Width,
    },
    AddressOf(ExprId),
    Field {
        base: ExprId,
        offset: i64,
        name: String,
    },
    Index {
        base: ExprId,
        index: ExprId,
        scale: u32,
    },
    Call {
        target: Callee,
        args: Vec<ExprId>,
    },
    Ternary {
        cond: ExprId,
        then: ExprId,
        otherwise: ExprId,
    },
    Comma(Vec<ExprId>),
    Intrinsic {
        name: String,
        args: Vec<ExprId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        native: Option<NativeIntrinsic>,
    },
    Idiom {
        rule: String,
        args: Vec<ExprId>,
        original: ExprId,
        proof: Proof,
    },
}

/// Executable operands for a native Evidence intrinsic. The display text
/// can carry annotations and is never parsed by the interpreter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeIntrinsic {
    IntegerEffect {
        source: Source,
        operation: Box<Operation>,
    },
    VectorEffect {
        source: Source,
        operation: Box<Operation>,
    },
    Branch {
        condition: Condition,
        target_va: u64,
        fallthrough_va: u64,
        /// A typed expression for the taken edge when the compared values
        /// retain their reaching definitions at the branch.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        predicate: Option<Box<BranchPredicate>>,
    },
    /// The arguments are pairs of original comparison and branch expressions.
    ComparisonSwitch {
        register: Register,
    },
    /// The register holds one of the destinations proved from this stack table.
    StackTailTarget {
        source: Source,
        load_va: u64,
        register: Register,
        targets: Vec<u64>,
    },
    CaptureSwitch {
        dispatch_va: u64,
        register: Register,
    },
    JumpTable {
        table: Box<crate::switches::JumpTable>,
        destination: Location,
    },
    ReturnValue {
        width: Width,
    },
    ScalarReturnValue {
        width: ScalarWidth,
    },
    Call {
        source: Source,
        target: Target,
        return_va: u64,
    },
    ImportTailCall {
        source: Source,
        slot_va: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<Width>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        register: Option<Register>,
    },
    LocalTailCall {
        source: Source,
        target_va: u64,
        width: Width,
    },
    Annotation,
    Always,
    /// A synthetic true loop test. C keeps a private volatile access here
    /// to preserve a path that can keep running under optimization.
    LoopProgress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchPredicate {
    pub source: Source,
    pub left: Value,
    pub right: Value,
    pub operation: PredicateOperation,
    pub comparison: CompareOperator,
    pub signed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredicateOperation {
    Compare,
    /// Compare the bitwise AND of both operands with zero.
    BitTest,
    /// Select a bit in the left operand using the right operand modulo its width.
    SelectedBit,
    /// Compare the width-limited register value written by source with zero.
    Result,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Callee {
    Direct { va: u64 },
    Import { slot_va: u64 },
    Indirect { address: ExprId },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnaryOperator {
    Negate,
    BitNot,
    LogicalNot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryOperator {
    Add,
    Subtract,
    Multiply,
    Divide,
    Remainder,
    BitAnd,
    BitOr,
    BitXor,
    ShiftLeft,
    ShiftRightLogical,
    ShiftRightArithmetic,
    LogicalAnd,
    LogicalOr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOperator {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Presentation {
    Hex,
    SignedDecimal,
    UnsignedDecimal,
    Character,
    Named { text: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf8,
    Utf16Le,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    pub va: u64,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Defines,
    Reads,
    Controls,
    Dispatch,
    Folded,
    Scaffolding,
    Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Proof {
    ClosedForm { rule: String },
    Solver { verdict: SolverVerdict },
    Sampled { inputs: u32, seed: u64 },
    Metadata { source: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SolverVerdict {
    Proved,
    Refuted,
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Elided {
    pub va: u64,
    pub reason: ElisionReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElisionReason {
    DeadFlags,
    DeadRegister,
    Scaffolding,
    Nop,
    EncodedByStructure,
    Folded,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metrics {
    pub gotos: u32,
    pub labels: u32,
    pub unresolved_transfers: u32,
    pub fallback_regions: Vec<FallbackRegion>,
    pub duplicated_stmts: u32,
    pub register_refs: Vec<u64>,
    pub flag_refs: Vec<u64>,
    pub variables: u32,
    pub folded: u32,
    pub elided: u32,
    pub max_depth: u32,
    pub budget_stops: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackRegion {
    pub entry_va: u64,
    pub reason: FallbackReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    Irreducible,
    MultiEntryLoop,
    ConditionBudget,
    NestingBudget,
    ExceptionEdge,
    UnresolvedEdge,
    OverlappingInstructions,
    AlternateEntry,
    FlatRendering,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassReport {
    pub name: String,
    pub changed: bool,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    pub va: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}
