"""Lightweight symbolic execution over Aletheia's pre-SSA bounded-op IR.

This is the "can we get *there*, and what would it take?" sibling of
:mod:`aletheia.dataflow` / :mod:`aletheia.structuring`.  It is an
**Angr/BAP-lite** primitive scoped strictly to what :mod:`aletheia.ir` already
gives us: a small symbolic-integer **term algebra** with constant folding, a
path-conditioned **interpreter** over the linear IR, and a CFG **path
enumerator** that together answer two questions:

* *Can execution reach this basic block?*  -- :func:`is_reachable`.
* *What path conditions must hold for it to?* -- :func:`path_condition`.

It works on the *pre-SSA* linear form the lifter emits (it does **not** run
``build_ssa``): it just interprets each :class:`~aletheia.ir.IRInsn` op in turn,
threading a :class:`SymState` of symbolic register / memory / flag values and an
accumulated list of path constraints.

FROZEN REFERENCE.  The native ``aletheia_core::sym`` layer (suite plan T09)
replaces this engine.  Per master plan A15 this module receives soundness fixes
only (T09-P4 and its follow-ups); new analyses are not ported to it.

--------------------------------------------------------------------------------
HONEST SCOPE -- this is NOT a solver.  Read this before trusting an answer.
--------------------------------------------------------------------------------
:func:`analyze_reachability` gives one of three answers:

* ``reachable=True, complete=True`` with a ``path``: a path whose constraints
  the structural check below could not refute.  This **over-approximates**: the
  path may still be infeasible under real arithmetic.
* ``reachable=False, complete=True``: every path from the entry to the target
  was enumerated without any bound cutting the search, and each one carries a
  constraint that folds to ``CONST(0)``.  This is sound under the assumptions
  listed below.
* ``reachable=True, complete=False``, ``path=None``: no feasible path was
  found, but either a bound (``max_paths``, ``max_depth``, ``loop_visits``,
  ``max_steps``, or ``recursion``) stopped the search, or an unresolved
  indirect jump the CFG reaches may lead to the target (``indirect_jump``,
  assumption 4).  Reachability is unknown, so it is reported reachable;
  ``stopped_by`` names the cause.  A budget stop is never reported as
  unreachable.

The satisfiability check is **structural**, not a decision procedure:

* After :func:`simplify`, any path-condition term that reduces to a concrete
  ``CONST(0)`` is *unsatisfiable* (that branch cannot be taken); anything else is
  *assumed satisfiable*.  So a concretely-false constraint (``5 == 6``) is caught
  and correctly rejected, but a genuinely-infeasible **symbolic** conjunction
  (e.g. ``x + y > 10  AND  x < 5  AND  y < 5``) is **not** solved -- every one of
  those terms passes the structural check, so the path is reported reachable.
* We add exactly **one** form of propagation on top of pure folding:
  **equality-with-constant substitution.**  When a branch asserts ``sym == C``
  (or ``low_bits(sym) == C`` for a sub-register compare) we record the binding
  and substitute it into every later (and earlier) constraint; a subsequent
  contradictory equality then folds to ``CONST(0)`` and the path is killed.

Assumptions under which "unreachable" is sound.  These are all of them; an
answer about code that breaks one is not sound:

1. **The IR is faithful.**  The lifted bytes are the bytes that run (no
   self-modifying code), and the lifter's own simplifications are inherited:

   * ``ah`` / ``bh`` / ``ch`` / ``dh`` are folded onto ``al`` / ``bl`` /
     ``cl`` / ``dl``.
   * Under a 32-bit address-size prefix (``0x67``), memory operands keep
     64-bit base / index registers, and ``loop`` / ``loope`` / ``loopne``
     count with ``rcx`` instead of ``ecx``.
   * ``push rsp`` stores the already-decremented ``rsp``; ``pop rsp`` adds
     the slot size to the popped value; ``pop [rsp+d]`` writes to the slot
     address computed before the increment; ``push`` / ``pop`` of ``fs`` or
     ``gs`` move ``rsp`` by 2 instead of 8.

   The lifter also writes only ``al`` for the one-operand 8-bit ``mul`` /
   ``imul`` / ``div`` / ``idiv``, which really write all of ``ax``.  The
   engine corrects that case itself (see MUL / IMUL and DIV / IDIV below), so
   it is not an assumption.
2. **Calls follow the Windows x64 ABI** and return to the instruction after
   the call.  A ``CALL`` havocs ``rax``, ``rcx``, ``rdx``, ``r8``-``r11``,
   every flag, and all memory, and preserves ``rbx``, ``rbp``, ``rdi``,
   ``rsi``, ``rsp``, and ``r12``-``r15``.  A callee that breaks the ABI breaks
   this assumption.
3. **Memory cells.**  Memory is a cache of cells keyed by address term.  A store
   drops every cell it may overlap.  Two cells are provably disjoint only when
   both addresses are constants, or the same base term plus constant offsets,
   and their byte ranges do not overlap; pointers with different bases are
   assumed to alias.  ``rip`` reads as a per-instruction symbol (the IR does not
   carry instruction lengths), and an ``fs:`` / ``gs:`` operand adds a symbolic
   segment base.  A memory operand with no base, index, or displacement (the
   lifter's marker for an operand it could not decode) is an unknown address.
4. **The CFG is complete.**  Every transfer of control the code can make is
   an edge in ``IRBlock.succs``, with one exception the engine detects: an
   indirect ``JMP`` (register or memory target) in a block with no
   successors, or a ``bnd`` / ``notrack`` indirect jump the lifter left as
   ``UNDEF``, makes the answer unknown (``stopped_by="indirect_jump"``)
   whenever the CFG reaches its block from the entry.  Assumed and not
   checked: ``ret`` returns to the caller (no ``push`` / ``ret`` jump, no
   rewritten return address); a jump or branch that leaves the function never
   comes back into it; no exception, interrupt, or signal handler (SEH, a
   vectored handler, a faulting ``div``, ``int3``, ``ud2``) transfers control
   into the function; an indirect jump whose block lists successors goes only
   to those.  ``target_block`` must be a block start: an address that is not
   a key of ``func.blocks`` (an instruction in the middle of a block, or a
   block the lifter dropped because no CFG edge reaches it) is reported
   unreachable, with a note that says so, unless an unresolved jump makes it
   unknown.

How each op is modelled.  Anything not modelled exactly becomes a fresh symbol
(an over-approximation), never a wrong value:

* **Registers.**  A read is truncated to its access width, a 32-bit write
  zero-extends, and an 8- or 16-bit write merges into the parent register.
  Operands are resized to the instruction's width before the op is applied.
* **Flags.**  The state tracks which flags the last flag-writing instruction
  wrote (its ``SETFLAG`` group, :attr:`SymState.flags_written`) and how they
  were computed (:attr:`SymState.last_cmp`).  ``cmp`` and a two-operand ``sub``
  (including ``dec``) give a *cmp* context; ``test`` and ``and`` give a *test*
  context, which applies only once the group writes ZF (so ``bt``, which the
  lifter lowers to ``TEST`` plus a lone CF write, is not mistaken for
  ``test``).  A branch whose predicate reads a flag the last group did not
  write -- CF after ``dec``, ZF after ``imul`` -- or whose flags came from any
  other writer becomes a fresh boolean.  ``DIV`` / ``IDIV`` leave every flag
  fresh.  ``loope`` / ``loopne`` are taken only if ``rcx != 0`` and the ZF
  predicate holds; with no known ZF the fall-through is unconstrained.
* **SXT** is ``ite(lt(x, 0), x | high_mask, x)`` at the destination width.
* **MUL / IMUL** keep the low half exactly; the high half (the one-operand form
  writing ``rdx``) is fresh.  The one-operand 8-bit form writes the exact
  16-bit product to ``ax`` (zero-extended operands for ``mul``, sign-extended
  for ``imul``).  ``DIV`` / ``IDIV`` / ``ROL`` / ``ROR`` results are fresh;
  the 8-bit ``div`` / ``idiv`` makes all of ``ax`` fresh (quotient in ``al``,
  remainder in ``ah``).  Shift counts are masked to 5 bits (6 for 64-bit
  operands), like x86.
* **UNDEF / SYSCALL / INT / HLT** have unknown effects: every general-purpose
  register, every flag, and all memory become fresh, plus the op's ``dst``.
* A ``jcc`` whose taken and fall-through targets are the same adds no
  constraint.

Fresh-symbol names come from a counter held in :class:`SymState`, so the same
query run twice in one process produces the same names.

Cost.  Terms are hash-consed: structurally equal terms are one object, so
``==`` and ``hash`` (the memory-cell keys use both) are identity checks.  The
key that orders commutative operands has a fixed size -- the node's kind,
operator, constant, name and width, then a 128-bit BLAKE2b digest of its
children's digests -- and is computed once, when the node is interned, so
comparing two keys costs constant time however deep the terms are and however
much they share.  The tree walks in :func:`simplify` and the constant
substitution are memoized per call.  What this guarantees:

* Building a term costs time linear in its number of distinct nodes: constant
  time per node, whether its operands are one subterm (``add rax, rax``
  repeated) or two different deep terms that share structure (``add rax,
  rcx ; add rcx, rax`` repeated, whose expanded tree is Fibonacci-sized).
* Each walk of a term -- one :func:`simplify` or one substitution -- also costs
  time linear in its number of distinct nodes, not in the size of its expanded
  tree.
* A query repeats walks: every branch constraint is simplified, each new
  constant binding re-checks every earlier constraint, and each enumerated
  path (at most ``max_paths``) is executed afresh.  Its cost is that per-walk
  bound times those counts; nothing bounds it more tightly.

Ordering by digest, not by structure, is deterministic across runs.  Two
different terms whose digests collided would keep their given order, so
``add(a, b)`` and ``add(b, a)`` could stay two terms: that loses a
simplification, never soundness.

Stdlib only.  :mod:`aletheia.ir` is imported for its types and never modified.
The tree walks are recursive; a term too deep for Python's recursion limit
raises ``RecursionError`` from :func:`step` / :func:`symexec_path`, which
:func:`analyze_reachability` reports as an unknown (``stopped_by="recursion"``).
"""
from __future__ import annotations

import hashlib
import threading
import weakref
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Dict, FrozenSet, List, Optional, Tuple

from aletheia.ir import IRFunction, IRInsn, Op, Value, VTag


# ===========================================================================
# the term algebra
# ===========================================================================
class Kind(IntEnum):
    CONST = 1   # concrete integer (imm + width)
    SYM = 2     # named symbolic input, e.g. "arg0", "mem[0x1000]#3", "rcx0"
    OP = 3      # unary/binary operator (see Term.op)
    ITE = 4     # if-then-else: args = (cond, then, else)


@dataclass(frozen=True, eq=False, init=False)
class Term:
    """An immutable, hash-consed term node.

    Constructing a term interns it: two structurally equal terms are the same
    object.  ``==`` and ``hash`` are therefore identity operations (O(1), no
    tree walk), and a term that reuses a subterm is a DAG whose number of
    distinct nodes bounds every walk in this module.  ``str()`` renders the
    expanded tree and is meant for small terms."""
    kind: Kind
    op: str = ""                     # for OP nodes (see the constructor names below)
    args: Tuple["Term", ...] = ()
    imm: int = 0                     # CONST value (already width-masked)
    name: str = ""                   # SYM name
    width: int = 64                  # bit width

    def __new__(cls, kind: Kind, op: str = "", args: Tuple["Term", ...] = (),
                imm: int = 0, name: str = "", width: int = 64) -> "Term":
        if kind.__class__ is not Kind:
            kind = Kind(kind)
        return _intern(cls, kind, op, tuple(args), imm, name, width)

    # interned objects are immutable and unique: copies are the object itself
    def __reduce__(self):
        return (type(self), (self.kind, self.op, self.args, self.imm,
                             self.name, self.width))

    def __copy__(self) -> "Term":
        return self

    def __deepcopy__(self, memo) -> "Term":
        return self

    # -- rendering (debug / path-condition display) -----------------------
    def __str__(self) -> str:        # pragma: no cover - convenience
        if self.kind is Kind.CONST:
            return f"{self.imm:#x}" if self.imm > 9 else str(self.imm)
        if self.kind is Kind.SYM:
            return self.name
        if self.kind is Kind.ITE:
            return f"ite({self.args[0]}, {self.args[1]}, {self.args[2]})"
        if self.op in ("trunc", "zext"):
            return f"{self.op}{self.width}({self.args[0]})"
        if len(self.args) == 1:
            return f"{self.op}({self.args[0]})"
        return f"({self.args[0]} {self.op} {self.args[1]})"


_M64 = (1 << 64) - 1


def _mask(width: int) -> int:
    return (1 << width) - 1 if width and width > 0 else _M64


def _to_signed(x: int, width: int) -> int:
    x &= _mask(width)
    if width and x >= (1 << (width - 1)):
        return x - (1 << width)
    return x


# The intern table.  Values are weak, so a term lives only as long as something
# else refers to it; the lock keeps "look up, else insert" atomic, so two
# structurally equal terms can never be two objects.
_INTERN: "weakref.WeakValueDictionary[tuple, Term]" = weakref.WeakValueDictionary()
_INTERN_LOCK = threading.Lock()


def _digest(kind: Kind, op: str, imm: int, name: str, width: int,
            args: Tuple[Term, ...]) -> bytes:
    """A 128-bit structural digest of a node: its own fields, length-prefixed
    so no two field lists encode alike, then its children's digests.  BLAKE2b
    is unkeyed and stable, so the digest -- and the operand order built on it
    -- is the same in every process."""
    h = hashlib.blake2b(digest_size=16)
    for part in (str(int(kind)), op, str(imm), name, str(width)):
        data = part.encode("utf-8", "surrogatepass")
        h.update(len(data).to_bytes(8, "little"))
        h.update(data)
    h.update(len(args).to_bytes(8, "little"))
    for a in args:
        h.update(a._d)
    return h.digest()


def _intern(cls, kind: Kind, op: str, args: Tuple[Term, ...], imm: int,
            name: str, width: int) -> Term:
    """The unique ``cls`` node with these fields.  ``args`` holds interned
    terms, so hashing and comparing the signature looks at each child once
    (identity), never at a subtree."""
    sig = (cls, kind, op, args, imm, name, width)
    with _INTERN_LOCK:
        t = _INTERN.get(sig)
        if t is None:
            t = object.__new__(cls)
            object.__setattr__(t, "kind", kind)
            object.__setattr__(t, "op", op)
            object.__setattr__(t, "args", args)
            object.__setattr__(t, "imm", imm)
            object.__setattr__(t, "name", name)
            object.__setattr__(t, "width", width)
            digest = _digest(kind, op, imm, name, width, args)
            object.__setattr__(t, "_d", digest)
            # the fixed-size ordering key: no child key is nested in it
            object.__setattr__(t, "_k", (int(kind), op, imm, name, width, digest))
            _INTERN[sig] = t
        return t


def _key(t: Term):
    """A total-order key used to canonicalise commutative operands so that
    ``add(a, b)`` and ``add(b, a)`` build the same term.  It is the node's
    kind, operator, constant, name and width (so a constant sorts before a
    symbol, and a symbol before an operator), then its structural digest, all
    computed once when the term is interned.  It has a fixed size, so
    comparing two keys takes constant time, whatever the terms' depth."""
    return t._k


# -- leaf constructors -----------------------------------------------------
def k(n: int, width: int = 64) -> Term:
    """A concrete constant, masked to ``width``."""
    return Term(Kind.CONST, imm=n & _mask(width), width=width)


def sym(name: str, width: int = 64) -> Term:
    """A named symbolic input."""
    return Term(Kind.SYM, name=name, width=width)


def _is_const(t: Term, val: Optional[int] = None) -> bool:
    if t.kind is not Kind.CONST:
        return False
    return val is None or t.imm == (val & _mask(t.width))


# -- fold tables for concrete-only binary ops ------------------------------
def _fold_bin(op: str, a: int, b: int, w: int) -> int:
    m = _mask(w)
    if op == "add":
        return (a + b) & m
    if op == "sub":
        return (a - b) & m
    if op == "and":
        return (a & b) & m
    if op == "or":
        return (a | b) & m
    if op == "xor":
        return (a ^ b) & m
    if op == "mul":
        return (a * b) & m
    if op in ("shl", "shr", "sar"):
        # x86 masks the count to 5 bits, or 6 bits for a 64-bit operand, even
        # for 8- and 16-bit operands (so `shl al, 9` gives 0, not `al << 1`).
        c = b & (0x3F if w > 32 else 0x1F)
        if op == "shl":
            return (a << c) & m
        if op == "shr":                         # logical (unsigned)
            return ((a & m) >> c) & m
        return (_to_signed(a, w) >> c) & m      # arithmetic (signed)
    # comparisons -> boolean 0/1
    if op == "eq":
        return 1 if (a & m) == (b & m) else 0
    if op == "ne":
        return 1 if (a & m) != (b & m) else 0
    if op == "lt":
        return 1 if _to_signed(a, w) < _to_signed(b, w) else 0
    if op == "le":
        return 1 if _to_signed(a, w) <= _to_signed(b, w) else 0
    if op == "gt":
        return 1 if _to_signed(a, w) > _to_signed(b, w) else 0
    if op == "ge":
        return 1 if _to_signed(a, w) >= _to_signed(b, w) else 0
    if op == "ltu":
        return 1 if (a & m) < (b & m) else 0
    if op == "leu":
        return 1 if (a & m) <= (b & m) else 0
    if op == "gtu":
        return 1 if (a & m) > (b & m) else 0
    if op == "geu":
        return 1 if (a & m) >= (b & m) else 0
    raise ValueError(f"unknown binary op {op!r}")


_COMMUTATIVE = frozenset({"add", "and", "or", "xor", "mul", "eq", "ne"})
_COMPARISONS = frozenset({"eq", "ne", "lt", "le", "gt", "ge",
                          "ltu", "leu", "gtu", "geu"})
# result of a comparison on equal operands (x <op> x): reflexively true/false
_REFLEX = {"eq": 1, "ne": 0, "le": 1, "ge": 1, "leu": 1, "geu": 1,
           "lt": 0, "gt": 0, "ltu": 0, "gtu": 0}


def _bin(op: str, a: Term, b: Term, width: Optional[int] = None) -> Term:
    """Generic binary smart constructor: folds concrete args, applies the
    per-op identities registered below, and canonicalises commutative operands.

    Operands of different widths are compared and combined at the wider width
    (the narrower one reads as zero-extended); the interpreter resizes operands
    to the instruction width first, so this only matters for hand-built terms."""
    w = width if width is not None else max(a.width, b.width)
    rw = 1 if op in _COMPARISONS else w         # comparisons are 1-bit booleans

    if a.kind is Kind.CONST and b.kind is Kind.CONST:
        return k(_fold_bin(op, a.imm, b.imm, w), rw)

    # same-operand reflexive rules (documented simplifier rules); terms are
    # interned, so structural equality is identity
    if a is b:
        if op in ("sub", "xor"):
            return k(0, w)
        if op in ("and", "or"):
            return a
        if op in _COMPARISONS:
            return k(_REFLEX[op], rw)

    allones = _mask(w)
    # additive / bitwise identities with a constant operand
    if op == "add":
        if _is_const(a, 0):
            return b
        if _is_const(b, 0):
            return a
    elif op == "sub":
        if _is_const(b, 0):
            return a
    elif op == "or":
        if _is_const(a, 0):
            return b
        if _is_const(b, 0):
            return a
        if _is_const(a, allones) or _is_const(b, allones):
            return k(allones, w)
    elif op == "xor":
        if _is_const(a, 0):
            return b
        if _is_const(b, 0):
            return a
    elif op == "and":
        if _is_const(a, 0) or _is_const(b, 0):
            return k(0, w)
        if _is_const(a, allones):
            return b
        if _is_const(b, allones):
            return a
    elif op == "mul":
        if _is_const(a, 0) or _is_const(b, 0):
            return k(0, w)
        if _is_const(a, 1):
            return b
        if _is_const(b, 1):
            return a
    elif op in ("shl", "shr", "sar"):
        if _is_const(b, 0):
            return a

    args = (a, b)
    if op in _COMMUTATIVE:
        args = tuple(sorted((a, b), key=_key))
    return Term(Kind.OP, op=op, args=args, width=rw)


# -- named binary constructors --------------------------------------------
def add(a: Term, b: Term) -> Term: return _bin("add", a, b)
def sub(a: Term, b: Term) -> Term: return _bin("sub", a, b)
def and_(a: Term, b: Term) -> Term: return _bin("and", a, b)
def or_(a: Term, b: Term) -> Term: return _bin("or", a, b)
def xor(a: Term, b: Term) -> Term: return _bin("xor", a, b)
def shl(a: Term, b: Term) -> Term: return _bin("shl", a, b)
def shr(a: Term, b: Term) -> Term: return _bin("shr", a, b)
def sar(a: Term, b: Term) -> Term: return _bin("sar", a, b)
def mul(a: Term, b: Term) -> Term: return _bin("mul", a, b)
def eq(a: Term, b: Term) -> Term: return _bin("eq", a, b)
def ne(a: Term, b: Term) -> Term: return _bin("ne", a, b)
def lt(a: Term, b: Term) -> Term: return _bin("lt", a, b)
def le(a: Term, b: Term) -> Term: return _bin("le", a, b)
def gt(a: Term, b: Term) -> Term: return _bin("gt", a, b)
def ge(a: Term, b: Term) -> Term: return _bin("ge", a, b)
def ltu(a: Term, b: Term) -> Term: return _bin("ltu", a, b)
def leu(a: Term, b: Term) -> Term: return _bin("leu", a, b)
def gtu(a: Term, b: Term) -> Term: return _bin("gtu", a, b)
def geu(a: Term, b: Term) -> Term: return _bin("geu", a, b)


# -- unary constructors ----------------------------------------------------
def neg(a: Term) -> Term:
    if a.kind is Kind.CONST:
        return k((-a.imm) & _mask(a.width), a.width)
    if a.kind is Kind.OP and a.op == "neg":         # neg(neg(x)) -> x
        return a.args[0]
    return Term(Kind.OP, op="neg", args=(a,), width=a.width)


def not_(a: Term) -> Term:
    if a.kind is Kind.CONST:
        return k((~a.imm) & _mask(a.width), a.width)
    if a.kind is Kind.OP and a.op == "not":         # not(not(x)) -> x
        return a.args[0]
    return Term(Kind.OP, op="not", args=(a,), width=a.width)


def ite(cond: Term, t: Term, f: Term) -> Term:
    if cond.kind is Kind.CONST:
        return t if cond.imm != 0 else f
    if t is f:
        return t
    return Term(Kind.ITE, op="ite", args=(cond, t, f), width=max(t.width, f.width))


# -- width casts -----------------------------------------------------------
# Ops whose low n result bits depend only on the low n bits of their operands,
# so a truncation can be pushed into them.
_LOWBITS_BIN = frozenset({"add", "sub", "mul", "and", "or", "xor"})
_FIT_PUSH_DEPTH = 3                 # fixed bound, independent of the input


def _fit(t: Term, width: int, _depth: int = _FIT_PUSH_DEPTH) -> Term:
    """``t`` resized to exactly ``width`` bits: narrowing keeps the low bits
    (``trunc``), widening zero-extends (``zext``).  Constants fold, nested casts
    collapse, and a truncation is pushed up to ``_FIT_PUSH_DEPTH`` levels into
    add/sub/mul/and/or/xor/neg/not/ite.  ``width <= 0`` returns ``t``."""
    if width is None or width <= 0 or t.width == width:
        return t
    if t.kind is Kind.CONST:
        return k(t.imm, width)
    if t.width < width:                             # widen
        inner = t.args[0] if (t.kind is Kind.OP and t.op == "zext") else t
        return Term(Kind.OP, op="zext", args=(inner,), width=width)
    # narrow
    if t.kind is Kind.OP and t.op in ("zext", "trunc"):
        inner = t.args[0]
        if inner.width == width:
            return inner
        if inner.width < width:                     # zext(x) narrowed above x
            return Term(Kind.OP, op="zext", args=(inner,), width=width)
        return Term(Kind.OP, op="trunc", args=(inner,), width=width)
    if _depth > 0:
        d = _depth - 1
        if t.kind is Kind.OP and t.op in _LOWBITS_BIN and len(t.args) == 2:
            return _BIN_CTORS[t.op](_fit(t.args[0], width, d),
                                    _fit(t.args[1], width, d))
        if t.kind is Kind.OP and t.op == "neg":
            return neg(_fit(t.args[0], width, d))
        if t.kind is Kind.OP and t.op == "not":
            return not_(_fit(t.args[0], width, d))
        if t.kind is Kind.ITE:
            return ite(t.args[0], _fit(t.args[1], width, d),
                       _fit(t.args[2], width, d))
    return Term(Kind.OP, op="trunc", args=(t,), width=width)


# rebuild dispatch, used by simplify() and _subst()
_BIN_CTORS = {
    "add": add, "sub": sub, "and": and_, "or": or_, "xor": xor,
    "shl": shl, "shr": shr, "sar": sar, "mul": mul,
    "eq": eq, "ne": ne, "lt": lt, "le": le, "gt": gt, "ge": ge,
    "ltu": ltu, "leu": leu, "gtu": gtu, "geu": geu,
}


def _rebuild(op: str, args: Tuple[Term, ...], width: int = 64) -> Term:
    if op in _BIN_CTORS and len(args) == 2:
        return _BIN_CTORS[op](args[0], args[1])
    if op == "neg" and len(args) == 1:
        return neg(args[0])
    if op == "not" and len(args) == 1:
        return not_(args[0])
    if op == "ite" and len(args) == 3:
        return ite(args[0], args[1], args[2])
    if op in ("trunc", "zext") and len(args) == 1:
        return _fit(args[0], width)
    return Term(Kind.OP, op=op, args=args, width=width)


# ===========================================================================
# simplify -- a bounded fixpoint that re-applies the constructor rewrites
# ===========================================================================
# The rewrite ruleset (documented; the constructors above implement them and
# simplify() drives them to a fixpoint bottom-up):
SIMPLIFIER_RULES: Tuple[str, ...] = (
    "constant-fold: op(CONST, CONST) -> CONST (width-wrapped; shift counts "
    "masked to 5 bits, 6 at 64-bit, as on x86)",
    "add(x, 0) -> x",
    "sub(x, 0) -> x",
    "sub(x, x) -> 0",
    "and(x, 0) -> 0 ;  and(x, ~0) -> x",
    "and(x, x) -> x",
    "or(x, 0) -> x ;  or(x, ~0) -> ~0",
    "or(x, x) -> x",
    "xor(x, 0) -> x",
    "xor(x, x) -> 0",
    "mul(x, 0) -> 0 ;  mul(x, 1) -> x",
    "shl/shr/sar(x, 0) -> x",
    "neg(neg(x)) -> x",
    "not(not(x)) -> x",
    "eq(x, x) -> 1 ;  ne(x, x) -> 0",
    "lt/gt/ltu/gtu(x, x) -> 0 ;  le/ge/leu/geu(x, x) -> 1",
    "ite(CONST, t, f) -> t|f ;  ite(c, t, t) -> t",
    "canonicalise commutative operands (add/and/or/xor/mul/eq/ne)",
    "trunc/zext: fold on CONST, collapse nested casts, push trunc into "
    "add/sub/mul/and/or/xor/neg/not/ite (bounded depth)",
)


def _simplify_once(t: Term, memo: Optional[Dict[Term, Term]] = None) -> Term:
    """One bottom-up rebuild of ``t``.  ``memo`` maps each node already
    rebuilt to its result, so a shared subterm is rebuilt once and stays
    shared in the result."""
    if t.kind in (Kind.CONST, Kind.SYM):
        return t
    if memo is None:
        memo = {}
    done = memo.get(t)
    if done is not None:
        return done
    new_args = tuple(_simplify_once(a, memo) for a in t.args)
    out = _rebuild(t.op, new_args, t.width)
    memo[t] = out
    return out


def simplify(t: Term, _max_iters: int = 64) -> Term:
    """Fixpoint simplification: repeatedly rebuild the term bottom-up (which
    re-applies every rule in :data:`SIMPLIFIER_RULES`) until it stops changing.

    One rebuild is a pure function of the (interned) node, so a single memo
    serves every iteration."""
    cur = t
    memo: Dict[Term, Term] = {}
    for _ in range(_max_iters):
        nxt = _simplify_once(cur, memo)
        if nxt is cur:
            return nxt
        cur = nxt
    return cur


def _subst(t: Term, sigma: Dict[object, Term],
           memo: Optional[Dict[Term, Term]] = None) -> Term:
    """Substitute constant bindings, rebuilding through the constructors so
    newly-concrete subterms fold immediately.

    A key is a symbol name (binds ``sym``) or a ``(name, width)`` pair (binds
    ``trunc(sym, width)``, the low bits a sub-register compare constrains).
    ``memo`` holds the nodes already substituted in this call, so a shared
    subterm is visited once."""
    if t.kind is Kind.SYM:
        return sigma.get(t.name, t)
    if t.kind is Kind.OP and t.op == "trunc" and t.args[0].kind is Kind.SYM:
        inner = t.args[0]
        if inner.name in sigma:
            return _fit(sigma[inner.name], t.width)
        return sigma.get((inner.name, t.width), t)
    if t.kind in (Kind.OP, Kind.ITE):
        if memo is None:
            memo = {}
        done = memo.get(t)
        if done is not None:
            return done
        out = _rebuild(t.op, tuple(_subst(a, sigma, memo) for a in t.args), t.width)
        memo[t] = out
        return out
    return t


def is_unsat(t: Term) -> bool:
    """Structural unsat test: ``t`` is unsatisfiable iff it simplifies to a
    concrete ``CONST(0)``.  (Over-approximates SAT -- see the module docstring.)"""
    s = simplify(t)
    return s.kind is Kind.CONST and s.imm == 0


def _const_binding(t: Term) -> Optional[Tuple[object, Term]]:
    """If ``t`` is ``eq(X, CONST)`` (either order) with ``X`` a symbol, a
    truncated symbol, or a zero-extended symbol, return the substitution key
    and the constant at ``X``'s own width.  ``None`` when the constant does not
    fit (no binding is recorded; the constraint simply stays symbolic)."""
    if not (t.kind is Kind.OP and t.op == "eq" and len(t.args) == 2):
        return None
    a, b = t.args
    if b.kind is Kind.CONST:
        x, c = a, b
    elif a.kind is Kind.CONST:
        x, c = b, a
    else:
        return None
    if x.kind is Kind.SYM:
        key: object = x.name
        width = x.width
    elif x.kind is Kind.OP and x.op == "trunc" and x.args[0].kind is Kind.SYM:
        key = (x.args[0].name, x.width)
        width = x.width
    elif x.kind is Kind.OP and x.op == "zext" and x.args[0].kind is Kind.SYM:
        key = x.args[0].name
        width = x.args[0].width
    else:
        return None
    if c.imm > _mask(width):
        return None
    return key, k(c.imm, width)


# ===========================================================================
# symbolic machine state
# ===========================================================================
ALL_FLAGS: Tuple[str, ...] = ("CF", "PF", "AF", "ZF", "SF", "OF")

# Windows x64 general-purpose registers, and the ones a call may clobber.
_GPRS: Tuple[str, ...] = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
_CALL_CLOBBERED: Tuple[str, ...] = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")

MAX_MEM_CELLS = 256         # cached memory cells per state (oldest dropped first)
MAX_DFS_STEPS = 100_000     # path-enumeration node expansions per query
_MAX_WARNINGS = 256
_ADDR_SPLIT_LIMIT = 64

FlagContext = Tuple[str, Term, Term]          # ("cmp" | "test", a, b)


@dataclass
class SymState:
    regs: Dict[str, Term] = field(default_factory=dict)      # canonical GPR -> Term
    mem: Dict[Term, Term] = field(default_factory=dict)      # address Term -> Term
    flags: Dict[str, Term] = field(default_factory=dict)     # ZF/SF/CF/OF/PF/AF -> Term
    path_cond: List[Term] = field(default_factory=list)      # all must hold
    # -- interpreter bookkeeping (not part of the "public" 4-field model) --
    subst: Dict[object, Term] = field(default_factory=dict)  # constant bindings
    # How the flags in ``flags_written`` were computed: ("cmp", a, b) for
    # cmp/sub, ("test", a, b) for test/and, None for any other writer.
    last_cmp: Optional[FlagContext] = None
    # Flags the last flag-writing instruction wrote (its SETFLAG group).
    flags_written: FrozenSet[str] = frozenset()
    warnings: List[str] = field(default_factory=list)        # havoc / opaque notes
    havoc_counter: int = 0                                   # fresh-name counter
    mem_bits: Dict[Term, int] = field(default_factory=dict)  # address -> cell bits
    # (ea, context, snapshot) of the last op that may write flags; the SETFLAG
    # ops that follow it at the same ea form its group.  ``snapshot`` is the
    # flag state before a CMP / TEST, which applies its own group immediately.
    flag_producer: Optional[tuple] = None
    flag_group_ea: Optional[int] = None                      # ea of the open group
    cur_ea: int = 0                                          # ea of the op in step


def _copy(s: SymState) -> SymState:
    return SymState(regs=dict(s.regs), mem=dict(s.mem), flags=dict(s.flags),
                    path_cond=list(s.path_cond), subst=dict(s.subst),
                    last_cmp=s.last_cmp, flags_written=s.flags_written,
                    warnings=list(s.warnings), havoc_counter=s.havoc_counter,
                    mem_bits=dict(s.mem_bits), flag_producer=s.flag_producer,
                    flag_group_ea=s.flag_group_ea, cur_ea=s.cur_ea)


def _fresh(state: SymState, prefix: str, width: int = 64) -> Term:
    """A new unconstrained symbol, numbered by ``state``'s own counter."""
    n = state.havoc_counter
    state.havoc_counter = n + 1
    return sym(f"{prefix}#{n}", width or 64)


def _warn(state: SymState, msg: str) -> None:
    if len(state.warnings) < _MAX_WARNINGS:
        state.warnings.append(msg)


def _render(t: Term, depth: int = 3) -> str:
    """A short label for ``t`` (bounded depth), used in fresh-symbol names."""
    if t.kind is Kind.CONST:
        return f"{t.imm:#x}"
    if t.kind is Kind.SYM:
        return t.name if len(t.name) <= 40 else t.name[:40] + "..."
    if depth <= 0:
        return "..."
    parts = [_render(a, depth - 1) for a in t.args]
    if t.kind is Kind.ITE:
        return f"ite({', '.join(parts)})"
    if len(parts) == 1:
        return f"{t.op}({parts[0]})"
    if len(parts) == 2:
        return f"({parts[0]} {t.op} {parts[1]})"
    return f"{t.op}(...)"


# ---------------------------------------------------------------------------
# initial state
# ---------------------------------------------------------------------------
# Windows x64 integer arg registers, in order.
_ARG_REGS = ("rcx", "rdx", "r8", "r9")


def initial_state(func: IRFunction,
                  arg_names: Optional[List[str]] = None) -> SymState:
    """Build the entry state.

    ``arg0..arg3`` map to ``rcx / rdx / r8 / r9``; further args live in the
    home/stack slots ``[rsp+0x28], [rsp+0x30], ...`` and are seeded into memory.
    If ``arg_names`` is given its entries name the args in order, else they are
    ``arg0, arg1, ...``.  Every *unwritten* register reads back as ``sym("<n>0")``
    lazily; memory starts empty apart from the seeded stack args, and any load
    from an unknown address mints a fresh symbol."""
    names = list(arg_names) if arg_names is not None else [f"arg{i}" for i in range(4)]
    st = SymState()
    for i, nm in enumerate(names):
        if i < len(_ARG_REGS):
            st.regs[_ARG_REGS[i]] = sym(nm, 64)
        else:
            # home-space stack slot: [rsp + 0x28 + 8*(i-4)]
            disp = 0x28 + 8 * (i - len(_ARG_REGS))
            addr = simplify(add(sym("rsp0", 64), k(disp, 64)))
            st.mem[addr] = sym(nm, 64)
            st.mem_bits[addr] = 64
    return st


# ---------------------------------------------------------------------------
# operand evaluation
# ---------------------------------------------------------------------------
def _reg_term(state: SymState, name: str, width: int) -> Term:
    """The register (or temp) ``name`` read at ``width`` bits."""
    if name == "rip":
        # the IR has no instruction lengths: one rip symbol per instruction
        t = sym(f"rip@{state.cur_ea:#x}", 64)
    elif name in state.regs:
        t = state.regs[name]
    else:
        t = sym(f"{name}0", 64)                  # unwritten register -> live-in sym
    return _fit(t, width) if width else t


def _is_unknown_addr(mem: Value) -> bool:
    """The lifter's opaque MEM marker (no base, index, displacement, segment)."""
    return mem.base is None and mem.index is None and not mem.disp and not mem.seg


def _addr_term(state: SymState, mem: Value) -> Term:
    """Effective-address Term of a MEM value: ``base + index*scale + disp``,
    plus a symbolic segment base for ``fs:`` / ``gs:``."""
    w = 64
    term = k(mem.disp & _mask(w), w)
    if mem.base is not None:
        term = add(_fit(_eval(state, mem.base), w), term)
    if mem.index is not None:
        idx = _fit(_eval(state, mem.index), w)
        if mem.scale and mem.scale != 1:
            idx = mul(idx, k(mem.scale, w))
        term = add(term, idx)
    if mem.seg in ("fs", "gs"):
        term = add(term, sym(f"{mem.seg}base0", w))
    return simplify(term)


def _eval(state: SymState, v: Optional[Value]) -> Term:
    """Evaluate an IR ``Value`` (as a *source*) to a Term in the current state.

    A ``MEM`` here is treated as loaded contents (``LOAD`` / arithmetic sources);
    ``lea``'s address-of semantics is handled in :func:`step` for ``ASSIGN``."""
    if v is None:
        return _fresh(state, "undef")
    if v.tag is VTag.IMM:
        return k(v.imm, v.size or 64)
    if v.tag is VTag.REG or v.tag is VTag.TEMP:
        return _reg_term(state, v.name, v.size)
    if v.tag is VTag.FLAG:
        t = state.flags.get(v.name)
        return t if t is not None else sym(f"{v.name}0", 1)
    if v.tag is VTag.MEM:
        return _mem_load(state, v)
    return _fresh(state, "val")


# ---------------------------------------------------------------------------
# memory cells
# ---------------------------------------------------------------------------
def _access_bits(v: Value) -> Optional[int]:
    return v.size if v.size and v.size > 0 and v.size % 8 == 0 else None


def _split_addr(t: Term) -> Tuple[Optional[Term], int]:
    """``(base, offset)`` with ``t == base + offset (mod 2**64)``; ``base`` is
    ``None`` for a constant address.  Only 64-bit add/sub peel off offsets."""
    off = 0
    cur = t
    for _ in range(_ADDR_SPLIT_LIMIT):
        if cur.kind is Kind.CONST:
            return None, (off + cur.imm) & _M64
        if cur.kind is Kind.OP and cur.width == 64 and len(cur.args) == 2:
            a, b = cur.args
            if cur.op == "add" and a.kind is Kind.CONST:
                off, cur = off + a.imm, b
                continue
            if cur.op == "add" and b.kind is Kind.CONST:
                off, cur = off + b.imm, a
                continue
            if cur.op == "sub" and b.kind is Kind.CONST:
                off, cur = off - b.imm, a
                continue
        break
    return cur, off & _M64


def _may_overlap(a1: Term, n1: Optional[int], a2: Term, n2: Optional[int]) -> bool:
    """False only when the byte ranges ``[a1, a1+n1)`` and ``[a2, a2+n2)`` are
    provably disjoint (see the module docstring, assumption 3)."""
    if not n1 or not n2:
        return True
    b1, o1 = _split_addr(a1)
    b2, o2 = _split_addr(a2)
    if (b1 is None) != (b2 is None):
        return True
    if b1 is not None and b1 is not b2:        # interned: different bases
        return True
    d = (o2 - o1) & _M64
    return not (d >= n1 and d + n2 <= (1 << 64))


def _cell_bytes(state: SymState, addr: Term) -> Optional[int]:
    bits = state.mem_bits.get(addr)
    if bits is None:
        bits = state.mem[addr].width
    return (bits + 7) // 8 if bits and bits > 0 else None


def _clear_memory(state: SymState) -> None:
    state.mem.clear()
    state.mem_bits.clear()


def _cache_cell(state: SymState, addr: Term, value: Term, bits: int) -> None:
    state.mem[addr] = value
    state.mem_bits[addr] = bits
    while len(state.mem) > MAX_MEM_CELLS:      # forgetting a cell is sound
        oldest = next(iter(state.mem))
        del state.mem[oldest]
        state.mem_bits.pop(oldest, None)


def _mem_store(state: SymState, dst: Value, value: Term) -> None:
    bits = _access_bits(dst)
    if bits is None or _is_unknown_addr(dst):
        _clear_memory(state)
        _warn(state, f"store to an unknown location @ {state.cur_ea:#x} -> memory havoc")
        return
    addr = _addr_term(state, dst)
    nbytes = bits // 8
    for cell in list(state.mem):
        if _may_overlap(cell, _cell_bytes(state, cell), addr, nbytes):
            del state.mem[cell]
            state.mem_bits.pop(cell, None)
    _cache_cell(state, addr, _fit(value, bits), bits)


def _mem_load(state: SymState, src: Value) -> Term:
    bits = _access_bits(src)
    if bits is None or _is_unknown_addr(src):
        return _fresh(state, "mem[?]", src.size or 64)
    addr = _addr_term(state, src)
    if addr in state.mem:
        have = state.mem_bits.get(addr, state.mem[addr].width)
        if have >= bits:
            return _fit(state.mem[addr], bits)  # little-endian: the low bytes
        return _fresh(state, f"mem[{_render(addr)}]", bits)
    value = _fresh(state, f"mem[{_render(addr)}]", bits)
    _cache_cell(state, addr, value, bits)       # future loads see the same symbol
    return value


# ---------------------------------------------------------------------------
# register writes
# ---------------------------------------------------------------------------
def _store_reg(state: SymState, dst: Value, value: Term) -> None:
    if dst.tag is VTag.MEM:
        _mem_store(state, dst, value)
        return
    if dst.tag is VTag.FLAG:
        state.flags[dst.name] = value
        # a direct write is outside any SETFLAG group: predicates go fresh
        state.flags_written = state.flags_written - {dst.name}
        return
    w = dst.size
    if dst.tag is VTag.TEMP or not w or w >= 64 or w == 32:
        # a 32-bit GPR write zero-extends: a 32-bit term reads back that way
        state.regs[dst.name] = _fit(value, w) if w else value
        return
    # an 8- or 16-bit write keeps the parent register's upper bits
    old = _reg_term(state, dst.name, 64)
    keep = k(_M64 & ~_mask(w), 64)
    state.regs[dst.name] = or_(and_(old, keep), _fit(_fit(value, w), 64))


# ---------------------------------------------------------------------------
# flags
# ---------------------------------------------------------------------------
def _ctx_valid(ctx: Optional[FlagContext], written: FrozenSet[str]) -> bool:
    if ctx is None:
        return False
    if ctx[0] == "test":
        return "ZF" in written          # bt writes only CF and is not a test
    return True


def _derive_flag(ctx: Optional[FlagContext], name: str,
                 written: FrozenSet[str]) -> Optional[Term]:
    """The value of flag ``name`` under ``ctx``, or ``None`` if not derivable."""
    if not _ctx_valid(ctx, written):
        return None
    kind, a, b = ctx
    w = max(a.width, b.width)
    if kind == "cmp":
        diff_neg = lt(sub(a, b), k(0, w))
        if name == "ZF":
            return eq(a, b)
        if name == "CF":
            return ltu(a, b)
        if name == "SF":
            return diff_neg
        if name == "OF":
            return xor(diff_neg, lt(a, b))      # SF != OF  <=>  a <s b
        return None
    conj = and_(a, b)
    if name == "ZF":
        return eq(conj, k(0, w))
    if name == "SF":
        return lt(conj, k(0, w))
    if name in ("CF", "OF"):
        return k(0, 1)
    return None


def _clobber_flags(state: SymState) -> None:
    """Every flag becomes fresh and no comparison context survives."""
    for f in ALL_FLAGS:
        state.flags[f] = _fresh(state, f"havoc_{f}", 1)
    state.flags_written = frozenset(ALL_FLAGS)
    state.last_cmp = None
    state.flag_producer = None
    state.flag_group_ea = None


def _apply_compare(state: SymState, insn: IRInsn, ctx: FlagContext) -> None:
    """CMP / TEST: write their full flag group now (hand-built IR may carry no
    SETFLAG ops), remembering the prior flags in case SETFLAGs follow."""
    snapshot = (dict(state.flags), state.flags_written, state.last_cmp)
    state.last_cmp = ctx
    state.flags_written = frozenset(ALL_FLAGS)
    for f in ALL_FLAGS:
        v = _derive_flag(ctx, f, state.flags_written)
        state.flags[f] = v if v is not None else _fresh(state, f, 1)
    state.flag_producer = (insn.ea, ctx, snapshot)


def _apply_setflag(state: SymState, insn: IRInsn) -> None:
    d = insn.dst
    if d is None:
        return
    name = d.name
    prod = state.flag_producer
    if prod is not None and prod[0] == insn.ea:
        # first SETFLAG of the producer's group: the group is authoritative
        _, ctx, snapshot = prod
        if snapshot is not None:
            state.flags = dict(snapshot[0])
        state.flags_written = frozenset()
        state.last_cmp = ctx
        state.flag_producer = None
        state.flag_group_ea = insn.ea
    elif state.flag_group_ea != insn.ea:
        # a SETFLAG with no producer in this instruction: an unknown writer
        state.flags_written = frozenset()
        state.last_cmp = None
        state.flag_group_ea = insn.ea
    state.flags_written = state.flags_written | {name}
    for f in sorted(state.flags_written):
        v = _derive_flag(state.last_cmp, f, state.flags_written)
        if v is not None:
            state.flags[f] = v
        elif f == name:
            state.flags[f] = _fresh(state, name, 1)


# ---------------------------------------------------------------------------
# havoc
# ---------------------------------------------------------------------------
def _havoc_dst(state: SymState, insn: IRInsn, why: str) -> None:
    d = insn.dst
    if d is not None:
        if d.tag is VTag.FLAG:
            _store_reg(state, d, _fresh(state, f"havoc_{d.name}", 1))
        elif d.tag is VTag.MEM:
            _mem_store(state, d, _fresh(state, "havoc_mem", d.size or 64))
        else:
            _store_reg(state, d, _fresh(state, f"havoc_{d.name}", d.size or 64))
    _warn(state, f"{why} @ {insn.ea:#x} ({insn.op.name}) -> havoc")


def _havoc_all(state: SymState, insn: IRInsn, why: str) -> None:
    """An op with unknown effects: every register, flag, and memory cell."""
    names = list(_GPRS) + sorted(n for n in state.regs if n not in _GPRS)
    for r in names:
        state.regs[r] = _fresh(state, f"havoc_{r}", 64)
    _clobber_flags(state)
    _clear_memory(state)
    _havoc_dst(state, insn, why)
    _warn(state, f"{why} @ {insn.ea:#x}: registers, flags and memory havoc")


def _havoc_call(state: SymState, insn: IRInsn) -> None:
    """Windows x64 ABI: volatile registers, flags, and memory are clobbered."""
    for r in _CALL_CLOBBERED:
        state.regs[r] = _fresh(state, "call_ret" if r == "rax" else f"call_{r}", 64)
    _clobber_flags(state)
    _clear_memory(state)
    _warn(state, f"call @ {insn.ea:#x} -> rax, rcx, rdx, r8-r11, flags and memory havoc")


# ---------------------------------------------------------------------------
# per-op step
# ---------------------------------------------------------------------------
_ARITH2 = {Op.ADD: add, Op.SUB: sub, Op.AND: and_, Op.OR: or_, Op.XOR: xor,
           Op.SHL: shl, Op.SHR: shr, Op.SAR: sar, Op.MUL: mul, Op.IMUL: mul}


def _op_width(insn: IRInsn) -> int:
    if insn.dst is not None and insn.dst.size:
        return insn.dst.size
    sizes = [a.size for a in insn.args if a.size]
    return max(sizes) if sizes else 64


def _operand(state: SymState, insn: IRInsn, i: int, width: int) -> Term:
    if i < len(insn.args):
        return _fit(_eval(state, insn.args[i]), width)
    return _fresh(state, "undef", width)


def _sext(x: Term, sw: int, dw: int) -> Term:
    """``x`` read at ``sw`` bits, sign-extended to ``dw`` bits:
    ``ite(lt(x, 0), x | high_mask, x)``."""
    x = _fit(x, sw)
    if sw >= dw:
        return _fit(x, dw)
    xd = _fit(x, dw)
    high = k(_mask(dw) & ~_mask(sw), dw)
    return ite(lt(x, k(0, sw)), or_(xd, high), xd)


def _is_byte_form(insn: IRInsn, first_arg: int) -> bool:
    """``insn`` writes ``al`` and reads ``al`` as ``args[first_arg]``: the
    lifter's shape for the one-operand 8-bit ``mul`` / ``imul`` (``args ==
    (al, src)``) and ``div`` / ``idiv`` (``args == (dl, al, src)``).  x86 has
    no other 8-bit form of these ops."""
    d = insn.dst
    if d is None or d.tag is not VTag.REG or d.name != "rax" or d.size != 8:
        return False
    if len(insn.args) != first_arg + 2:
        return False
    a = insn.args[first_arg]
    return a.tag is VTag.REG and a.name == "rax" and a.size == 8


_AX = Value(VTag.REG, name="rax", size=16)


def _is_mul_high(insn: IRInsn) -> bool:
    """The rdx half of a one-operand ``mul`` / ``imul`` (``args == (rax, src)``,
    ``src`` never an immediate; the 3-operand ``imul rdx, r, imm`` has one)."""
    d = insn.dst
    if d is None or d.tag is not VTag.REG or d.name != "rdx" or len(insn.args) != 2:
        return False
    a0, a1 = insn.args
    return a0.tag is VTag.REG and a0.name == "rax" and a1.tag is not VTag.IMM


def step(state: SymState, insn: IRInsn) -> SymState:
    """Symbolically execute one ``IRInsn``, returning a NEW state.

    ``BR`` / ``JMP`` / ``RET`` carry no data effect here -- the path walker owns
    them (see :func:`symexec_path`); given one, this returns an unchanged copy.
    ``CALL`` applies the ABI havoc.  ``UNDEF`` / ``SYSCALL`` / ``INT`` / ``HLT``
    (and any op this engine does not know) havoc every register, flag, and
    memory cell."""
    s = _copy(state)
    s.cur_ea = insn.ea
    op = insn.op
    if op is not Op.SETFLAG:
        s.flag_group_ea = None                   # any other op ends a SETFLAG run

    # -- pure move / address-of ------------------------------------------
    if op is Op.ASSIGN:
        src = insn.args[0] if insn.args else None
        if src is not None and src.tag is VTag.MEM:
            if _is_unknown_addr(src):
                value = _fresh(s, "addr")
            else:
                value = _addr_term(s, src)       # lea: MEM source == its address
        else:
            value = _eval(s, src)
        if insn.dst is not None:
            _store_reg(s, insn.dst, value)
        return s

    if op is Op.LOAD:
        value = _eval(s, insn.args[0] if insn.args else None)
        if insn.dst is not None:
            _store_reg(s, insn.dst, value)
        return s

    if op is Op.STORE:
        value = _eval(s, insn.args[0] if insn.args else None)
        if insn.dst is not None and insn.dst.tag is VTag.MEM:
            _mem_store(s, insn.dst, value)
        else:
            _havoc_all(s, insn, "malformed STORE")
        return s

    # -- binary arithmetic / logic ---------------------------------------
    if op in (Op.MUL, Op.IMUL) and _is_byte_form(insn, 0):
        # one-operand 8-bit mul / imul: ax = al * src.  The lifter writes only
        # al; the 16-bit product is exact (255 * 255 and -128 * -128 both fit).
        a = _operand(s, insn, 0, 8)
        b = _operand(s, insn, 1, 8)
        if op is Op.MUL:
            prod = mul(_fit(a, 16), _fit(b, 16))
        else:
            prod = mul(_sext(a, 8, 16), _sext(b, 8, 16))
        s.flag_producer = (insn.ea, None, None)
        _store_reg(s, _AX, prod)
        return s

    if op in _ARITH2:
        w = _op_width(insn)
        a = _operand(s, insn, 0, w)
        b = _operand(s, insn, 1, w)
        if op in (Op.MUL, Op.IMUL) and _is_mul_high(insn):
            value = _fresh(s, "mul_hi", w)
            _warn(s, f"MUL high half @ {insn.ea:#x} -> havoc")
        else:
            value = _ARITH2[op](a, b)
            if len(insn.args) > 2 and op in (Op.ADD, Op.SUB):   # adc/sbb carry-in
                value = _ARITH2[op](value, _operand(s, insn, 2, w))
        ctx: Optional[FlagContext] = None
        if len(insn.args) == 2:
            if op is Op.SUB:
                ctx = ("cmp", a, b)              # sub / dec set flags like cmp
            elif op is Op.AND:
                ctx = ("test", a, b)             # and sets flags like test
        s.flag_producer = (insn.ea, ctx, None)
        if insn.dst is not None:
            _store_reg(s, insn.dst, value)
        return s

    if op is Op.NEG:
        w = _op_width(insn)
        s.flag_producer = (insn.ea, None, None)
        if insn.dst is not None:
            _store_reg(s, insn.dst, neg(_operand(s, insn, 0, w)))
        return s
    if op is Op.NOT:
        w = _op_width(insn)
        if insn.dst is not None:
            _store_reg(s, insn.dst, not_(_operand(s, insn, 0, w)))
        return s

    # -- width casts ------------------------------------------------------
    if op is Op.ZXT:
        if insn.dst is not None:
            _store_reg(s, insn.dst, _eval(s, insn.args[0] if insn.args else None))
        return s
    if op is Op.SXT:
        if insn.dst is not None:
            src = insn.args[0] if insn.args else None
            x = _eval(s, src)
            sw = src.size if src is not None and src.size else x.width
            _store_reg(s, insn.dst, _sext(x, sw, insn.dst.size or 64))
        return s
    if op is Op.TRUNC:
        if insn.dst is not None:
            w = insn.dst.size or 64
            _store_reg(s, insn.dst, _fit(_eval(s, insn.args[0] if insn.args else None), w))
        return s

    # -- comparisons: open a flag group ----------------------------------
    if op in (Op.CMP, Op.TEST):
        sizes = [a.size for a in insn.args[:2] if a.size]
        w = max(sizes) if sizes else 64
        a = _operand(s, insn, 0, w)
        b = _operand(s, insn, 1, w)
        _apply_compare(s, insn, ("cmp" if op is Op.CMP else "test", a, b))
        return s

    if op is Op.SETFLAG:
        _apply_setflag(s, insn)
        return s

    # -- unmodelled arithmetic -> havoc ----------------------------------
    if op in (Op.DIV, Op.IDIV):
        if _is_byte_form(insn, 1):
            # 8-bit div / idiv: quotient in al, remainder in ah, so all of ax
            # changes, but the lifter writes only al.  Its second op writes
            # dl, which the CPU leaves alone; havocking dl there is an
            # over-approximation.
            _store_reg(s, _AX, _fresh(s, f"havoc_{op.name.lower()}_ax", 16))
            _warn(s, f"unmodelled 8-bit {op.name} @ {insn.ea:#x} -> ax havoc")
        else:
            _havoc_dst(s, insn, f"unmodelled {op.name}")
        _clobber_flags(s)                        # flags are undefined after div
        return s
    if op in (Op.ROL, Op.ROR):
        _havoc_dst(s, insn, f"unmodelled {op.name}")
        s.flag_producer = (insn.ea, None, None)
        return s

    if op is Op.CALL:
        _havoc_call(s, insn)
        return s

    # -- no data effect ---------------------------------------------------
    if op in (Op.NOP, Op.FENCE, Op.RET, Op.JMP, Op.BR):
        return s

    # -- havoc family (UNDEF / SYSCALL / INT / HLT, and unknown ops) -------
    _havoc_all(s, insn, "opaque op")
    return s


# ===========================================================================
# branch-condition recovery
# ===========================================================================
# jcc predicate token -> its negation (used for the else / fall-through side).
_NEG_TOKEN = {
    "eq": "ne", "ne": "eq", "lt": "ge", "ge": "lt", "le": "gt", "gt": "le",
    "b": "ae", "ae": "b", "be": "a", "a": "be", "s": "ns", "ns": "s",
    "o": "no", "no": "o", "p": "np", "np": "p",
}

# jcc predicate token -> the flags it reads (mirrors aletheia.ir._JCC)
_TOKEN_FLAGS = {
    "eq": ("ZF",), "ne": ("ZF",),
    "lt": ("SF", "OF"), "ge": ("SF", "OF"),
    "le": ("ZF", "SF", "OF"), "gt": ("ZF", "SF", "OF"),
    "b": ("CF",), "ae": ("CF",), "be": ("CF", "ZF"), "a": ("CF", "ZF"),
    "s": ("SF",), "ns": ("SF",), "o": ("OF",), "no": ("OF",),
    "p": ("PF",), "np": ("PF",),
}


def _cmp_predicate(token: str, a: Term, b: Term) -> Optional[Term]:
    """Taken-condition for a ``jcc`` whose flags came from ``cmp`` (a - b)."""
    w = max(a.width, b.width)
    table = {
        "eq": lambda: eq(a, b), "ne": lambda: ne(a, b),
        "lt": lambda: lt(a, b), "le": lambda: le(a, b),
        "gt": lambda: gt(a, b), "ge": lambda: ge(a, b),
        "b": lambda: ltu(a, b), "ae": lambda: geu(a, b),
        "be": lambda: leu(a, b), "a": lambda: gtu(a, b),
        "s": lambda: lt(sub(a, b), k(0, w)),
        "ns": lambda: ge(sub(a, b), k(0, w)),
    }
    fn = table.get(token)
    return fn() if fn is not None else None      # o/no/p/np -> unrecoverable


def _test_predicate(token: str, a: Term, b: Term) -> Optional[Term]:
    """Taken-condition for a ``jcc`` whose flags came from ``test`` (a & b);
    CF and OF are architecturally cleared by ``test``."""
    w = max(a.width, b.width)
    conj = and_(a, b)
    zero = k(0, w)
    table = {
        "eq": lambda: eq(conj, zero), "ne": lambda: ne(conj, zero),
        "s": lambda: lt(conj, zero), "ns": lambda: ge(conj, zero),
        "b": lambda: k(0, 1),                    # CF cleared -> jb never taken
        "ae": lambda: k(1, 1),                   # CF cleared -> jae always taken
        "a": lambda: ne(conj, zero),             # CF=0, so a  <=> ZF=0
        "be": lambda: eq(conj, zero),            # CF=0, so be <=> ZF=1
        "o": lambda: k(0, 1),                    # OF cleared
        "no": lambda: k(1, 1),
        "lt": lambda: lt(conj, zero),            # OF=0, so lt <=> SF
        "ge": lambda: ge(conj, zero),
        "le": lambda: le(conj, zero),            # ZF or SF
        "gt": lambda: gt(conj, zero),
    }
    fn = table.get(token)
    return fn() if fn is not None else None


def _flag_predicate(state: SymState, token: str) -> Optional[Term]:
    """The taken-condition of ``token`` from the current flag group, or
    ``None`` when the group did not write every flag the predicate reads or
    has no usable comparison context."""
    reads = _TOKEN_FLAGS.get(token)
    ctx = state.last_cmp
    if not reads or not _ctx_valid(ctx, state.flags_written):
        return None
    if not set(reads) <= state.flags_written:
        return None
    kind, a, b = ctx
    return (_cmp_predicate if kind == "cmp" else _test_predicate)(token, a, b)


def _rcx_condition(state: SymState, br: IRInsn, token: str, taken: bool) -> Term:
    side = "t" if taken else "f"
    if len(br.args) < 3 or token not in ("rcxz", "rcxnz", "rcxnz_e", "rcxnz_ne"):
        return _fresh(state, f"cc_{token}_{side}", 1)
    v1 = _eval(state, br.args[1])
    v2 = _eval(state, br.args[2])
    w = max(v1.width, v2.width)
    v1, v2 = _fit(v1, w), _fit(v2, w)
    zero, nonzero = eq(v1, v2), ne(v1, v2)
    if token == "rcxz":
        return zero if taken else nonzero
    if token == "rcxnz":
        return nonzero if taken else zero
    # loope / loopne: taken iff rcx != 0 and ZF matches
    zf_token = "eq" if token == "rcxnz_e" else "ne"
    zf = _flag_predicate(state, zf_token)
    if zf is None:
        return nonzero if taken else _fresh(state, f"cc_{token}_{side}", 1)
    if taken:
        return and_(nonzero, zf)
    return or_(zero, _flag_predicate(state, _NEG_TOKEN[zf_token]))


def _branch_condition(state: SymState, br: IRInsn, taken: bool) -> Term:
    """The Term that must hold for ``br`` to go to ``then_ea`` (``taken=True``)
    or ``else_ea`` (``taken=False``)."""
    cond = br.args[0] if br.args else None
    token = ""
    if cond is not None and cond.name.startswith("cc_"):
        token = cond.name[3:]

    # rcx-counted branches (jrcxz / loop / loope / loopne)
    if token.startswith("rcx"):
        return _rcx_condition(state, br, token, taken)

    use_token = token if taken else _NEG_TOKEN.get(token, "")
    pred = _flag_predicate(state, use_token) if use_token else None
    if pred is not None:
        return pred

    # The flags it reads were not all written by a cmp/sub/test/and group (or
    # the predicate is exotic): a fresh unconstrained boolean.
    return _fresh(state, f"cc_{token or 'x'}_{'t' if taken else 'f'}", 1)


# ===========================================================================
# path execution
# ===========================================================================
def _add_constraint(state: SymState, term: Term) -> Optional[SymState]:
    """Add ``term`` to the path condition, using constant-equality substitution
    for the satisfiability check.  Returns a NEW state, or ``None`` if the path is
    contradictory.

    The stored ``path_cond`` keeps each constraint in its natural (un-substituted)
    form so :func:`path_condition` can render ``x == 5`` rather than a folded
    ``true``; the substitution map is applied only to *detect* contradictions."""
    s = _copy(state)
    checked = simplify(_subst(term, s.subst))
    if checked.kind is Kind.CONST:
        if checked.imm == 0:
            return None                          # provably false -> infeasible
        return s                                 # implied by bindings -> no new info

    stored = simplify(term)
    s.path_cond.append(stored)

    binding = _const_binding(stored)
    if binding is not None:
        key, cval = binding
        if key in s.subst and s.subst[key] is not cval:
            return None                          # x == C and x == D (D != C)
        s.subst[key] = cval
        # re-check (do NOT rewrite) every stored constraint against the new
        # binding: an earlier symbolic term may now fold to a contradiction.
        for t in s.path_cond:
            chk = simplify(_subst(t, s.subst))
            if chk.kind is Kind.CONST and chk.imm == 0:
                return None
    return s


def symexec_path(func: IRFunction, path: List[int],
                 init: Optional[SymState] = None) -> Optional[SymState]:
    """Execute a chosen ``path`` (block-start EAs, in order).

    Each block's ops are stepped; at a terminating ``BR`` the condition for
    continuing to the *next* block on the path is added to ``path_cond`` (the taken
    side for ``then_ea``, its negation for ``else_ea``; nothing when both targets
    are the same block).  ``JMP`` is followed; ``RET`` ends; ``CALL`` applies the
    ABI havoc.  ``init`` is copied, never mutated.  Returns ``None`` the moment a
    constraint is provably false; otherwise the final :class:`SymState`."""
    state = _copy(init) if init is not None else initial_state(func)
    for i, bea in enumerate(path):
        blk = func.blocks.get(bea)
        if blk is None:
            return None
        nxt = path[i + 1] if i + 1 < len(path) else None
        for insn in blk.insns:
            op = insn.op
            if op is Op.BR:
                if nxt is None or insn.then_ea == insn.else_ea:
                    continue
                if nxt == insn.then_ea:
                    taken = True
                elif nxt == insn.else_ea:
                    taken = False
                else:
                    # path edge matches neither recorded target: unconstrained
                    continue
                state.cur_ea = insn.ea
                cond = _branch_condition(state, insn, taken)
                nxt_state = _add_constraint(state, cond)
                if nxt_state is None:
                    return None
                state = nxt_state
                continue
            if op in (Op.JMP, Op.RET):
                continue
            state = step(state, insn)
    return state


# ===========================================================================
# reachability + input queries
# ===========================================================================
def _enumerate(func: IRFunction, target_block: int, max_paths: int,
               max_depth: int) -> Tuple[List[List[int]], Optional[str]]:
    """Paths from ``func.entry`` to ``target_block`` and the name of the first
    bound that cut the search (``None`` when the enumeration was exhaustive).

    Only blocks that can reach the target are explored, so every cut may have
    hidden a path.  Iterative: no recursion that the CFG can deepen."""
    results: List[List[int]] = []
    if func.entry not in func.blocks or target_block not in func.blocks:
        return results, None

    preds: Dict[int, List[int]] = {}
    for b, blk in func.blocks.items():
        for s in blk.succs:
            if s in func.blocks:
                preds.setdefault(s, []).append(b)
    live = {target_block}
    work = [target_block]
    while work:
        n = work.pop()
        for p in preds.get(n, ()):
            if p not in live:
                live.add(p)
                work.append(p)
    if func.entry not in live:
        return results, None

    cut: Optional[str] = None
    stack: List[Tuple[int, Tuple[int, ...], Dict[int, int]]] = [(func.entry, (), {})]
    steps = 0
    while stack:
        if len(results) >= max_paths:
            cut = cut or "max_paths"
            break
        steps += 1
        if steps > MAX_DFS_STEPS:
            cut = cut or "max_steps"
            break
        node, path, counts = stack.pop()
        if len(path) >= max_depth:
            cut = cut or "max_depth"
            continue
        path = path + (node,)
        counts = dict(counts)
        counts[node] = counts.get(node, 0) + 1
        if node == target_block:
            results.append(list(path))
            continue
        nxt: List[int] = []
        for s in func.blocks[node].succs:
            if s not in live or s in nxt:
                continue
            if counts.get(s, 0) >= 2:            # one back-edge revisit at most
                cut = cut or "loop_visits"
                continue
            nxt.append(s)
        for s in reversed(nxt):                  # pop in successor order
            stack.append((s, path, counts))
    return results, cut


# UNDEF text words that name a jump (``bnd jmp rax`` / ``notrack jmp rax``
# reach the lifter as UNDEF, and the CFG builder gives them a fall-through edge)
_JUMP_WORDS = frozenset({"jmp", "ljmp"})


def _is_int_literal(text: str) -> bool:
    try:
        int(text, 0)
    except ValueError:
        return False
    return True


def _is_unresolved_jump(insn: IRInsn, block_has_succ: bool) -> bool:
    """``insn`` is a jump the CFG did not resolve (module docstring,
    assumption 4): an indirect ``JMP`` in a block with no successors, or an
    ``UNDEF`` naming an indirect jump (whatever the block's successors)."""
    if insn.op is Op.JMP:
        tgt = insn.args[0] if insn.args else None
        return not block_has_succ and (tgt is None or tgt.tag is not VTag.IMM)
    if insn.op is Op.UNDEF:
        words = (insn.text or "").split()
        for i, w in enumerate(words):
            if w in _JUMP_WORDS:
                return not _is_int_literal(" ".join(words[i + 1:]))
    return False


def _unresolved_jumps(func: IRFunction) -> List[int]:
    """EAs of unresolved jumps in blocks the CFG reaches from the entry.
    Iterative, and each block is visited once."""
    out: List[int] = []
    if func.entry not in func.blocks:
        return out
    seen = {func.entry}
    work = [func.entry]
    while work:
        blk = func.blocks[work.pop()]
        succs = [s for s in blk.succs if s in func.blocks]
        for insn in blk.insns:
            if _is_unresolved_jump(insn, bool(succs)):
                out.append(insn.ea)
        for s in succs:
            if s not in seen:
                seen.add(s)
                work.append(s)
    return sorted(out)


def enumerate_paths(func: IRFunction, target_block: int,
                    max_paths: int = 128, max_depth: int = 64) -> List[List[int]]:
    """DFS paths from ``func.entry`` to ``target_block``.

    Loops are approximated by allowing each block to appear at most twice on a
    path (i.e. at most one traversal of a back-edge), and paths are bounded by
    ``max_depth`` blocks, ``max_paths`` results, and :data:`MAX_DFS_STEPS`
    expansions.  A bound can hide paths; :func:`analyze_reachability` reports
    that as ``complete=False`` rather than as unreachable."""
    return _enumerate(func, target_block, max_paths, max_depth)[0]


_DEFAULT_NOTE = ("structural SAT only: unreachable is sound under the documented "
                 "assumptions, reachable over-approximates (no solver)")


@dataclass
class Reachability:
    """Result of a reachability query.  ``approximate`` is always True: a *True*
    ``reachable`` may be infeasible under real arithmetic our algebra cannot
    refute.  ``complete=False`` means no feasible path was found but a bound
    stopped the search or an unresolved indirect jump may reach the target
    (``stopped_by`` names the cause): reachability is unknown and reported as
    reachable, never as unreachable.  A *False* ``reachable`` is sound under
    the assumptions in the module docstring."""
    target: int
    reachable: bool
    path: Optional[List[int]] = None
    conditions: List[Term] = field(default_factory=list)
    approximate: bool = True
    note: str = _DEFAULT_NOTE
    complete: bool = True
    stopped_by: Optional[str] = None


def analyze_reachability(func: IRFunction, target_block: int,
                         max_paths: int = 128, max_depth: int = 64,
                         init: Optional[SymState] = None) -> Reachability:
    """Full reachability result: the first satisfiable path and its conditions,
    or an unknown when a bound hid paths none of whose siblings was feasible,
    or when the CFG reaches an indirect jump it did not resolve."""
    paths, cut = _enumerate(func, target_block, max_paths, max_depth)
    recursion = False
    for path in paths:
        try:
            st = symexec_path(func, path, init=init)
            if st is None:
                continue
            conditions = [simplify(t) for t in st.path_cond]
        except RecursionError:                   # a term too deep to fold
            recursion = True
            continue
        return Reachability(target=target_block, reachable=True, path=path,
                            conditions=conditions)
    stop = cut or ("recursion" if recursion else None)
    if stop is not None:
        return Reachability(
            target=target_block, reachable=True, path=None, conditions=[],
            complete=False, stopped_by=stop,
            note=(f"search stopped by {stop} before a feasible path was found: "
                  "reachability unknown, reported reachable (over-approximation)"))
    jumps = _unresolved_jumps(func)
    if jumps:
        return Reachability(
            target=target_block, reachable=True, path=None, conditions=[],
            complete=False, stopped_by="indirect_jump",
            note=(f"the unresolved indirect jump at {jumps[0]:#x} may lead to the "
                  "target: reachability unknown, reported reachable "
                  "(over-approximation)"))
    if target_block not in func.blocks:
        return Reachability(
            target=target_block, reachable=False, path=None, conditions=[],
            note=(f"{target_block:#x} is not a block start of this function: "
                  "reported unreachable (module docstring, assumption 4)"))
    return Reachability(target=target_block, reachable=False, path=None,
                        conditions=[])


def is_reachable(func: IRFunction, target_block: int,
                 max_paths: int = 128, max_depth: int = 64,
                 init: Optional[SymState] = None) -> bool:
    """True unless every path to ``target_block`` was enumerated and refuted
    by the structural SAT check (a bound-limited search, or a CFG with an
    unresolved indirect jump, answers True)."""
    return analyze_reachability(func, target_block, max_paths, max_depth,
                                init).reachable


def path_condition(func: IRFunction, target_block: int,
                   max_paths: int = 128, max_depth: int = 64,
                   init: Optional[SymState] = None) -> Optional[List[Term]]:
    """The simplified, ANDed path condition of the first satisfiable path that
    reaches ``target_block``; ``None`` if the block is unreachable, and ``[]``
    (no known constraint) when a bound left reachability unknown."""
    r = analyze_reachability(func, target_block, max_paths, max_depth, init)
    return r.conditions if r.reachable else None


__all__ = [
    # term algebra
    "Kind", "Term", "k", "sym",
    "add", "sub", "and_", "or_", "xor", "shl", "shr", "sar", "mul",
    "neg", "not_", "eq", "ne", "lt", "le", "gt", "ge",
    "ltu", "leu", "gtu", "geu", "ite",
    "simplify", "is_unsat", "SIMPLIFIER_RULES",
    # interpreter
    "SymState", "initial_state", "step", "symexec_path", "ALL_FLAGS",
    # reachability
    "enumerate_paths", "is_reachable", "path_condition",
    "analyze_reachability", "Reachability",
]
