"""Tests for the lightweight symbolic executor (aletheia.symexec).

The term-algebra tests are pure arithmetic and the interpreter/reachability
tests build tiny IR *by hand* (small integer EAs as block starts), in the exact
op shapes :mod:`aletheia.ir` emits, so no capstone and no real binary are
involved.  Every "right answer" is worked out on paper.  A few tests at the end
lift real instruction bytes to check those shapes; they skip without capstone.

The "T09-P4" section holds one regression per soundness defect fixed in the
reference engine (suite plan T09, work package P4); each fails on the
pre-P4 engine.  The "STEP2-FIX-C" section holds the regressions for the
review follow-ups (CFG completeness, the 8-bit mul / imul / div forms, and
the running time on terms that reuse a subterm).
"""
import copy
import json
import pickle
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# aletheia.ir imports capstone lazily, so this succeeds without capstone.
from aletheia.ir import (  # noqa: E402
    FL_ARITH, FL_INCDEC, FL_LOGIC, IRBlock, IRFunction, IRInsn, Op, Value, VTag,
)
from aletheia import symexec  # noqa: E402
from aletheia.symexec import (  # noqa: E402
    Kind, Term, k, sym, add, sub, and_, or_, xor, mul, neg, not_, shl, shr, sar,
    eq, ne, lt, gt, ltu, ite, simplify, is_unsat, SIMPLIFIER_RULES,
    SymState, initial_state, step, symexec_path,
    enumerate_paths, is_reachable, path_condition, analyze_reachability,
)


# ---------------------------------------------------------------------------
# small IR constructors
# ---------------------------------------------------------------------------
def _reg(name, size=64):
    return Value(VTag.REG, name=name, size=size)


def _imm(v, size=64):
    return Value(VTag.IMM, imm=v, size=size)


def _mem(disp=0, base=None, index=None, scale=1, size=64):
    b = _reg(base) if base else None
    ix = _reg(index) if index else None
    return Value(VTag.MEM, size=size, base=b, index=ix, scale=scale, disp=disp)


def _br(token, then_ea, else_ea, flags=("ZF",)):
    args = (Value(VTag.TEMP, name=f"cc_{token}", size=8),) + \
           tuple(Value(VTag.FLAG, name=f) for f in flags)
    return IRInsn(0, Op.BR, dst=None, args=args, then_ea=then_ea, else_ea=else_ea)


def _fn(blocks, entry):
    b = {start: IRBlock(start=start, insns=list(insns), succs=list(succs))
         for start, insns, succs in blocks}
    return IRFunction(start=entry, blocks=b, entry=entry)


# ===========================================================================
# term algebra: folding
# ===========================================================================
def test_const_fold_add():
    r = add(k(3), k(4))
    assert r.kind is Kind.CONST and r.imm == 7
    assert r == k(7)


def test_add_identity_keeps_symbol():
    r = add(sym("x"), k(0))
    assert r.kind is Kind.SYM and r.name == "x"


def test_xor_self_folds_to_zero_after_simplify():
    r = simplify(xor(sym("x"), sym("x")))
    assert r == k(0)
    assert r.kind is Kind.CONST and r.imm == 0


def test_commutative_canonicalisation():
    # add(a, b) and add(b, a) are structurally equal after canonicalisation.
    assert add(sym("a"), sym("b")) == add(sym("b"), sym("a"))
    assert mul(k(5), sym("q")) == mul(sym("q"), k(5))


def test_more_identities():
    assert and_(sym("x"), k(0)) == k(0)
    assert or_(sym("x"), k(0)).kind is Kind.SYM
    assert mul(sym("x"), k(1)).kind is Kind.SYM
    assert sub(sym("x"), sym("x")) == k(0)
    assert not_(not_(sym("x"))).kind is Kind.SYM
    assert neg(neg(sym("x"))).kind is Kind.SYM
    assert eq(sym("x"), sym("x")) == k(1, 1)
    assert ne(sym("x"), sym("x")) == k(0, 1)


# ===========================================================================
# term algebra: width wraparound
# ===========================================================================
def test_width_wraparound_32bit():
    r = add(k(0xFFFFFFFF, 32), k(1, 32))
    assert r == k(0, 32)
    assert r.kind is Kind.CONST and r.imm == 0 and r.width == 32


def test_width_wraparound_independent_of_64():
    # same numbers at 64-bit do NOT wrap
    assert add(k(0xFFFFFFFF, 64), k(1, 64)) == k(0x100000000, 64)


def test_signed_vs_unsigned_compare_fold():
    # 0xFFFFFFFF as signed 32-bit is -1: signed < 0, unsigned > 0
    assert lt(k(0xFFFFFFFF, 32), k(0, 32)) == k(1, 1)      # -1 <  0 signed
    assert ltu(k(0xFFFFFFFF, 32), k(0, 32)) == k(0, 1)     # big >= 0 unsigned


def test_ite_folds_on_constant_cond():
    assert ite(k(1), sym("t"), sym("f")).name == "t"
    assert ite(k(0), sym("t"), sym("f")).name == "f"
    assert ite(sym("c"), sym("v"), sym("v")).name == "v"


def test_simplifier_rule_count():
    # documented, shipped ruleset (T09-P4 added the trunc/zext width casts)
    assert len(SIMPLIFIER_RULES) == 19


# ===========================================================================
# interpreter: straight-line
# ===========================================================================
def test_simple_straightline_add():
    # rax = arg0 + 5 ; ret        (arg0 == rcx)
    entry = 0x1000
    insns = [
        IRInsn(entry, Op.ADD, dst=_reg("rax"), args=(_reg("rcx"), _imm(5))),
        IRInsn(entry + 4, Op.RET, args=()),
    ]
    func = _fn([(entry, insns, [])], entry)
    st = symexec_path(func, [entry])
    assert st is not None
    assert st.regs["rax"] == add(sym("arg0"), k(5))


def test_memory_roundtrip_concrete_addr():
    # *[0x2000] = 0xDEAD ; rax = *[0x2000] ; ret
    entry = 0x1000
    insns = [
        IRInsn(entry, Op.STORE, dst=_mem(disp=0x2000), args=(_imm(0xDEAD),)),
        IRInsn(entry + 4, Op.LOAD, dst=_reg("rax"), args=(_mem(disp=0x2000),)),
        IRInsn(entry + 8, Op.RET, args=()),
    ]
    func = _fn([(entry, insns, [])], entry)
    st = symexec_path(func, [entry])
    assert st is not None
    assert st.regs["rax"] == k(0xDEAD)


def test_undef_havoc_replaces_dst():
    # rax = 0x1111 ; <undef> rax ; rbx = rax ; ret
    entry = 0x1000
    insns = [
        IRInsn(entry, Op.ASSIGN, dst=_reg("rax"), args=(_imm(0x1111),)),
        IRInsn(entry + 4, Op.UNDEF, dst=_reg("rax"), text="rdtsc"),
        IRInsn(entry + 6, Op.ASSIGN, dst=_reg("rbx"), args=(_reg("rax"),)),
        IRInsn(entry + 8, Op.RET, args=()),
    ]
    func = _fn([(entry, insns, [])], entry)
    st = symexec_path(func, [entry])
    assert st is not None
    # rax is a fresh symbol, no longer the old constant
    assert st.regs["rax"].kind is Kind.SYM
    assert st.regs["rax"] != k(0x1111)
    # the later read of rax sees the NEW symbol
    assert st.regs["rbx"] == st.regs["rax"]
    assert any("havoc" in w for w in st.warnings)


# ===========================================================================
# interpreter: cmp + jcc round-trip
# ===========================================================================
def test_cmp_jcc_roundtrip_records_equality():
    # cmp rax, 5 ; je L    (rax is live-in -> sym("rax0"))
    entry, L, F = 0x1000, 0x1100, 0x1200
    a_insns = [
        IRInsn(entry, Op.CMP, dst=None, args=(_reg("rax"), _imm(5))),
        _br("eq", then_ea=L, else_ea=F, flags=("ZF",)),
    ]
    func = _fn([
        (entry, a_insns, [L, F]),
        (L, [IRInsn(L, Op.RET, args=())], []),
        (F, [IRInsn(F, Op.RET, args=())], []),
    ], entry)
    st = symexec_path(func, [entry, L])          # take the je
    assert st is not None
    assert any(t == eq(sym("rax0"), k(5)) for t in st.path_cond)

    # the fall-through (else) side carries the negation
    st_else = symexec_path(func, [entry, F])
    assert st_else is not None
    assert any(t == ne(sym("rax0"), k(5)) for t in st_else.path_cond)


# ===========================================================================
# reachability: two-branch diamond
# ===========================================================================
def _diamond_on_arg0(match):
    # A: cmp arg0, <match> ; je B else C     B,C -> D
    A, B, C, D = 0x1000, 0x1100, 0x1200, 0x1300
    a_insns = [
        IRInsn(A, Op.CMP, dst=None, args=(_reg("rcx"), _imm(match))),
        _br("eq", then_ea=B, else_ea=C, flags=("ZF",)),
    ]
    return _fn([
        (A, a_insns, [B, C]),
        (B, [IRInsn(B, Op.JMP, args=(_imm(D),))], [D]),
        (C, [IRInsn(C, Op.JMP, args=(_imm(D),))], [D]),
        (D, [IRInsn(D, Op.RET, args=())], []),
    ], A), (A, B, C, D)


def test_two_branch_reachable_with_condition():
    func, (A, B, C, D) = _diamond_on_arg0(42)
    assert is_reachable(func, B) is True
    pc = path_condition(func, B)
    assert pc is not None
    assert any(t == eq(sym("arg0"), k(42)) for t in pc)

    # C is reachable too, under the negated condition
    assert is_reachable(func, C) is True
    pc_c = path_condition(func, C)
    assert any(t == ne(sym("arg0"), k(42)) for t in pc_c)

    # D (the merge) is reachable from either arm
    assert is_reachable(func, D) is True


def test_reachability_result_is_flagged_approximate():
    func, (A, B, C, D) = _diamond_on_arg0(7)
    r = analyze_reachability(func, B)
    assert r.reachable is True
    assert r.approximate is True
    assert r.path == [A, B]
    assert "over-approx" in r.note


# ===========================================================================
# reachability: unsatisfiable path (x == 5 then x == 6)
# ===========================================================================
def test_unsat_path_returns_none():
    # A: cmp rax,5 ; je B else E
    # B: cmp rax,6 ; je Csucc else E     (rax==5 already asserted; ==6 contradicts)
    A, B, Csucc, E = 0x1000, 0x1100, 0x1200, 0x1300
    a_insns = [
        IRInsn(A, Op.CMP, dst=None, args=(_reg("rax"), _imm(5))),
        _br("eq", then_ea=B, else_ea=E, flags=("ZF",)),
    ]
    b_insns = [
        IRInsn(B, Op.CMP, dst=None, args=(_reg("rax"), _imm(6))),
        _br("eq", then_ea=Csucc, else_ea=E, flags=("ZF",)),
    ]
    func = _fn([
        (A, a_insns, [B, E]),
        (B, b_insns, [Csucc, E]),
        (Csucc, [IRInsn(Csucc, Op.RET, args=())], []),
        (E, [IRInsn(E, Op.RET, args=())], []),
    ], A)

    # the contradictory path itself is infeasible
    assert symexec_path(func, [A, B, Csucc]) is None
    # and Csucc is the ONLY block behind that path -> unreachable
    assert is_reachable(func, Csucc) is False
    assert path_condition(func, Csucc) is None

    # sanity: B on its own (just rax==5) IS reachable
    assert is_reachable(func, B) is True


def test_consistent_equalities_stay_satisfiable():
    # x == 5 then x == 5 again is fine (not a contradiction)
    A, B, Csucc, E = 0x1000, 0x1100, 0x1200, 0x1300
    a_insns = [
        IRInsn(A, Op.CMP, dst=None, args=(_reg("rax"), _imm(5))),
        _br("eq", then_ea=B, else_ea=E, flags=("ZF",)),
    ]
    b_insns = [
        IRInsn(B, Op.CMP, dst=None, args=(_reg("rax"), _imm(5))),
        _br("eq", then_ea=Csucc, else_ea=E, flags=("ZF",)),
    ]
    func = _fn([
        (A, a_insns, [B, E]),
        (B, b_insns, [Csucc, E]),
        (Csucc, [IRInsn(Csucc, Op.RET, args=())], []),
        (E, [IRInsn(E, Op.RET, args=())], []),
    ], A)
    assert is_reachable(func, Csucc) is True


# ===========================================================================
# structural SAT honesty: infeasible symbolic conjunction is NOT solved
# ===========================================================================
def test_is_unsat_structural_only():
    # concretely false -> caught
    assert is_unsat(eq(k(5), k(6))) is True
    assert is_unsat(lt(k(3), k(2))) is True
    # symbolic, genuinely-unsatisfiable conjunction terms individually pass
    # (documented over-approximation: no real solver)
    assert is_unsat(gt(add(sym("x"), sym("y")), k(10))) is False
    assert is_unsat(lt(sym("x"), k(5))) is False


# ===========================================================================
# path enumeration + loop back-edge bound
# ===========================================================================
def test_enumerate_paths_diamond():
    func, (A, B, C, D) = _diamond_on_arg0(1)
    paths = enumerate_paths(func, D)
    assert [A, B, D] in paths
    assert [A, C, D] in paths
    assert len(paths) == 2


def test_enumerate_paths_loop_bounded():
    # self-looping header must terminate (one back-edge traversal cap)
    H, X = 0x1000, 0x1100
    func = _fn([
        (H, [_br("ne", then_ea=H, else_ea=X, flags=("ZF",))], [H, X]),
        (X, [IRInsn(X, Op.RET, args=())], []),
    ], H)
    paths = enumerate_paths(func, X, max_paths=16, max_depth=16)
    assert paths                                 # terminates and finds X
    assert all(p[-1] == X for p in paths)


def test_unreachable_target_no_paths():
    # a block that no edge leads to
    A, B, ISLAND = 0x1000, 0x1100, 0x9000
    func = _fn([
        (A, [IRInsn(A, Op.JMP, args=(_imm(B),))], [B]),
        (B, [IRInsn(B, Op.RET, args=())], []),
        (ISLAND, [IRInsn(ISLAND, Op.RET, args=())], []),
    ], A)
    assert enumerate_paths(func, ISLAND) == []
    assert is_reachable(func, ISLAND) is False


# ===========================================================================
# initial_state contract
# ===========================================================================
def test_initial_state_arg_mapping():
    func = _fn([(0x1000, [IRInsn(0x1000, Op.RET, args=())], [])], 0x1000)
    st = initial_state(func)
    assert st.regs["rcx"] == sym("arg0")
    assert st.regs["rdx"] == sym("arg1")
    assert st.regs["r8"] == sym("arg2")
    assert st.regs["r9"] == sym("arg3")


def test_initial_state_custom_arg_names():
    func = _fn([(0x1000, [IRInsn(0x1000, Op.RET, args=())], [])], 0x1000)
    st = initial_state(func, arg_names=["fd", "buf", "count"])
    assert st.regs["rcx"] == sym("fd")
    assert st.regs["rdx"] == sym("buf")
    assert st.regs["r8"] == sym("count")


def test_step_is_copy_semantics():
    # step must not mutate the input state
    st0 = SymState(regs={"rax": k(1)})
    insn = IRInsn(0, Op.ADD, dst=_reg("rax"), args=(_reg("rax"), _imm(2)))
    st1 = step(st0, insn)
    assert st0.regs["rax"] == k(1)               # unchanged
    assert st1.regs["rax"] == k(3)               # 1 + 2 folded


# ===========================================================================
# T09-P4: helpers shaped like the lifter's output
# ===========================================================================
def _ret(ea):
    return IRInsn(ea, Op.RET, args=())


def _flag(name):
    return Value(VTag.FLAG, name=name)


def _tmp(name, size):
    return Value(VTag.TEMP, name=name, size=size)


def _setflags(ea, names, args):
    return [IRInsn(ea, Op.SETFLAG, dst=_flag(f), args=tuple(args)) for f in names]


def _cmp(ea, a, b):
    """``cmp a, b`` as lifted: CMP plus one SETFLAG per FL_ARITH flag."""
    return [IRInsn(ea, Op.CMP, args=(a, b))] + _setflags(ea, FL_ARITH, (a, b))


def _dec(ea, reg):
    """``dec reg`` as lifted: SUB reg, reg, 1 plus FL_INCDEC (no CF)."""
    one = _imm(1, reg.size)
    return ([IRInsn(ea, Op.SUB, dst=reg, args=(reg, one))]
            + _setflags(ea, FL_INCDEC, (reg, one)))


def _value(term, **binding):
    """Fold ``term`` with each named symbol bound to a 64-bit constant."""
    return simplify(symexec._subst(term, {n: k(v) for n, v in binding.items()}))


def _syms(term):
    names, stack = set(), [term]
    while stack:
        t = stack.pop()
        if t.kind is Kind.SYM:
            names.add(t.name)
        stack.extend(t.args)
    return names


def _with_regs(func, **regs):
    st = initial_state(func)
    for name, v in regs.items():
        st.regs[name] = k(v)
    return st


def _branchy(insns, A=0x1000, T=0x1100, F=0x1200):
    """Block ``A`` ending in a BR to ``T`` / ``F``, both of which return."""
    return _fn([(A, insns, [T, F]), (T, [_ret(T)], []), (F, [_ret(F)], [])], A)


# ===========================================================================
# T09-P4 defect 1: flags come from the last flag-writing op, not a stale cmp
# ===========================================================================
def _cmp_dec_branch(token):
    # A: cmp eax, 5 ; dec ecx ; j<token> T else F
    A, T, F = 0x1000, 0x1100, 0x1200
    eax, ecx = _reg("rax", 32), _reg("rcx", 32)
    insns = (_cmp(A, eax, _imm(5, 32)) + _dec(A + 3, ecx)
             + [_br(token, then_ea=T, else_ea=F)])
    return _branchy(insns, A, T, F), (A, T, F)


def test_jz_after_dec_reads_the_dec_flags_not_the_stale_cmp():
    func, (A, T, F) = _cmp_dec_branch("eq")
    init = _with_regs(func, rax=3)               # eax != 5
    r = analyze_reachability(func, T, init=init)
    assert r.reachable is True and r.complete is True and r.path == [A, T]
    (cond,) = r.conditions
    assert _syms(cond) == {"arg0"}               # about ecx, not eax
    assert _value(cond, arg0=1) == k(1, 1)       # ecx - 1 == 0
    assert _value(cond, arg0=2) == k(0, 1)
    assert _value(cond, arg0=0x1_0000_0001) == k(1, 1)   # only ecx counts
    (cond_f,) = analyze_reachability(func, F, init=init).conditions
    assert _value(cond_f, arg0=1) == k(0, 1)
    assert _value(cond_f, arg0=7) == k(1, 1)


def test_jb_after_dec_is_unconstrained():
    func, (A, T, F) = _cmp_dec_branch("b")
    init = _with_regs(func, rax=10)              # cmp 10, 5 leaves CF = 0
    st = symexec_path(func, [A, T], init=init)
    assert st is not None
    assert "CF" not in st.flags_written          # dec does not write CF ...
    assert st.flags["CF"] == k(0, 1)             # ... so the cmp's CF value stays
    for target, side in ((T, "t"), (F, "f")):
        r = analyze_reachability(func, target, init=init)
        assert r.reachable is True and r.complete is True
        (cond,) = r.conditions                   # a fresh boolean, not ltu(10, 5)
        assert cond.kind is Kind.SYM and cond.width == 1
        assert cond.name.startswith(f"cc_b_{side}#")


def test_bt_then_jc_is_not_refuted_as_a_test():
    # bt eax, 3 lifts to TEST plus a lone SETFLAG CF; CF is the tested bit,
    # not the 0 a real `test` would leave, and ZF is left alone.
    A, T, F = 0x1000, 0x1100, 0x1200
    eax, three = _reg("rax", 32), _imm(3, 32)

    def build(flags, token):
        return _branchy([IRInsn(A, Op.TEST, args=(eax, three))]
                        + _setflags(A, flags, (eax, three))
                        + [_br(token, then_ea=T, else_ea=F)], A, T, F)

    assert is_reachable(build(("CF",), "b"), T) is True
    bt_je = build(("CF",), "eq")
    init = _with_regs(bt_je, rax=0)              # (0 & 3) == 0, but bt keeps ZF
    assert is_reachable(bt_je, F, init=init) is True
    # a real test (FL_LOGIC group) still clears CF: jb is never taken
    test_jb = build(FL_LOGIC, "b")
    assert is_reachable(test_jb, T) is False
    assert is_reachable(test_jb, F) is True


def test_push_sub_leaves_the_flags_alone():
    # push lowers to a bare SUB rsp (no SETFLAG): the cmp's flags still decide
    A = 0x1000
    rsp = _reg("rsp")
    insns = (_cmp(A, _reg("rax"), _imm(5))
             + [IRInsn(A + 4, Op.SUB, dst=rsp, args=(rsp, _imm(8))),
                IRInsn(A + 4, Op.STORE, dst=_mem(base="rsp"), args=(_reg("rbx"),)),
                _br("eq", then_ea=0x1100, else_ea=0x1200)])
    func = _branchy(insns)
    assert path_condition(func, 0x1100) == [eq(sym("rax0"), k(5))]
    assert is_reachable(func, 0x1100, init=_with_regs(func, rax=3)) is False


def test_div_leaves_every_flag_fresh():
    A = 0x1000
    rax, rdx, rcx = _reg("rax"), _reg("rdx"), _reg("rcx")
    insns = (_cmp(A, rax, _imm(5))
             + [IRInsn(A + 4, Op.DIV, dst=rax, args=(rdx, rax, rcx)),
                IRInsn(A + 4, Op.DIV, dst=rdx, args=(rdx, rax, rcx)),
                _br("eq", then_ea=0x1100, else_ea=0x1200)])
    func = _branchy(insns)
    assert is_reachable(func, 0x1100, init=_with_regs(func, rax=3)) is True


def test_loopne_fall_through_is_not_refuted_by_rcx_alone():
    # A: [cmp rax, 7] ; loopne L   (rcx = 5, so rcx != 0 after the decrement)
    A, L, F = 0x1000, 0x1100, 0x1200
    rcx = _reg("rcx")

    def build(token, with_cmp):
        insns = _cmp(A, _reg("rax"), _imm(7)) if with_cmp else []
        insns += [IRInsn(A + 4, Op.SUB, dst=rcx, args=(rcx, _imm(1))),
                  IRInsn(A + 4, Op.BR,
                         args=(_tmp(f"cc_{token}", 8), rcx, _imm(0), _flag("ZF")),
                         then_ea=L, else_ea=F)]
        return _branchy(insns, A, L, F)

    # ZF unknown: loopne may fall through even though rcx != 0
    func = build("rcxnz_ne", with_cmp=False)
    assert is_reachable(func, F, init=_with_regs(func, rcx=5)) is True
    # ZF known: rax == 7 sets ZF, so loopne falls through and is never taken
    func = build("rcxnz_ne", with_cmp=True)
    assert is_reachable(func, F, init=_with_regs(func, rcx=5, rax=7)) is True
    assert is_reachable(func, L, init=_with_regs(func, rcx=5, rax=7)) is False
    assert is_reachable(func, F, init=_with_regs(func, rcx=5, rax=8)) is False
    # loope is the mirror image
    func = build("rcxnz_e", with_cmp=True)
    assert is_reachable(func, L, init=_with_regs(func, rcx=5, rax=7)) is True
    assert is_reachable(func, F, init=_with_regs(func, rcx=5, rax=7)) is False


def test_branch_with_identical_targets_adds_no_constraint():
    A, B = 0x1000, 0x1100
    insns = _cmp(A, _reg("rax"), _imm(5)) + [_br("eq", then_ea=B, else_ea=B)]
    func = _fn([(A, insns, [B]), (B, [_ret(B)], [])], A)
    r = analyze_reachability(func, B, init=_with_regs(func, rax=3))
    assert r.reachable is True and r.path == [A, B] and r.conditions == []


# ===========================================================================
# T09-P4 defect 2: SXT sign-extends
# ===========================================================================
def test_movsx_sign_extends_0x80_to_0xff80():
    # mov byte [0x3000], 0x80 ; movsx ax, byte [0x3000] ; movsx ecx, byte [0x3000]
    A = 0x1000
    t0, t1 = _tmp("t1004_0", 8), _tmp("t1008_0", 8)
    byte = _mem(disp=0x3000, size=8)
    insns = [
        IRInsn(A, Op.STORE, dst=byte, args=(_imm(0x80, 8),)),
        IRInsn(A + 4, Op.LOAD, dst=t0, args=(byte,)),
        IRInsn(A + 4, Op.SXT, dst=_reg("rax", 16), args=(t0,)),
        IRInsn(A + 8, Op.LOAD, dst=t1, args=(byte,)),
        IRInsn(A + 8, Op.SXT, dst=_reg("rcx", 32), args=(t1,)),
        _ret(A + 12),
    ]
    func = _fn([(A, insns, [])], A)
    st = symexec_path(func, [A])
    assert symexec._reg_term(st, "rax", 16) == k(0xFF80, 16)
    assert st.regs["rcx"] == k(0xFFFFFF80, 32)
    # with rax known to be 0 the whole register is 0xff80 (upper bits kept)
    st = symexec_path(func, [A], init=_with_regs(func, rax=0))
    assert st.regs["rax"] == k(0xFF80)


def test_movsx_of_a_symbolic_byte_matches_sign_extension():
    func = _fn([(0x1000, [_ret(0x1000)], [])], 0x1000)
    st = step(initial_state(func),
              IRInsn(0x1000, Op.SXT, dst=_tmp("t", 16), args=(_reg("rcx", 8),)))
    ext = st.regs["t"]
    assert ext.width == 16
    for byte, expect in ((0x80, 0xFF80), (0x7F, 0x7F), (0xFE, 0xFFFE),
                         (0x17F, 0x7F), (0, 0)):
        assert _value(ext, arg0=byte) == k(expect, 16)
    # movsxd rax, ecx
    st = step(initial_state(func),
              IRInsn(0x1000, Op.SXT, dst=_reg("rax"), args=(_reg("rcx", 32),)))
    assert _value(st.regs["rax"], arg0=0x8000_0000) == k(0xFFFF_FFFF_8000_0000)
    assert _value(st.regs["rax"], arg0=0x7FFF_FFFF) == k(0x7FFF_FFFF)


# ===========================================================================
# T09-P4 defect 3: a store drops every cached cell it may overlap
# ===========================================================================
def _alias_func(second_store_dst):
    # mov [rcx], 1 ; mov <second>, 2 ; mov rax, [rcx] ; cmp rax, 1 ; jne T else F
    A, T, F = 0x1000, 0x1100, 0x1200
    insns = ([IRInsn(A, Op.STORE, dst=_mem(base="rcx"), args=(_imm(1),)),
              IRInsn(A + 3, Op.STORE, dst=second_store_dst, args=(_imm(2),)),
              IRInsn(A + 6, Op.LOAD, dst=_reg("rax"), args=(_mem(base="rcx"),))]
             + _cmp(A + 9, _reg("rax"), _imm(1))
             + [_br("ne", then_ea=T, else_ea=F)])
    return _branchy(insns, A, T, F), (A, T, F)


def test_two_pointer_alias_case_stays_reachable():
    # rcx == rdx makes [rcx] == 2, so the jne is takeable
    func, (A, T, F) = _alias_func(_mem(base="rdx"))
    r = analyze_reachability(func, T)
    assert r.reachable is True and r.complete is True and r.path == [A, T]


def test_provably_disjoint_store_keeps_the_cached_cell():
    func, (A, T, F) = _alias_func(_mem(base="rcx", disp=8))
    r = analyze_reachability(func, T)
    assert r.reachable is False and r.complete is True
    func, (A, T, F) = _alias_func(_mem(base="rcx", disp=-8))     # ends at [rcx]
    assert is_reachable(func, T) is False
    func, (A, T, F) = _alias_func(_mem(base="rcx", disp=4, size=32))  # overlaps
    assert is_reachable(func, T) is True


def test_load_reads_the_low_bytes_of_a_wider_cell_only():
    A = 0x1000
    insns = [
        IRInsn(A, Op.STORE, dst=_mem(disp=0x2000), args=(_imm(0x1111_1111_2222_2222),)),
        IRInsn(A + 8, Op.LOAD, dst=_reg("rax", 32), args=(_mem(disp=0x2000, size=32),)),
        IRInsn(A + 12, Op.LOAD, dst=_reg("rcx", 32), args=(_mem(disp=0x2004, size=32),)),
        _ret(A + 16),
    ]
    st = symexec_path(_fn([(A, insns, [])], A), [A])
    assert st.regs["rax"] == k(0x2222_2222, 32)
    assert st.regs["rcx"].kind is Kind.SYM       # a misaligned view is not modelled


def test_store_through_an_undecoded_operand_drops_all_memory():
    A = 0x1000
    marker = Value(VTag.MEM, size=64)            # the lifter's opaque MEM operand
    insns = [
        IRInsn(A, Op.STORE, dst=_mem(disp=0x2000), args=(_imm(1),)),
        IRInsn(A + 8, Op.STORE, dst=marker, args=(_imm(2),)),
        IRInsn(A + 12, Op.LOAD, dst=_reg("rax"), args=(_mem(disp=0x2000),)),
        _ret(A + 16),
    ]
    st = symexec_path(_fn([(A, insns, [])], A), [A])
    assert st.regs["rax"].kind is Kind.SYM


def test_rip_relative_operands_are_per_instruction():
    # the IR has one `rip` name for every instruction, but rip differs per
    # instruction: [rip+0x100] at two eas are two different globals
    A = 0x1000
    g = Value(VTag.MEM, size=64, base=_reg("rip"), disp=0x100)
    insns = [
        IRInsn(A, Op.STORE, dst=g, args=(_imm(1),)),
        IRInsn(A, Op.LOAD, dst=_reg("rbx"), args=(g,)),      # same instruction
        IRInsn(A + 0x10, Op.LOAD, dst=_reg("rax"), args=(g,)),
        _ret(A + 0x20),
    ]
    st = symexec_path(_fn([(A, insns, [])], A), [A])
    assert st.regs["rbx"] == k(1)
    assert st.regs["rax"].kind is Kind.SYM


# ===========================================================================
# T09-P4 defect 4: a bound that stops the search is never "unreachable"
# ===========================================================================
def _chain(n):
    eas = [0x1000 + 0x10 * i for i in range(n)]
    blocks = [(ea, [IRInsn(ea, Op.JMP, args=(_imm(eas[i + 1]),))], [eas[i + 1]])
              for i, ea in enumerate(eas[:-1])]
    blocks.append((eas[-1], [_ret(eas[-1])], []))
    return _fn(blocks, eas[0]), eas


def test_target_beyond_the_depth_bound_is_not_reported_unreachable():
    func, eas = _chain(10)
    r = analyze_reachability(func, eas[-1], max_depth=4)
    assert r.reachable is True and r.complete is False
    assert r.stopped_by == "max_depth" and r.path is None
    assert "unknown" in r.note
    assert is_reachable(func, eas[-1], max_depth=4) is True
    assert path_condition(func, eas[-1], max_depth=4) == []
    full = analyze_reachability(func, eas[-1])
    assert full.reachable is True and full.complete is True and full.path == eas


def test_counted_loop_beyond_the_visit_bound_is_not_reported_unreachable():
    # E: mov ecx, 3 ; L: dec ecx ; jnz L ; T: ret  -- T needs three trips round L
    E, L, T = 0x1000, 0x1100, 0x1200
    ecx = _reg("rcx", 32)
    func = _fn([
        (E, [IRInsn(E, Op.ASSIGN, dst=ecx, args=(_imm(3, 32),)),
             IRInsn(E + 5, Op.JMP, args=(_imm(L),))], [L]),
        (L, _dec(L, ecx) + [_br("ne", then_ea=L, else_ea=T)], [L, T]),
        (T, [_ret(T)], []),
    ], E)
    assert symexec_path(func, [E, L, T]) is None
    assert symexec_path(func, [E, L, L, T]) is None
    assert symexec_path(func, [E, L, L, L, T]) is not None
    r = analyze_reachability(func, T)
    assert r.reachable is True and r.complete is False
    assert r.stopped_by == "loop_visits"


def test_max_paths_bound_with_every_enumerated_path_refuted_is_unknown():
    # two diamonds on rdx, then rax == 5 and rax == 6: all four paths refuted
    A, B1, C1, M, B2, C2, Z, W, T, E = (0x1000 + 0x100 * i for i in range(10))

    def jmp(ea, to):
        return (ea, [IRInsn(ea, Op.JMP, args=(_imm(to),))], [to])

    func = _fn([
        (A, _cmp(A, _reg("rdx"), _imm(0)) + [_br("eq", B1, C1)], [B1, C1]),
        jmp(B1, M), jmp(C1, M),
        (M, _cmp(M, _reg("rdx"), _imm(1)) + [_br("eq", B2, C2)], [B2, C2]),
        jmp(B2, Z), jmp(C2, Z),
        (Z, _cmp(Z, _reg("rax"), _imm(5)) + [_br("eq", W, E)], [W, E]),
        (W, _cmp(W, _reg("rax"), _imm(6)) + [_br("eq", T, E)], [T, E]),
        (T, [_ret(T)], []), (E, [_ret(E)], []),
    ], A)
    assert len(enumerate_paths(func, T)) == 4
    r = analyze_reachability(func, T, max_paths=2)
    assert r.reachable is True and r.complete is False
    assert r.stopped_by == "max_paths"
    r = analyze_reachability(func, T)
    assert r.reachable is False and r.complete is True and r.stopped_by is None


def test_term_too_deep_to_fold_is_reported_unknown():
    A = 0x1000
    rax = _reg("rax")
    insns = [IRInsn(A, Op.ADD, dst=rax, args=(rax, _reg("rcx"))) for _ in range(3000)]
    insns += _cmp(A + 1, rax, _imm(5)) + [_br("eq", then_ea=0x1100, else_ea=0x1200)]
    old_limit = sys.getrecursionlimit()
    sys.setrecursionlimit(min(old_limit, 1000))  # 3000 nested adds overflow this
    try:
        r = analyze_reachability(_branchy(insns), 0x1100)
    finally:
        sys.setrecursionlimit(old_limit)
    assert r.reachable is True and r.complete is False
    assert r.stopped_by == "recursion"


# ===========================================================================
# T09-P4 defect 5: a call havocs the volatile registers, flags, and memory
# ===========================================================================
def _call_func(reg):
    # A: cmp <reg>, 5 ; je B else E ; B: call ; cmp <reg>, 6 ; je T else E
    A, B, T, E = 0x1000, 0x1100, 0x1200, 0x1300
    func = _fn([
        (A, _cmp(A, _reg(reg), _imm(5)) + [_br("eq", then_ea=B, else_ea=E)], [B, E]),
        (B, [IRInsn(B, Op.CALL, args=(_imm(0x5000),))]
         + _cmp(B + 5, _reg(reg), _imm(6)) + [_br("eq", then_ea=T, else_ea=E)],
         [T, E]),
        (T, [_ret(T)], []), (E, [_ret(E)], []),
    ], A)
    return func, (A, B, T, E)


def test_a_constraint_on_rcx_does_not_survive_a_call():
    func, (A, B, T, E) = _call_func("rcx")
    r = analyze_reachability(func, T)
    assert r.reachable is True and r.complete is True and r.path == [A, B, T]
    for reg in ("rax", "rdx", "r8", "r9", "r10", "r11"):
        func, (A, B, T, E) = _call_func(reg)
        assert is_reachable(func, T) is True, reg


def test_callee_saved_registers_keep_their_constraints_across_a_call():
    for reg in ("rbx", "rbp", "rsi", "rdi", "r12", "r15"):
        func, (A, B, T, E) = _call_func(reg)
        r = analyze_reachability(func, T)
        assert r.reachable is False and r.complete is True, reg


def test_call_havocs_flags_and_memory():
    A, T = 0x1000, 0x1100
    call = IRInsn(A + 4, Op.CALL, args=(_imm(0x5000),))
    # flags: cmp rax, 5 (rax = 3) ; call ; je T
    func = _branchy(_cmp(A, _reg("rax"), _imm(5))
                    + [call, _br("eq", then_ea=T, else_ea=0x1200)])
    assert is_reachable(func, T, init=_with_regs(func, rax=3)) is True
    # memory: mov [rsp+8], 1 ; call ; mov rbx, [rsp+8] ; cmp rbx, 1 ; jne T
    slot = _mem(base="rsp", disp=8)
    insns = ([IRInsn(A, Op.STORE, dst=slot, args=(_imm(1),)), call,
              IRInsn(A + 9, Op.LOAD, dst=_reg("rbx"), args=(slot,))]
             + _cmp(A + 12, _reg("rbx"), _imm(1))
             + [_br("ne", then_ea=T, else_ea=0x1200)])
    assert is_reachable(_branchy(insns), T) is True
    # without the call the cached store decides the branch
    no_call = [i for i in insns if i.op is not Op.CALL]
    assert is_reachable(_branchy(no_call), T) is False


def test_undef_without_dst_havocs_registers_flags_and_memory():
    # mov rbx, 7 ; mov [0x2000], 1 ; cmp rax, 5 (rax = 3) ; cpuid ; mov rcx, [0x2000] ; je T
    A, T, F = 0x1000, 0x1100, 0x1200
    insns = ([IRInsn(A, Op.ASSIGN, dst=_reg("rbx"), args=(_imm(7),)),
              IRInsn(A + 4, Op.STORE, dst=_mem(disp=0x2000), args=(_imm(1),))]
             + _cmp(A + 8, _reg("rax"), _imm(5))
             + [IRInsn(A + 12, Op.UNDEF, text="cpuid"),
                IRInsn(A + 14, Op.LOAD, dst=_reg("rcx"), args=(_mem(disp=0x2000),)),
                _br("eq", then_ea=T, else_ea=F)])
    func = _branchy(insns, A, T, F)
    init = _with_regs(func, rax=3)
    assert is_reachable(func, T, init=init) is True
    st = symexec_path(func, [A, F], init=init)
    assert st.regs["rbx"].kind is Kind.SYM
    assert st.regs["rcx"].kind is Kind.SYM


# ===========================================================================
# T09-P4: register widths (reads truncate, narrow writes merge)
# ===========================================================================
def _two_compares(first, second):
    A, B, T, E = 0x1000, 0x1100, 0x1200, 0x1300
    func = _fn([
        (A, _cmp(A, *first) + [_br("eq", then_ea=B, else_ea=E)], [B, E]),
        (B, _cmp(B, *second) + [_br("eq", then_ea=T, else_ea=E)], [T, E]),
        (T, [_ret(T)], []), (E, [_ret(E)], []),
    ], A)
    return func, T


def test_32bit_compare_constrains_only_the_low_half():
    # eax == 5 and rax == 0x1_0000_0005 hold together
    func, T = _two_compares((_reg("rax", 32), _imm(5, 32)),
                            (_reg("rax"), _imm(0x1_0000_0005)))
    assert is_reachable(func, T) is True


def test_32bit_equalities_still_contradict():
    func, T = _two_compares((_reg("rax", 32), _imm(5, 32)),
                            (_reg("rax", 32), _imm(6, 32)))
    r = analyze_reachability(func, T)
    assert r.reachable is False and r.complete is True
    # rax == 0x1_0000_0006 then eax == 6 is consistent; eax == 5 is not
    func, T = _two_compares((_reg("rax"), _imm(0x1_0000_0006)),
                            (_reg("rax", 32), _imm(6, 32)))
    assert is_reachable(func, T) is True
    func, T = _two_compares((_reg("rax"), _imm(0x1_0000_0006)),
                            (_reg("rax", 32), _imm(5, 32)))
    assert is_reachable(func, T) is False


def test_byte_write_keeps_the_upper_bits_and_dword_write_clears_them():
    A = 0x1000
    insns = [IRInsn(A, Op.ASSIGN, dst=_reg("rax", 8), args=(_imm(1, 8),)),
             IRInsn(A + 2, Op.ASSIGN, dst=_reg("rcx", 32), args=(_imm(1, 32),)),
             _ret(A + 7)]
    func = _fn([(A, insns, [])], A)
    st = symexec_path(func, [A], init=_with_regs(func, rax=0x100,
                                                 rcx=0xFFFF_FFFF_0000_0000))
    assert st.regs["rax"] == k(0x101)
    assert symexec._reg_term(st, "rcx", 64) == k(1)
    # with rax symbolic the byte still reads back exactly
    st = symexec_path(func, [A])
    assert symexec._reg_term(st, "rax", 8) == k(1, 8)
    assert _value(st.regs["rax"], rax0=0xAB00) == k(0xAB01)


def test_compare_uses_the_instruction_width_not_the_term_width():
    # movzx eax, byte 0x80 ; movzx ecx, byte 0 ; cmp eax, ecx ; jl T else F
    # (128 < 0 is false at 32 bits; only an 8-bit compare would call it -128)
    A, T, F = 0x1000, 0x1100, 0x1200
    t0, t1 = _tmp("t0", 8), _tmp("t1", 8)
    insns = ([IRInsn(A, Op.STORE, dst=_mem(disp=0x2000, size=8), args=(_imm(0x80, 8),)),
              IRInsn(A, Op.STORE, dst=_mem(disp=0x2001, size=8), args=(_imm(0, 8),)),
              IRInsn(A + 4, Op.LOAD, dst=t0, args=(_mem(disp=0x2000, size=8),)),
              IRInsn(A + 4, Op.ZXT, dst=_reg("rax", 32), args=(t0,)),
              IRInsn(A + 8, Op.LOAD, dst=t1, args=(_mem(disp=0x2001, size=8),)),
              IRInsn(A + 8, Op.ZXT, dst=_reg("rcx", 32), args=(t1,))]
             + _cmp(A + 12, _reg("rax", 32), _reg("rcx", 32))
             + [_br("lt", then_ea=T, else_ea=F, flags=("SF", "OF"))])
    func = _branchy(insns, A, T, F)
    assert is_reachable(func, T) is False
    assert is_reachable(func, F) is True


def test_shift_counts_are_masked_like_x86():
    assert shl(k(1, 8), k(9, 8)) == k(0, 8)          # 9 & 31 = 9: all shifted out
    assert shr(k(0x80, 16), k(17, 16)) == k(0, 16)
    assert sar(k(0x80, 8), k(9, 8)) == k(0xFF, 8)
    assert shl(k(1, 32), k(33, 32)) == k(2, 32)      # 33 & 31 = 1
    assert shl(k(1, 64), k(65, 64)) == k(2, 64)      # 65 & 63 = 1


def test_one_operand_mul_high_half_is_fresh():
    # mul rcx  ->  rax = low(rax * rcx), rdx = high(...) ; imul rbx, rax, 5
    A = 0x1000
    rax, rdx, rcx, rbx = _reg("rax"), _reg("rdx"), _reg("rcx"), _reg("rbx")
    insns = [IRInsn(A, Op.MUL, dst=rax, args=(rax, rcx)),
             IRInsn(A, Op.MUL, dst=rdx, args=(rax, rcx)),
             IRInsn(A + 3, Op.IMUL, dst=rbx, args=(rax, _imm(5))),
             IRInsn(A + 7, Op.IMUL, dst=rdx, args=(rax, _imm(5))),
             _ret(A + 11)]
    func = _fn([(A, insns, [])], A)
    st = symexec_path(func, [A], init=_with_regs(func, rax=2, rcx=3))
    assert st.regs["rax"] == k(6)
    assert st.regs["rbx"] == k(30)                   # 3-operand imul: low half
    assert st.regs["rdx"] == k(30)                   # imul rdx, rax, 5 likewise
    st = step(_with_regs(func, rax=2, rcx=3), insns[1])
    assert st.regs["rdx"].kind is Kind.SYM           # high half: not rax * rcx


# ===========================================================================
# T09-P4 fix 6: fresh-symbol names come from the state, not the module
# ===========================================================================
def test_havoc_names_match_across_two_runs_in_one_process():
    # call ; rdtsc (UNDEF) ; mov rbx, rax ; ret
    A = 0x1000
    straight = _fn([(A, [IRInsn(A, Op.CALL, args=(_imm(0x5000),)),
                         IRInsn(A + 5, Op.UNDEF, text="rdtsc"),
                         IRInsn(A + 7, Op.ASSIGN, dst=_reg("rbx"), args=(_reg("rax"),)),
                         _ret(A + 10)], [])], A)
    st1 = symexec_path(straight, [A])
    st2 = symexec_path(straight, [A])
    assert st1.regs["rax"].kind is Kind.SYM
    assert st1.regs["rax"] == st2.regs["rax"]
    assert st1.regs == st2.regs and st1.flags == st2.flags
    assert st1.havoc_counter == st2.havoc_counter > 0
    func, (A, B, T, E) = _call_func("rcx")
    assert (analyze_reachability(func, T).conditions
            == analyze_reachability(func, T).conditions)
    jb, (_, Tb, _) = _cmp_dec_branch("b")
    assert (analyze_reachability(jb, Tb).conditions
            == analyze_reachability(jb, Tb).conditions)
    assert initial_state(func).havoc_counter == 0


def test_symexec_path_does_not_mutate_init():
    func, (A, B, T, E) = _call_func("rcx")
    init = initial_state(func)
    symexec_path(func, [A, B, T], init=init)
    assert init.havoc_counter == 0 and init.path_cond == []
    assert init.regs["rcx"] == sym("arg0")


# ===========================================================================
# T09-P4: the same defects through the real lifter (skips without capstone)
# ===========================================================================
def _lift(hexs, base=0x1000):
    pytest.importorskip("capstone")
    from aletheia.disasm import build_cfg, disassemble_linear
    from aletheia.ir import lift_function
    ins = disassemble_linear(bytes.fromhex(hexs), base)
    return lift_function(base, build_cfg(ins), {i.address: i for i in ins})


def test_lifted_cmp_dec_jz_and_jb():
    # 1000: cmp eax, 5 ; 1003: dec ecx ; 1005: jz/jb 1008 ; 1007: ret ; 1008: ret
    jz = _lift("83f805" "ffc9" "7401" "c3" "c3")
    r = analyze_reachability(jz, 0x1008, init=_with_regs(jz, rax=3))
    assert r.reachable is True and r.path == [0x1000, 0x1008]
    (cond,) = r.conditions
    assert _syms(cond) == {"arg0"} and _value(cond, arg0=1) == k(1, 1)
    jb = _lift("83f805" "ffc9" "7201" "c3" "c3")
    for target in (0x1007, 0x1008):
        r = analyze_reachability(jb, target, init=_with_regs(jb, rax=10))
        (cond,) = r.conditions
        assert r.reachable is True and cond.kind is Kind.SYM and cond.width == 1


def test_lifted_bt_jc_and_movsx():
    # bt eax, 3 ; jc +1 ; ret ; ret
    bt = _lift("0fbae003" "7201" "c3" "c3")
    assert is_reachable(bt, 0x1007) is True
    # mov cl, 0x80 ; movsx eax, cl ; ret
    mv = _lift("b180" "0fbec1" "c3")
    st = symexec_path(mv, [0x1000])
    assert st.regs["rax"] == k(0xFFFFFF80, 32)


def test_lifted_call_havocs_rcx_but_keeps_rbx():
    # 1000: cmp rcx, 5 ; 1004: jne 1012 ; 1006: call 2000 ; 100b: cmp rcx, 6
    # 100f: jne 1012 ; 1011: ret (T) ; 1012: ret (E)
    rcx = _lift("4883f905" "750c" "e8f50f0000" "4883f906" "7501" "c3" "c3")
    r = analyze_reachability(rcx, 0x1011)
    assert r.reachable is True and r.path == [0x1000, 0x1006, 0x1011]
    rbx = _lift("4883fb05" "750c" "e8f50f0000" "4883fb06" "7501" "c3" "c3")
    r = analyze_reachability(rbx, 0x1011)
    assert r.reachable is False and r.complete is True


# ===========================================================================
# STEP2-FIX-C: the one-operand 8-bit mul / imul write all of ax
# ===========================================================================
def _byte_mul(op):
    # mul / imul cl, as lifted: MUL dst=al, args=(al, cl) plus CF/OF
    A = 0x1000
    al, cl = _reg("rax", 8), _reg("rcx", 8)
    insns = ([IRInsn(A, op, dst=al, args=(al, cl))]
             + _setflags(A, ("CF", "OF"), (al, cl)) + [_ret(A + 2)])
    return _fn([(A, insns, [])], A)


def test_one_operand_byte_mul_writes_the_whole_ax():
    func = _byte_mul(Op.MUL)
    st = symexec_path(func, [0x1000], init=_with_regs(func, rax=0x10, rcx=0x10))
    assert st.regs["rax"] == k(0x100)                # ax = 0x10 * 0x10
    st = symexec_path(func, [0x1000],
                      init=_with_regs(func, rax=0xAAAA_0000_0000_00FF, rcx=0xFF))
    assert st.regs["rax"] == k(0xAAAA_0000_0000_FE01)  # bits 16..63 are kept
    # symbolic operands: the product is unsigned for mul, signed for imul
    mul_ax = symexec._reg_term(symexec_path(func, [0x1000]), "rax", 16)
    imul_ax = symexec._reg_term(symexec_path(_byte_mul(Op.IMUL), [0x1000]), "rax", 16)
    for al, cl, unsigned, signed in ((0xFE, 3, 0x02FA, 0xFFFA),
                                     (0x80, 0x80, 0x4000, 0x4000),
                                     (0x7F, 0x80, 0x3F80, 0xC080),
                                     (0xFF, 0xFF, 0xFE01, 0x0001)):
        assert _value(mul_ax, rax0=al, arg0=cl) == k(unsigned, 16)
        assert _value(imul_ax, rax0=al, arg0=cl) == k(signed, 16)


def test_lifted_byte_mul_and_imul_compare_against_ax():
    # 1000: mov eax, X ; 1005: mov cl, Y ; 1007: mul/imul cl ; 1009: cmp ax, Z
    # 100d: je 1010 ; 100f: ret (F) ; 1010: ret (T)
    for hexs in ("b810000000" "b110" "f6e1" "663d0001" "7401" "c3" "c3",   # 0x10*0x10
                 "b8fe000000" "b103" "f6e9" "663dfaff" "7401" "c3" "c3"):  # -2*3
        func = _lift(hexs)
        r = analyze_reachability(func, 0x1010)
        assert r.reachable is True and r.path == [0x1000, 0x1010]
        r = analyze_reachability(func, 0x100F)       # ax is exactly Z
        assert r.reachable is False and r.complete is True


# ===========================================================================
# STEP2-FIX-C: the 8-bit div / idiv change all of ax
# ===========================================================================
def _byte_div(op):
    # A: (eax from init) ; mov cl, 2 ; div cl ; cmp al, 3 ; jne E else B
    # B: cmp ax, 0x103 ; je T else F           (7 / 2: al = 3, ah = 1)
    A, B, T, F, E = 0x1000, 0x1100, 0x1200, 0x1300, 0x1400
    al, cl, dl = _reg("rax", 8), _reg("rcx", 8), _reg("rdx", 8)
    args = (dl, al, cl)
    a_insns = ([IRInsn(A + 5, Op.ASSIGN, dst=cl, args=(_imm(2, 8),)),
                IRInsn(A + 7, op, dst=al, args=args),
                IRInsn(A + 7, op, dst=dl, args=args)]
               + _cmp(A + 9, al, _imm(3, 8)) + [_br("ne", then_ea=E, else_ea=B)])
    return _fn([
        (A, a_insns, [E, B]),
        (B, _cmp(B, _reg("rax", 16), _imm(0x103, 16)) + [_br("eq", then_ea=T, else_ea=F)],
         [T, F]),
        (T, [_ret(T)], []), (F, [_ret(F)], []), (E, [_ret(E)], []),
    ], A), (A, B, T, F, E)


def test_byte_div_makes_the_whole_ax_fresh():
    for op in (Op.DIV, Op.IDIV):
        func, (A, B, T, F, E) = _byte_div(op)
        init = _with_regs(func, rax=0x1234_0007)
        r = analyze_reachability(func, T, init=init)
        assert r.reachable is True and r.path == [A, B, T], op
        # ax is one fresh 16-bit value; bits 16..63 of rax are kept
        st = symexec_path(func, [A], init=init)
        ax = symexec._reg_term(st, "rax", 16)
        assert ax.kind is Kind.SYM and ax.width == 16
        assert _value(st.regs["rax"], **{ax.name: 0x103}) == k(0x1234_0103)


def test_lifted_byte_div_then_compare_ax():
    # 1000: mov eax, 7 ; 1005: mov cl, 2 ; 1007: div cl ; 1009: cmp al, 3
    # 100b: jne 1015 ; 100d: cmp ax, 0x103 ; 1011: je 1014 ; 1013/1014/1015: ret
    func = _lift("b807000000" "b102" "f6f1" "3c03" "7508" "663d0301" "7401"
                 "c3" "c3" "c3")
    r = analyze_reachability(func, 0x1014)
    assert r.reachable is True and r.path == [0x1000, 0x100D, 0x1014]


# ===========================================================================
# STEP2-FIX-C: an unresolved indirect jump makes "unreachable" unknown
# ===========================================================================
def _jump_func(j_insns, j_succs):
    # A: cmp ecx, ecx ; jne T else J      (ZF = 1, so T is only reachable via J)
    # J: <j_insns>    R, T: ret
    A, J, R, T = 0x1000, 0x1100, 0x1200, 0x1300
    ecx = _reg("rcx", 32)
    func = _fn([
        (A, _cmp(A, ecx, ecx) + [_br("ne", then_ea=T, else_ea=J)], [T, J]),
        (J, j_insns, j_succs),
        (R, [_ret(R)], []), (T, [_ret(T)], []),
    ], A)
    return func, (A, J, R, T)


def test_unresolved_indirect_jump_makes_an_unreachable_answer_unknown():
    J = 0x1100
    for target in (_reg("rax"), _mem(base="rax", index="rcx", scale=8)):
        func, (A, J, R, T) = _jump_func([IRInsn(J, Op.JMP, args=(target,))], [])
        r = analyze_reachability(func, T, init=_with_regs(func, rax=T))
        assert r.reachable is True and r.complete is False and r.path is None
        assert r.stopped_by == "indirect_jump" and f"{J:#x}" in r.note
        assert is_reachable(func, T) is True
        # a target that is not a block start is unknown here too
        r = analyze_reachability(func, 0x1301)
        assert r.reachable is True and r.stopped_by == "indirect_jump"
    # a feasible path still wins over the unknown
    r = analyze_reachability(func, J)
    assert r.reachable is True and r.complete is True and r.path == [A, J]


def test_prefixed_indirect_jump_left_as_undef_is_unresolved():
    J, R = 0x1100, 0x1200
    # the CFG builder gives `notrack jmp rax` a fall-through edge it does not have
    func, (A, J, R, T) = _jump_func([IRInsn(J, Op.UNDEF, text="notrack jmp rax")], [R])
    r = analyze_reachability(func, T)
    assert r.reachable is True and r.complete is False
    assert r.stopped_by == "indirect_jump"
    # a prefixed *direct* jump is resolved by its CFG edge
    func, (A, J, R, T) = _jump_func([IRInsn(J, Op.UNDEF, text="bnd jmp 0x1200")], [R])
    r = analyze_reachability(func, T)
    assert r.reachable is False and r.complete is True


def test_indirect_jumps_the_cfg_resolves_or_never_reaches_keep_the_answer():
    J, R = 0x1100, 0x1200
    # resolved: the jump's block lists its successors
    func, (A, J, R, T) = _jump_func([IRInsn(J, Op.JMP, args=(_reg("rax"),))], [R])
    r = analyze_reachability(func, T)
    assert r.reachable is False and r.complete is True and r.stopped_by is None
    # unresolved, but in a block the CFG does not reach from the entry
    func, (A, J, R, T) = _jump_func([IRInsn(J, Op.JMP, args=(_imm(R),))], [R])
    func.blocks[0x9000] = IRBlock(start=0x9000, succs=[],
                                  insns=[IRInsn(0x9000, Op.JMP, args=(_reg("rax"),))])
    r = analyze_reachability(func, T)
    assert r.reachable is False and r.complete is True and r.stopped_by is None


def test_target_that_is_not_a_block_start_is_reported_unreachable_with_a_note():
    func, (A, B, C, D) = _diamond_on_arg0(1)
    r = analyze_reachability(func, A + 1)
    assert r.reachable is False and r.complete is True
    assert "not a block start" in r.note
    # a real block refuted by its constraints keeps the default note
    func, (A, J, R, T) = _jump_func([IRInsn(0x1100, Op.JMP, args=(_imm(0x1200),))],
                                    [0x1200])
    r = analyze_reachability(func, T)
    assert r.reachable is False and "not a block start" not in r.note


def test_lifted_indirect_jump_is_unresolved():
    # 1000: cmp ecx, ecx ; 1002: jne 1006 ; 1004: jmp rax ; 1006: ret ; 1007: ret
    func = _lift("39c9" "7502" "ffe0" "c3" "c3")
    r = analyze_reachability(func, 0x1006, init=_with_regs(func, rax=0x1006))
    assert r.reachable is True and r.complete is False
    assert r.stopped_by == "indirect_jump" and "0x1004" in r.note


def test_docstring_names_every_unreachable_assumption():
    # the soundness claim is only as good as the list it rests on
    doc = " ".join(symexec.__doc__.split())
    for phrase in (
        "**The IR is faithful.**", "self-modifying code",
        "``ah`` / ``bh`` / ``ch`` / ``dh`` are folded",
        "address-size prefix (``0x67``)", "``loop`` / ``loope`` / ``loopne``",
        "``push rsp`` stores", "``pop rsp`` adds", "``pop [rsp+d]``",
        "``fs`` or ``gs``", "one-operand 8-bit ``mul``",
        "**Calls follow the Windows x64 ABI** and return to the instruction",
        "**Memory cells.**",
        "**The CFG is complete.**", "``ret`` returns to the caller",
        "leaves the function never comes back", "exception, interrupt, or signal",
        "``stopped_by=\"indirect_jump\"``", "must be a block start",
    ):
        assert phrase in doc, phrase


# ===========================================================================
# STEP2-FIX-C: terms that reuse a subterm cost linear, not exponential, time
# ===========================================================================
def test_terms_are_hash_consed():
    a, b = sym("a"), sym("b")
    assert k(5) is k(5) and sym("a") is a
    assert add(a, b) is add(b, a)
    t = add(add(a, b), add(a, b))
    assert t.args[0] is t.args[1]
    assert copy.copy(t) is t and copy.deepcopy(t) is t
    assert pickle.loads(pickle.dumps(t)) is t
    assert simplify(xor(t, add(add(b, a), add(b, a)))) is k(0)
    assert Term(Kind.CONST, imm=5) is k(5) and Term(1, imm=5) is k(5)
    assert k(5).kind is Kind.CONST


_CHAIN_SCRIPT = r'''
import json, sys, time
sys.path.insert(0, sys.argv[1])
from aletheia.ir import IRBlock, IRFunction, IRInsn, Op, Value, VTag
from aletheia import symexec as S

n = int(sys.argv[2])
rcx = Value(VTag.REG, name="rcx", size=64)
rax = Value(VTag.REG, name="rax", size=64)


def imm(v):
    return Value(VTag.IMM, imm=v, size=64)


def cell(disp):
    return Value(VTag.MEM, size=64, base=rcx, disp=disp)


def cmp_br(ea, a, b, token, then_ea, else_ea):
    cond = Value(VTag.TEMP, name="cc_" + token, size=8)
    return [IRInsn(ea, Op.CMP, args=(a, b)),
            IRInsn(ea, Op.BR, args=(cond, Value(VTag.FLAG, name="ZF")),
                   then_ea=then_ea, else_ea=else_ea)]


A, B, C, T, E1, E2 = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000


def build(x):
    # A: cmp rcx, 3 ; je B            (binds arg0 = 3)
    # B: n x add rcx, rcx ; mov [rcx], 7 ; mov [rcx+8], 9 ; mov rax, [rcx]
    #    cmp rax, 7 ; jne E1 else C   (the cached cell decides: E1 is refuted)
    # C: cmp rcx, x ; je T            (rcx = 3 << n, folded through the chain)
    body = [IRInsn(B + i, Op.ADD, dst=rcx, args=(rcx, rcx)) for i in range(n)]
    body += [IRInsn(B + n, Op.STORE, dst=cell(0), args=(imm(7),)),
             IRInsn(B + n + 1, Op.STORE, dst=cell(8), args=(imm(9),)),
             IRInsn(B + n + 2, Op.LOAD, dst=rax, args=(cell(0),))]
    body += cmp_br(B + n + 3, rax, imm(7), "ne", E1, C)
    blocks = {
        A: IRBlock(A, cmp_br(A, rcx, imm(3), "eq", B, E2), [B, E2]),
        B: IRBlock(B, body, [E1, C]),
        C: IRBlock(C, cmp_br(C, rcx, imm(x), "eq", T, E2), [T, E2]),
        T: IRBlock(T, [IRInsn(T, Op.RET)], []),
        E1: IRBlock(E1, [IRInsn(E1, Op.RET)], []),
        E2: IRBlock(E2, [IRInsn(E2, Op.RET)], []),
    }
    return IRFunction(start=A, blocks=blocks, entry=A)


want = (3 << n) & ((1 << 64) - 1)
start = time.perf_counter()
out = {}
r = S.analyze_reachability(build(want), T)
out["right"] = [r.reachable, r.complete, r.path]
r = S.analyze_reachability(build(want), E1)
out["reload"] = [r.reachable, r.complete]
r = S.analyze_reachability(build(want ^ 1), T)
out["wrong"] = [r.reachable, r.complete]
out["seconds"] = time.perf_counter() - start
print(json.dumps(out))
'''


def test_deep_shared_subterm_chain_finishes_quickly():
    # 62 x `add rcx, rcx`: the expanded tree has 2**62 leaves.  An engine that
    # walks terms as trees (ordering key, hash / eq of memory keys, simplify,
    # substitution) never finishes, so this runs in a child process that is
    # killed at the timeout instead of hanging the session.
    n = 62
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _CHAIN_SCRIPT, str(ROOT), str(n)],
            capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        pytest.fail("a 62-deep shared-subterm chain did not finish in 120 s")
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["right"] == [True, True, [0x1000, 0x2000, 0x3000, 0x4000]]
    assert out["reload"] == [False, True]        # memory key found through the DAG
    assert out["wrong"] == [False, True]         # 3 << 62 folded exactly
    assert out["seconds"] < 10, out["seconds"]


# ===========================================================================
# STEP3-FIX-B: the commutative ordering key has a fixed size, so operands that
# are two different deep terms sharing structure compare in constant time
# ===========================================================================
def _fib_terms(n):
    """``add rax, rcx ; add rcx, rax`` repeated ``n`` times, with the term API:
    each step adds two different terms that share almost all their nodes."""
    a, b = sym("rax0"), sym("arg0")
    for _ in range(n):
        a = add(a, b)
        b = add(b, a)
    return a, b


def test_ordering_keys_have_a_fixed_size():
    a, b = _fib_terms(40)
    leaf = symexec._key(sym("x"))
    for t in (a, b, add(a, b), mul(a, b), ite(eq(a, b), a, b)):
        key = symexec._key(t)
        assert len(key) == len(leaf)
        assert not any(isinstance(part, tuple) for part in key), key
    # commutative operands still canonicalise, at any depth
    assert add(a, b) is add(b, a)
    assert eq(a, b) is eq(b, a)
    assert simplify(sub(add(a, b), add(b, a))) is k(0)
    # constants still sort before symbols, and symbols before operators
    x = sym("x")
    assert add(x, k(1)).args == (k(1), x)
    assert add(add(x, x), x).args[0] is x
    assert add(sym("y"), x).args == (x, sym("y"))


_FIB_SCRIPT = r'''
import json, sys, time
sys.path.insert(0, sys.argv[1])
from aletheia.ir import IRBlock, IRFunction, IRInsn, Op, Value, VTag
from aletheia import symexec as S

n = int(sys.argv[2])
M = (1 << 64) - 1
rax = Value(VTag.REG, name="rax", size=64)
rcx = Value(VTag.REG, name="rcx", size=64)


def imm(v):
    return Value(VTag.IMM, imm=v, size=64)


def cmp_br(ea, a, b, then_ea, else_ea):
    cond = Value(VTag.TEMP, name="cc_eq", size=8)
    return [IRInsn(ea, Op.CMP, args=(a, b)),
            IRInsn(ea, Op.BR, args=(cond, Value(VTag.FLAG, name="ZF")),
                   then_ea=then_ea, else_ea=else_ea)]


def chain(ea, count):
    body = []
    for i in range(count):
        body.append(IRInsn(ea + 2 * i, Op.ADD, dst=rax, args=(rax, rcx)))
        body.append(IRInsn(ea + 2 * i + 1, Op.ADD, dst=rcx, args=(rcx, rax)))
    return body


def fib(count):
    a, b = 1, 2
    for _ in range(count):
        a = (a + b) & M
        b = (b + a) & M
    return a, b


def evaluate(term, env):
    """The term's value, by an iterative walk that visits each node once."""
    values = {}
    stack = [term]
    while stack:
        t = stack[-1]
        if id(t) in values:
            stack.pop()
            continue
        pending = [a for a in t.args if id(a) not in values]
        if pending:
            stack.extend(pending)
            continue
        stack.pop()
        if t.kind is S.Kind.CONST:
            v = t.imm
        elif t.kind is S.Kind.SYM:
            v = env[t.name]
        elif t.op == "add":
            v = values[id(t.args[0])] + values[id(t.args[1])]
        else:
            raise ValueError("unexpected node " + t.op)
        values[id(t)] = v & ((1 << t.width) - 1)
    return values[id(term)], len(values)


out = {}
# 1. The reviewer's block alone: 2n additions whose two operands differ.
A = 0x1000
body = chain(A, n) + [IRInsn(A + 2 * n, Op.RET)]
func = IRFunction(start=A, blocks={A: IRBlock(A, body, [])}, entry=A)
start = time.perf_counter()
state = S.symexec_path(func, [A])
out["seconds"] = time.perf_counter() - start
env = {"rax0": 1, "arg0": 2}
got_a, nodes_a = evaluate(state.regs["rax"], env)
got_b, nodes_b = evaluate(state.regs["rcx"], env)
out["values"] = [got_a, got_b] == list(fib(n))
out["nodes"] = [nodes_a, nodes_b]

# 2. A full query over a shorter chain: bind rax = 1 and rcx = 2, then the
#    constant the chain folds to is reachable and its neighbour is refuted.
m = int(sys.argv[3])
B, C, T, E = 0x2000, 0x3000, 0x4000, 0x5000


def query(target_value):
    blocks = {
        A: IRBlock(A, cmp_br(A, rax, imm(1), B, E), [B, E]),
        B: IRBlock(B, cmp_br(B, rcx, imm(2), C, E), [C, E]),
        C: IRBlock(C, chain(C, m) + cmp_br(C + 2 * m, rax, imm(target_value), T, E),
                   [T, E]),
        T: IRBlock(T, [IRInsn(T, Op.RET)], []),
        E: IRBlock(E, [IRInsn(E, Op.RET)], []),
    }
    r = S.analyze_reachability(IRFunction(start=A, blocks=blocks, entry=A), T)
    return [r.reachable, r.complete, r.path]


want = fib(m)[0]
start = time.perf_counter()
out["right"] = query(want)
out["wrong"] = query(want ^ 1)[:2]
out["query_seconds"] = time.perf_counter() - start
print(json.dumps(out))
'''


def test_fibonacci_shaped_chain_costs_linear_time():
    # `add rax, rcx ; add rcx, rax` repeated: each addition's operands are two
    # different terms that share all but one node.  An ordering key that holds
    # the children's keys compares them node by node (O(depth) per compare,
    # cubic per block, or a RecursionError in the comparison), so this runs in
    # a child process killed at the timeout.
    n, m = 1500, 120
    try:
        proc = subprocess.run(
            [sys.executable, "-B", "-I", "-c", _FIB_SCRIPT, str(ROOT), str(n),
             str(m)],
            capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        pytest.fail(f"a {n}-step Fibonacci-shaped chain did not finish in 120 s")
    assert proc.returncode == 0, proc.stderr[-2000:]
    out = json.loads(proc.stdout)
    assert out["values"] is True                  # the DAG holds the right sums
    # hash-consing: one node per addition plus the two inputs
    assert out["nodes"] == [2 * n + 1, 2 * n + 2]
    assert out["seconds"] < 10, out["seconds"]
    assert out["right"] == [True, True, [0x1000, 0x2000, 0x3000, 0x4000]]
    assert out["wrong"] == [False, True]          # folded exactly through the DAG
    assert out["query_seconds"] < 10, out["query_seconds"]
