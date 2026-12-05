"""Aletheia -- defensive reverse-engineering test oracle for Windows PEs.

This package is now a **test oracle only**. The shipping engines are the Rust
``aletheia-core`` library and the Tauri workbench under ``rust/``. What remains
here is the frozen reference implementation used by:

* the decompiler golden files (``tests/goldens/decompile``), generated through
  ``ir -> dataflow -> simplify/structuring -> decompile``;
* the Rust parity harness (``rust/aletheia-core/tests/fixtures/pe_parity.py``),
  which compares ``pe`` + ``detect`` field-for-field against the Rust port.

``symexec`` is retained frozen as the semantic reference for the Rust
symbolic layer. The former dynamic layer (debugger/unpack/behavior/...),
project model, signature scanners, and export helpers were removed; the Rust
engine supersedes them.

See the top-level README for the current architecture.
"""
from __future__ import annotations

__version__ = "0.2.0"

# --- static triage ---------------------------------------------------------
from aletheia.pe import parse as parse_pe, PEInfo, Section, shannon_entropy
from aletheia.detect import analyze as detect_packer, Verdict

# --- static core: disasm -> IR -> data-flow -> structure -> decompile ------
from aletheia.disasm import (
    disassemble_linear, disassemble_recursive, build_cfg, compute_xrefs,
    disasm_pe, Instruction, BasicBlock, DisasmResult,
)
from aletheia.ir import (
    IRFunction, IRBlock, IRInsn, Value, VTag, Op,
    lift_instruction, lift_block, lift_function,
)
from aletheia.dataflow import (
    build_ssa, constant_fold, dead_code_eliminate, memory_ssa,
    dominators, dominance_frontiers,
    is_phi, ssa_base_name, ssa_version,
    PHI_OP_CODE, MEM_SSA_OP_CODE,
)
from aletheia.simplify import (
    simplify, opaque_predicate_pass, flattening_pass, mba_pass,
    SimplifyResult,
)
from aletheia.symexec import (
    initial_state, symexec_path, is_reachable, path_condition,
    analyze_reachability, enumerate_paths,
    SymState, Term, Kind, Reachability,
)
from aletheia.structuring import (
    structure, StructuredFunction, SNode, NodeKind,
    natural_loops, is_loop_header, immediate_post_dominators, post_order,
)
from aletheia.decompile import (
    decompile_function, decompile_function_stream,
    emit, emit_stream, recover_types, recover_signature,
    DecompiledFunction, TypeGuess, FunctionSignature, Argument,
)

import types as _types

# Public API: everything we explicitly re-exported above, excluding submodules
# that `from aletheia.x import ...` binds as attributes and the `annotations`
# future flag.
__all__ = sorted(
    name for name, val in globals().items()
    if not name.startswith("_")
    and name != "annotations"
    and not isinstance(val, _types.ModuleType)
)
del _types
