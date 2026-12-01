//! The native oracle of the ordinary-code corpus (corpus WP6; ordinary-code
//! corpus design sections 4.2 to 4.5; Codex review, bus #394 and #481;
//! frozen README "Codex's pre-freeze conditions").
//!
//! The oracle runs the frozen `ordinary-v1` DLLs, and only them (each
//! DLL's SHA-256 checked against `test-corpus/frozen/ordinary-v1.json`
//! before it is loaded), on their frozen input plans, and writes one
//! [`record::OracleRecord`] per variant (format `aletheia.oracle` v2,
//! schema `test-corpus/schemas/oracle.schema.json`). The scorer (WP8) runs
//! the recompiled C of the same variant through [`runner::run_candidate`]
//! and compares the two records with [`compare::compare_frozen`], given
//! the accepted freeze record: scoring must use it, and it is the only
//! public comparison. It first requires both records to be this record
//! format and version and to come from the accepted freeze, plan,
//! selection, harness, and `VCRUNTIME140.dll`
//! ([`compare::input_mismatch`]). A
//! candidate that provides only some identities is compared with a native
//! run over the same selection ([`runner::run_native_selected`]), so state
//! evolves through the same case sequence on both sides; against a record
//! of another sequence, every case the state drift may reach is
//! `unavailable{partial_state}`.
//!
//! - [`runner`]: the Tier A known-source runner. It checks the freeze
//!   record, the plan, the truth, and the DLL, opens every DLL it hands the
//!   child without write or delete sharing, and runs one `python -I` child
//!   per variant ([`runner::CHILD_SOURCE`], `tools/corpus_oracle/
//!   oracle_child.py`) in a job object ([`job`]: memory, process-count, and
//!   CPU-time limits, kill on close; no network by construction).
//! - The child reserves a fixed-base arena from a recorded list
//!   ([`runner::ARENA_BASES`]); a candidate must get the same base index or
//!   the comparison is `oracle_unavailable{arena}`.
//! - Import instrumentation (Codex decision D2) happens only in the child's
//!   own memory, on its own hash-verified fixture: [`sites::import_disposition`]
//!   forwards the intrinsic family untouched, logs the other C runtime
//!   calls as ordered events, and substitutes the heap functions by a bump
//!   allocator whose lifecycle rules are recorded in every record
//!   ([`runner::ALLOCATOR_RULES`]). Any other import is refused.
//! - Harness callbacks have fixed C shapes per call site
//!   ([`sites::CALLBACK_SITES`]); every call is an event.
//! - MXCSR and the x87 control word are read before and after each call
//!   through the in-repo MASM probe DLL ([`probe`]).
//! - Module data is compared over the truth's declared mutable objects and
//!   pointer slots (relocation-aware: pointer fields are classified, never
//!   compared raw), plus the rest of the writable sections against the
//!   baseline, never as a whole-section hash.
//! - Stack pointers passed to imports and callbacks compare as
//!   `stack#k+d` alias relationships and by their bytes over an
//!   oracle-defined extent, never by placement.
//! - Identities without an oracle (`oracle: false`), cases the oracle cannot
//!   run, and evidence that is unavailable are recorded with a reason and
//!   counted as unvalidated, never dropped.
//!
//! Nothing here runs Aletheia's analysis or decompiler.

pub mod compare;
pub mod job;
pub mod probe;
pub mod record;
pub mod runner;
pub mod sites;

mod prepare;
