//! Discover and summarize local Win64 calls.
//!
//! Narrow results use separate callee and caller evidence, following the
//! distinction in Ghidra 12.2 coreaction.cc between ActionReturnRecovery
//! and ActionActiveReturn.

use super::{
    CallFunction, CallResultWidth, Callee, MappedCopy, call_input, leaf,
    narrow_integer_result_defined, observed_result, recover, recursive, scalar_read, stack,
    summary,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{Analysis, ProvedCall, StackState};
use crate::ir::liveness;
use crate::ir::{Address, Function, Operation, Target, Width};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
pub(crate) struct LocalFunction {
    pub rva: u32,
    pub function: Function,
    pub frame: Analysis,
    pub stack_states: Vec<StackState>,
    pub image: ImageCallFacts,
}

#[derive(Clone, Default)]
pub(crate) struct ImageCallFacts {
    pub accesses: BTreeMap<u64, (Address, Width)>,
    pub arguments: BTreeMap<(u64, usize), ImageArgument>,
    pub code_is_read_only: bool,
    pub fill_thunks: BTreeSet<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct ImageArgument {
    pub readable: u32,
    pub writable: u32,
}

pub(super) type Sites = BTreeMap<u64, Vec<(usize, u64)>>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThunkEffect {
    Rotate(Width),
    ReadOnlyIatCopy,
}

pub(crate) struct SummaryOptions<'a, F> {
    pub limited: bool,
    pub reduce_callee: F,
    /// Recovers a callee's frame again with proved calls (`CalleeRerun`).
    pub rerun_callee: Option<&'a CalleeRerun<'a>>,
}

/// Recovers a callee's frame again, treating the given call sites as proved
/// calls (with its import contracts), and returns its stack states.
pub(crate) type CalleeRerun<'a> = dyn Fn(&LocalFunction, &BTreeMap<u64, ProvedCall>) -> Result<(Analysis, Vec<StackState>), Cancelled>
    + 'a;

#[derive(Default)]
pub(crate) struct Graph {
    pub sites: Sites,
    pub functions: BTreeMap<u64, LocalFunction>,
    /// Callees whose first frame pass, which treats every local call as
    /// unproved, is partial. `summarize_functions` recovers their frames
    /// again once their callees are summarized and keeps those that become
    /// complete; the other graph passes see only `functions`.
    pub partial: BTreeMap<u64, LocalFunction>,
    pub linear_procedures: BTreeSet<u64>,
    pub copy_targets: BTreeSet<u64>,
    pub mapped_copies: BTreeMap<u64, BTreeMap<usize, MappedCopy>>,
    pub imported_thunks: BTreeMap<u64, ThunkEffect>,
}

pub(super) struct FunctionSummaries {
    pub(super) callees: BTreeMap<u64, Callee>,
    pub(super) original_sites: BTreeMap<u64, Vec<super::CallSite>>,
    refused_recursion: bool,
    /// The frames and stack states of partial callees whose second pass is
    /// complete (`Graph::promote_partial`).
    promoted: BTreeMap<u64, (Analysis, Vec<StackState>)>,
}

/// Recovers the root's frame again, treating the given call sites as calls
/// to proved closed direct local callees, and returns its stack states.
pub(crate) type FrameRerun<'a> =
    dyn FnMut(&BTreeMap<u64, ProvedCall>) -> Result<(Analysis, Vec<StackState>), Cancelled> + 'a;

impl Graph {
    /// Moves the partial callees whose own second frame pass is complete
    /// into `functions`, with that pass's frame and stack states, so passes
    /// that see only `functions` (`stack_confined`) include them. This
    /// summarizes a copy of the graph; `summarize` repeats the work.
    pub(crate) fn promote_partial<E: From<Cancelled>>(
        &mut self,
        options: SummaryOptions<'_, impl Fn(&LocalFunction) -> Result<Option<LocalFunction>, E>>,
        cancel: Cancellation<'_>,
    ) -> Result<(), E> {
        if self.partial.is_empty() || options.rerun_callee.is_none() {
            return Ok(());
        }
        let mut copy = Graph {
            sites: self.sites.clone(),
            functions: self.functions.clone(),
            partial: self.partial.clone(),
            linear_procedures: self.linear_procedures.clone(),
            copy_targets: self.copy_targets.clone(),
            mapped_copies: self.mapped_copies.clone(),
            imported_thunks: self.imported_thunks.clone(),
        };
        let groups = groups(&copy.sites, cancel)?;
        let summaries = copy.summarize_functions(groups, options, cancel)?;
        for (va, (frame, stack_states)) in summaries.promoted {
            if let Some(mut function) = self.partial.remove(&va) {
                function.frame = frame;
                function.stack_states = stack_states;
                self.functions.insert(va, function);
            }
        }
        Ok(())
    }

    /// Recovers the frame of `va`, whose only recursion is calling itself,
    /// again with its self-calls assumed proved (`prove_self_recursion`)
    /// when its frame is partial, and stages the result in `functions` if it
    /// is complete, so `recursive::prove` can prove the function closed from
    /// it. Returns the function it replaced, which `summarize_functions`
    /// restores unless that proof succeeds.
    fn prove_self_calls(
        &mut self,
        va: u64,
        rerun: &CalleeRerun<'_>,
        callees: &BTreeMap<u64, Callee>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Staged>, Cancelled> {
        let from_partial = !self.functions.contains_key(&va);
        let Some(function) = self.functions.get(&va).or_else(|| self.partial.get(&va)) else {
            return Ok(None);
        };
        if !function.frame.partial {
            return Ok(None);
        }
        let layout = Layout::new(&function.function, cancel)?;
        let ssa = Ssa::build(&layout, cancel)?;
        let Some((second, states)) = prove_self_recursion(
            (&layout, &ssa),
            &self.sites[&va],
            callees,
            &mut |calls| rerun(function, calls),
            cancel,
        )?
        else {
            return Ok(None);
        };
        let mut function = self
            .functions
            .remove(&va)
            .or_else(|| self.partial.remove(&va))
            .expect("the function was present");
        let original = function.clone();
        adopt_second_pass(
            &mut function.frame,
            second,
            "Frame evidence proves the function's calls to itself by induction on recursion depth, with the function proved closed; the first frame pass, which treats every call as unproved, was partial.".into(),
        );
        function.stack_states = states;
        self.functions.insert(va, function);
        Ok(Some(Staged {
            original,
            from_partial,
        }))
    }

    pub(crate) fn stack_confined(
        &self,
        eligible: impl Fn(&LocalFunction) -> bool,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeSet<u64>, Cancelled> {
        let mut pending: BTreeMap<_, _> = self
            .functions
            .iter()
            .filter_map(|(&va, callee)| eligible(callee).then_some((va, callee)))
            .collect();
        let mut proved = BTreeSet::new();
        loop {
            let previous = proved.len();
            let mut done = Vec::new();
            for (&va, callee) in &pending {
                cancel.check()?;
                if self
                    .sites
                    .get(&va)
                    .is_some_and(|sites| sites.iter().all(|&(_, target)| proved.contains(&target)))
                {
                    if leaf::proves_stack_confinement(callee, &proved, cancel)? {
                        proved.insert(va);
                    }
                    done.push(va);
                }
            }
            for va in done {
                pending.remove(&va);
            }
            // Recursive components and calls with missing targets cannot
            // be established by this bottom-up proof.
            if proved.len() == previous {
                return Ok(proved);
            }
        }
    }

    /// The root's call evidence. When the first frame pass, which treats every
    /// call as unproved, leaves the root partial and some of its direct local
    /// callees are proved closed and read-only, `rerun` recovers the frame
    /// again with those facts. A complete second pass replaces the frame and
    /// its stack states (the returned states); its warnings keep the raw
    /// first-pass diagnostics.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn summarize<E: From<Cancelled>>(
        mut self,
        root: &Function,
        mut frame: Analysis,
        stack_states: &[StackState],
        root_image: ImageCallFacts,
        options: SummaryOptions<impl Fn(&LocalFunction) -> Result<Option<LocalFunction>, E>>,
        rerun: &mut FrameRerun<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<(Analysis, Option<Vec<StackState>>), E> {
        let mut second_states = None;
        let root_va = root.entry_va;
        let sites = self.sites.get(&root_va).map_or(&[][..], Vec::as_slice);
        let has_bit_copies = !frame.partial
            && root.instructions.iter().any(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::BitsToXmm { .. } | Operation::XmmToBits { .. }
                )
            });
        if sites.is_empty() && !has_bit_copies {
            return Ok((frame, None));
        }
        let layout = Layout::new(root, cancel)?;
        let ssa = Ssa::build(&layout, cancel)?;
        if has_bit_copies && !layout.overlapping {
            frame.duplicated_scalar_arguments = super::duplicate::arguments(&layout, &ssa, cancel)?;
        }
        if sites.is_empty() {
            return Ok((frame, None));
        }

        let groups = groups(&self.sites, cancel)?;
        let root_group = groups
            .iter()
            .find(|group| group.contains(&root_va) && is_recursive(group, &self.sites))
            .cloned()
            .unwrap_or_default();
        if !root_group.is_empty()
            && let Some(rva) = layout
                .index(root_va)
                .and_then(|index| root.instructions[index].source.rva)
        {
            self.functions.insert(
                root_va,
                LocalFunction {
                    rva,
                    function: root.clone(),
                    frame: frame.clone(),
                    stack_states: stack_states.to_vec(),
                    image: root_image,
                },
            );
        }

        let FunctionSummaries {
            mut callees,
            mut original_sites,
            refused_recursion,
            ..
        } = self.summarize_functions(groups, options, cancel)?;
        let sites = &self.sites[&root_va];
        if let Some(callee) = callees.remove(&root_va) {
            // A recursive root keeps the stack states of the frame its
            // summary came from: the induction's when `recursive::prove`
            // kept that frame, otherwise its own.
            frame = callee.local.frame;
            second_states = Some(callee.local.stack_states);
        } else {
            let retained: Vec<_> = sites
                .iter()
                .copied()
                .filter(|&(_, target)| !root_group.contains(&target))
                .collect();
            if frame.partial {
                let proved = proved_calls((&layout, &ssa), &retained, &callees, cancel)?;
                if !proved.is_empty() {
                    let (second, states) = rerun(&proved)?;
                    if !second.partial {
                        adopt_second_pass(
                            &mut frame,
                            second,
                            format!(
                                "Frame evidence treats {} call(s) to proved closed local callees as closed; the first frame pass, which treats every call as unproved, was partial.",
                                proved.len()
                            ),
                        );
                        second_states = Some(states);
                    }
                }
            }
            frame.call_sites = recover(
                &layout,
                &ssa,
                &retained,
                &callees,
                second_states.as_deref().unwrap_or(stack_states),
                &mut frame,
                cancel,
            )?;
        }
        if refused_recursion {
            frame
                .warnings
                .push("Local call evidence stopped at unproven recursive call edges.".into());
        }
        let mut reachable = BTreeSet::from([root_va]);
        let mut pending: Vec<_> = frame.call_sites.iter().map(|site| site.target_va).collect();
        while let Some(target) = pending.pop() {
            cancel.check()?;
            if reachable.insert(target)
                && let Some(callee) = callees.get(&target)
            {
                pending.extend(
                    original_sites
                        .get(&target)
                        .unwrap_or(&callee.local.frame.call_sites)
                        .iter()
                        .map(|site| site.target_va),
                );
            }
        }
        frame.call_functions = callees
            .into_iter()
            .filter_map(|(entry_va, callee)| {
                let call_sites = original_sites
                    .remove(&entry_va)
                    .unwrap_or(callee.local.frame.call_sites);
                (reachable.contains(&entry_va) && !call_sites.is_empty()).then_some(CallFunction {
                    entry_va,
                    entry_rva: callee.local.rva,
                    call_sites,
                })
            })
            .collect();
        Ok((frame, second_states))
    }

    pub(super) fn summarize_functions<E: From<Cancelled>>(
        &mut self,
        mut groups: Vec<Vec<u64>>,
        options: SummaryOptions<impl Fn(&LocalFunction) -> Result<Option<LocalFunction>, E>>,
        cancel: Cancellation<'_>,
    ) -> Result<FunctionSummaries, E> {
        let SummaryOptions {
            limited,
            reduce_callee,
            rerun_callee,
        } = options;
        let mut resolved = BTreeSet::new();
        let mut callees = BTreeMap::new();
        let mut original_sites = BTreeMap::new();
        let mut refused_recursion = false;
        let mut promoted = BTreeMap::new();
        while !groups.is_empty() {
            cancel.check()?;
            let next = groups
                .iter()
                .position(|group| {
                    group.iter().all(|va| {
                        self.sites[va].iter().all(|&(_, target)| {
                            group.contains(&target)
                                || !self.sites.contains_key(&target)
                                || resolved.contains(&target)
                        })
                    })
                })
                .expect("components form an acyclic graph");
            let group = groups.remove(next);
            let recursive = is_recursive(&group, &self.sites);
            let staged = if recursive
                && !limited
                && let &[va] = group.as_slice()
                && let Some(rerun) = rerun_callee
            {
                self.prove_self_calls(va, rerun, &callees, cancel)?
                    .map(|staged| (va, staged))
            } else {
                None
            };
            let proved = recursive
                && !limited
                && recursive::prove(&group, &self.sites, &self.functions, &mut callees, cancel)?;
            refused_recursion |= recursive && !proved;
            // The induction assumes each self-call is closed: it forms no
            // address from its stack pointer outside its own frame, reads
            // only private bytes it wrote, and publishes nothing. The
            // recovered frame cannot show that (`prove_self_recursion`);
            // `recursive::prove` does, through the closed-body proof of every
            // member. Without it the staged frame is not evidence.
            if let Some((va, staged)) = staged {
                if proved {
                    if staged.from_partial {
                        let function = &self.functions[&va];
                        promoted
                            .insert(va, (function.frame.clone(), function.stack_states.clone()));
                    }
                } else {
                    self.functions.remove(&va);
                    if staged.from_partial {
                        self.partial.insert(va, staged.original);
                    } else {
                        self.functions.insert(va, staged.original);
                    }
                }
            }
            for &va in &group {
                resolved.insert(va);
                let Some(mut function) = self
                    .functions
                    .remove(&va)
                    .or_else(|| self.partial.remove(&va))
                else {
                    continue;
                };
                if !proved {
                    let sites: Vec<_> = self.sites[&va]
                        .iter()
                        .copied()
                        .filter(|&(_, target)| !recursive || !group.contains(&target))
                        .collect();
                    // The callee's own second pass (frame track): with its
                    // callees' facts its frame may become complete, or its
                    // returns clean, as for the root (`summarize`).
                    if !recursive
                        && let Some(rerun) = rerun_callee
                        && (function.frame.partial || !function.frame.clean_returns)
                    {
                        let layout = Layout::new(&function.function, cancel)?;
                        let ssa = Ssa::build(&layout, cancel)?;
                        let calls = proved_calls((&layout, &ssa), &sites, &callees, cancel)?;
                        if !calls.is_empty() {
                            let (frame, states) = rerun(&function, &calls)?;
                            if !frame.partial {
                                let first = if function.frame.partial {
                                    promoted.insert(va, (frame.clone(), states.clone()));
                                    "was partial"
                                } else {
                                    "left some volatile register unclean at a return"
                                };
                                adopt_second_pass(
                                    &mut function.frame,
                                    frame,
                                    format!(
                                        "Frame evidence treats {} call(s) to proved closed local callees as closed; the first frame pass, which treats every call as unproved, {first}.",
                                        calls.len()
                                    ),
                                );
                                function.stack_states = states;
                            }
                        }
                    }
                    if function.frame.partial {
                        continue;
                    }
                    let mut callee = summarize_callee(
                        function,
                        &sites,
                        &callees,
                        &self.imported_thunks,
                        cancel,
                    )?;
                    if !recursive
                        && callee
                            .leaf_proof
                            .as_ref()
                            .is_none_or(|proof| !proof.image_memory.observed())
                        && (!callee.closed_integer_summary
                            || callee.leaf_proof.as_ref().is_some_and(|proof| {
                                proof.fixed_pointer_effects && !proof.memory.writes
                            }))
                        && self.linear_procedures.contains(&va)
                        && let Some(proof) = scalar_read::prove(&callee, &self.copy_targets)
                            .or_else(|| {
                                scalar_read::prove_image_copies(
                                    &callee,
                                    self.mapped_copies.get(&va)?,
                                )
                            })
                    {
                        callee.leaf_proof = Some(proof);
                        callee.closed_integer_summary = true;
                        callee.reads_incoming_volatile = false;
                    }
                    if !recursive
                        && !limited
                        && !callee.closed_integer_summary
                        && callee.leaf_proof.is_none()
                        && let Some(reduced) = reduce_callee(&callee.local)?
                        && let Some(retained) =
                            retained_sites(&callee.local.function, &reduced.function, &sites)
                    {
                        let retry = summarize_callee(
                            reduced,
                            &retained,
                            &callees,
                            &self.imported_thunks,
                            cancel,
                        )?;
                        if retry.closed_integer_summary || retry.leaf_proof.is_some() {
                            // Closure and ABI facts come from one function view.
                            // The report still lists calls found in the original lift.
                            original_sites.insert(va, callee.local.frame.call_sites);
                            callee = retry;
                        }
                    }
                    callees.insert(va, callee);
                }
            }
        }

        Ok(FunctionSummaries {
            callees,
            original_sites,
            refused_recursion,
            promoted,
        })
    }
}

fn retained_sites(
    original: &Function,
    reduced: &Function,
    sites: &[(usize, u64)],
) -> Option<Vec<(usize, u64)>> {
    let mut retained = Vec::new();
    for &(at, target) in sites {
        let instruction = &original.instructions[at];
        if let Ok(index) = reduced
            .instructions
            .binary_search_by_key(&instruction.source.va, |i| i.source.va)
        {
            if reduced.instructions[index] != *instruction {
                return None;
            }
            retained.push((index, target));
        }
    }
    Some(retained)
}

/// Direct calls to local callees with a closed proof and read-only incoming
/// stack slots: a closed leaf, or a closed summary composed through
/// `leaf::prove_body`, which admits only reads of incoming stack arguments
/// and writes of the callee's own home area. A callee that writes through a
/// pointer or into image data could publish a received frame address, so it
/// is admitted only with the facts for an isolated call, and the frame flow
/// treats it as proved only where the call is isolated (`State::call`).
/// Specialized proofs, which depend on the caller's constants, are excluded.
///
/// This differs on purpose from the C renderer's predicate
/// (`render/c/stack.rs return_spill_boundary`, Codex #867): a `Calls`
/// entry there may carry a proved site-specific leaf contract, while this
/// preliminary frame rerun runs before those specializations are proved and
/// conservatively omits them. Both require a direct, non-imported call.
fn proved_calls(
    (layout, ssa): (&Layout<'_>, &Ssa),
    sites: &[(usize, u64)],
    callees: &BTreeMap<u64, Callee>,
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, ProvedCall>, Cancelled> {
    let mut proved = BTreeMap::new();
    for &(index, target) in sites {
        cancel.check()?;
        let instruction = &layout.function.instructions[index];
        let direct = matches!(
            instruction.operation,
            Operation::Call {
                target: Target::Direct { va },
                ..
            } if va == target
        );
        let Some(callee) = callees.get(&target).filter(|_| direct) else {
            continue;
        };
        let fill = byte_fill((layout, ssa), index, callee, cancel)?;
        let closed = callee.closed_integer_summary || callee.leaf_proof.is_some();
        let writes = callee
            .leaf_proof
            .as_ref()
            .is_some_and(|proof| proof.memory.writes || proof.image_memory.writes);
        let proof = if closed && (!writes || callee.entry_reads.is_some()) {
            let stack_reads = callee
                .stack_inputs
                .iter()
                .map(|input| {
                    (
                        input.offset,
                        input.offset + i64::from(input.width.bits() / 8),
                    )
                })
                .reduce(|(start, end), (other_start, other_end)| {
                    (start.min(other_start), end.max(other_end))
                });
            ProvedCall {
                reads: callee.entry_reads,
                stack_reads,
                writes,
                returns: callee.local.frame.clean_return_registers,
                fill,
            }
        } else if fill.is_some() {
            ProvedCall {
                reads: Some(FILL_READS),
                stack_reads: None,
                writes: true,
                returns: liveness::RegSet::gpr(crate::ir::Gpr::Rax),
                fill,
            }
        } else {
            continue;
        };
        proved.insert(instruction.source.va, proof);
    }
    Ok(proved)
}

/// `ProvedCall::reads` of a byte fill: its destination, value and count.
const FILL_READS: liveness::RegSet = liveness::RegSet::gpr(crate::ir::Gpr::Rcx)
    .union(liveness::RegSet::gpr(crate::ir::Gpr::Rdx))
    .union(liveness::RegSet::gpr(crate::ir::Gpr::R8));

/// The byte count of a proved fill at a direct call (`ProvedCall::fill`):
/// the value and count are constants at the call, and the exact trace
/// (`leaf::prove_byte_fill`) holds for them. The trace is the proof; the
/// guard only skips callees that cannot pass it: a fill takes no stack
/// argument and returns its 64-bit destination. It is wider than the C
/// renderer's (`calls::recover`), which also wants a cursor leaf proof or the
/// verified vcruntime fill binding; an unoptimized fill that reloads its
/// pointer from a home-area spill has neither.
fn byte_fill(
    (layout, ssa): (&Layout<'_>, &Ssa),
    index: usize,
    callee: &Callee,
    cancel: Cancellation<'_>,
) -> Result<Option<u8>, Cancelled> {
    if !callee.stack_inputs.is_empty()
        || callee
            .observed_result
            .as_ref()
            .is_none_or(|result| result.width != Width::W64)
    {
        return Ok(None);
    }
    let constant = |parent| {
        super::proven_constant(
            layout,
            ssa,
            index,
            crate::ir::Register {
                parent,
                part: crate::ir::RegisterPart::Full64,
            },
        )
        .map(|(bits, _)| bits)
    };
    let (Some(value), Some(count)) = (constant(crate::ir::Gpr::Rdx), constant(crate::ir::Gpr::R8))
    else {
        return Ok(None);
    };
    Ok(leaf::prove_byte_fill(&callee.local, value, count, cancel)?.map(|fill| fill.count))
}

/// The registers each call's callee reads, by call site: from the proved
/// calls the frame was recovered with (local callees, fills, import
/// contracts), or else from the entry reads of a direct local callee.
/// `None` unless every call has them.
/// The registers live at a function's entry when every volatile GPR is live
/// at its returns and each call in `nested` uses the registers listed for it
/// and RSP, replaces the volatile GPRs, and may write the flags
/// (`summarize_callee`). `None` if the liveness budget ran out.
fn entry_reads_with(
    layout: &Layout<'_>,
    nested: &BTreeMap<u64, liveness::RegSet>,
    cancel: Cancellation<'_>,
) -> Result<Option<liveness::RegSet>, Cancelled> {
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(None);
    };
    let replaced = crate::ir::frame::VOLATILE_GPRS;
    let live = liveness::Liveness::compute_with_effects(
        layout,
        crate::ir::frame::VOLATILE_GPRS,
        |instruction| {
            let &reads = nested.get(&instruction.source.va)?;
            Some(liveness::Effects {
                uses: reads.union(liveness::RegSet::gpr(crate::ir::Gpr::Rsp)),
                defs: replaced.union(liveness::RegSet::FLAGS),
                kills: replaced,
                reads_memory: true,
                writes_memory: true,
                untracked: true,
                control: liveness::Control::Next,
            })
        },
        cancel,
    )?;
    Ok((!live.budget_exhausted()).then(|| live.live_in(entry)))
}

/// The frame of a function whose only recursive calls are direct calls to
/// itself, with those calls assumed proved, for `recursive::prove` to
/// confirm.
///
/// Each self-call is assumed to be a call that may write memory, reads at
/// most the registers `reads` and no incoming stack argument, and leaves the
/// volatile GPRs `returns` `Unrelated` (a `ProvedCall`). The frame is
/// recovered under that assumption, with the facts of the function's other
/// calls. The frame checks that it is complete, every call has facts, every
/// stack slot is private or a saved register (no incoming argument and no
/// unclassified access that may straddle into the caller's frame), nothing
/// escapes and no unproved call runs before a return, its entry reads (the
/// self-calls using `reads`) are within `reads`, and `returns` is within its
/// clean returns.
///
/// Those checks are not enough. `Unrelated` in the function's own frame
/// means "not an address in this activation's frame", but the isolation
/// rule (`State::call`) needs the callee not to hold an address in its
/// caller's frame: a callee that forms one from its own RSP, or reads one a
/// sibling activation left in an uninitialized local, returns it as
/// `Unrelated` (third frame-track review, finding 1). A closed callee does
/// neither, so the result is evidence only together with
/// `recursive::prove`'s closed-body proof of the same function
/// (`Graph::summarize_functions`). With it, a call that returned did so at
/// a finite depth; if every deeper call met the assumption, the recovered
/// frame and its facts hold for this one, so by induction every call that
/// returns meets it, and the code after a call that never returns is never
/// reached. Any such assumption is sound, so `reads` grows from none to the
/// least fixed point and `returns` shrinks from every volatile GPR to the
/// greatest: assuming fewer reads keeps more calls isolated, and an
/// untouched incoming RBP would block every isolation if it were assumed
/// read.
fn prove_self_recursion(
    (layout, ssa): (&Layout<'_>, &Ssa),
    sites: &[(usize, u64)],
    callees: &BTreeMap<u64, Callee>,
    rerun: &mut FrameRerun<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<(Analysis, Vec<StackState>)>, Cancelled> {
    const MAX_ROUNDS: usize = 8;
    let entry_va = layout.function.entry_va;
    let mut own = Vec::new();
    let mut others = Vec::new();
    for &(index, target) in sites {
        let instruction = &layout.function.instructions[index];
        if target != entry_va {
            others.push((index, target));
        } else if matches!(
            instruction.operation,
            Operation::Call {
                target: Target::Direct { va },
                ..
            } if va == entry_va
        ) {
            own.push(instruction.source.va);
        } else {
            return Ok(None);
        }
    }
    if own.is_empty() {
        return Ok(None);
    }
    let base = proved_calls((layout, ssa), &others, callees, cancel)?;
    let mut assumed = ProvedCall {
        reads: Some(liveness::RegSet::EMPTY),
        stack_reads: None,
        writes: true,
        returns: crate::ir::frame::VOLATILE_GPRS,
        fill: None,
    };
    for _ in 0..MAX_ROUNDS {
        cancel.check()?;
        let mut calls = base.clone();
        calls.extend(own.iter().map(|&va| (va, assumed)));
        let (frame, states) = rerun(&calls)?;
        if frame.partial
            || !frame.isolated_returns
            || frame.stack_slots.iter().any(|slot| {
                matches!(
                    slot.region,
                    crate::ir::frame::StackRegion::IncomingArgument { .. }
                        | crate::ir::frame::StackRegion::Unclassified
                )
            })
        {
            return Ok(None);
        }
        // The rerun adds import contracts: take every call's facts from the
        // frame's own map.
        let mut nested = BTreeMap::new();
        for instruction in &layout.function.instructions {
            if matches!(instruction.operation, Operation::Call { .. }) {
                let Some(reads) = frame
                    .proved_calls
                    .get(&instruction.source.va)
                    .and_then(|proof| proof.reads)
                else {
                    return Ok(None);
                };
                nested.insert(instruction.source.va, reads);
            }
        }
        let Some(reads) = entry_reads_with(layout, &nested, cancel)? else {
            return Ok(None);
        };
        let assumed_reads = assumed.reads.unwrap_or(liveness::RegSet::ALL);
        if assumed_reads.contains(reads) && frame.clean_return_registers.contains(assumed.returns) {
            return Ok(Some((frame, states)));
        }
        assumed.reads = Some(assumed_reads.union(reads));
        assumed.returns = assumed.returns.intersection(frame.clean_return_registers);
    }
    Ok(None)
}

/// A function whose frame `Graph::prove_self_calls` replaced: the function
/// before, and whether it came from `partial`.
struct Staged {
    original: LocalFunction,
    from_partial: bool,
}

/// The second frame pass replaces the first: its warnings, then `note`, then
/// the first pass's other warnings.
fn adopt_second_pass(frame: &mut Analysis, mut second: Analysis, note: String) {
    let mut warnings = std::mem::take(&mut second.warnings);
    warnings.push(note);
    for warning in std::mem::take(&mut frame.warnings) {
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    second.warnings = warnings;
    second.duplicated_scalar_arguments = std::mem::take(&mut frame.duplicated_scalar_arguments);
    *frame = second;
}

fn nested_entry_reads(
    layout: &Layout<'_>,
    sites: &[(usize, u64)],
    callees: &BTreeMap<u64, Callee>,
    proved: &BTreeMap<u64, ProvedCall>,
) -> Option<BTreeMap<u64, liveness::RegSet>> {
    let targets: BTreeMap<usize, u64> = sites.iter().copied().collect();
    let mut nested = BTreeMap::new();
    for (index, instruction) in layout.function.instructions.iter().enumerate() {
        let Operation::Call { target, .. } = instruction.operation else {
            continue;
        };
        let reads = proved
            .get(&instruction.source.va)
            .and_then(|proof| proof.reads)
            .or_else(|| {
                let &callee = targets.get(&index)?;
                let direct = matches!(target, Target::Direct { va } if va == callee);
                callees.get(&callee).filter(|_| direct)?.entry_reads
            })?;
        nested.insert(instruction.source.va, reads);
    }
    Some(nested)
}

fn is_recursive(group: &[u64], sites: &Sites) -> bool {
    group.len() > 1
        || sites[&group[0]]
            .iter()
            .any(|&(_, target)| target == group[0])
}

pub(super) fn groups(sites: &Sites, cancel: Cancellation<'_>) -> Result<Vec<Vec<u64>>, Cancelled> {
    // The graph has a small fixed callee limit. Group mutually reachable
    // members before removing any edges from failed recursive proofs.
    let mut pending: BTreeSet<_> = sites.keys().copied().collect();
    let mut groups = Vec::new();
    while let Some(va) = pending.pop_first() {
        cancel.check()?;
        let mut group = vec![va];
        for &candidate in &pending {
            if reaches(sites, va, candidate, cancel)? && reaches(sites, candidate, va, cancel)? {
                group.push(candidate);
            }
        }
        for member in &group[1..] {
            pending.remove(member);
        }
        groups.push(group);
    }
    Ok(groups)
}

fn reaches(
    sites: &Sites,
    start: u64,
    goal: u64,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut pending = vec![start];
    let mut visited = BTreeSet::new();
    while let Some(va) = pending.pop() {
        cancel.check()?;
        if va == goal {
            return Ok(true);
        }
        if visited.insert(va)
            && let Some(edges) = sites.get(&va)
        {
            pending.extend(edges.iter().map(|&(_, target)| target));
        }
    }
    Ok(false)
}

pub(super) fn summarize_callee(
    mut function: LocalFunction,
    sites: &[(usize, u64)],
    callees: &BTreeMap<u64, Callee>,
    imported_thunks: &BTreeMap<u64, ThunkEffect>,
    cancel: Cancellation<'_>,
) -> Result<Callee, Cancelled> {
    let layout = Layout::new(&function.function, cancel)?;
    let ssa = Ssa::build(&layout, cancel)?;
    let mut imported_calls = BTreeMap::new();
    if !layout.overlapping && !function.frame.partial {
        for &(at, target) in sites {
            cancel.check()?;
            let instruction = &layout.function.instructions[at];
            if let Some(&effect) = imported_thunks.get(&target)
                && matches!(instruction.operation, Operation::Call { target: Target::Direct { va }, .. } if va == target)
            {
                for register in summary::import_arguments(effect) {
                    call_input(&mut function.frame, &layout, &ssa, at, register, true);
                }
                imported_calls.insert(instruction.source.va, effect);
            }
        }
    }
    function.frame.call_sites = recover(
        &layout,
        &ssa,
        sites,
        callees,
        &function.stack_states,
        &mut function.frame,
        cancel,
    )?;
    let call_result_width = |source, allow_projection| {
        if let Some(&effect) = imported_calls.get(&source) {
            let width = match effect {
                ThunkEffect::Rotate(width) => width,
                ThunkEffect::ReadOnlyIatCopy => Width::W64,
            };
            return Some(CallResultWidth::Imported(width));
        }
        let index = function
            .frame
            .call_sites
            .binary_search_by_key(&source, |site| site.source.va)
            .ok()?;
        let site = &function.frame.call_sites[index];
        let width = if allow_projection {
            site.result_width()
        } else {
            site.observed_result.as_ref().map(|result| result.width)
        };
        width.map(CallResultWidth::Local)
    };
    let observation = observed_result(
        &layout,
        &ssa,
        |source| call_result_width(source, false),
        cancel,
    )?;
    let mut projected_result = None;
    if matches!(observation, super::ReturnObservation::Unresolved)
        && !layout.overlapping
        && !function.frame.partial
        && function.frame.scalar_result.is_none()
    {
        for width in [Width::W16, Width::W8] {
            if narrow_integer_result_defined(
                &layout,
                width,
                |source| call_result_width(source, true),
                cancel,
            )? {
                projected_result = Some(width);
                break;
            }
        }
    }
    let result = observation.integer();
    let inputs = stack::incoming_arguments(
        &layout,
        &ssa,
        &function.stack_states,
        &function.frame.stack_slots,
        &function.frame.call_sites,
        cancel,
    )?;
    let mut leaf_proof = None;
    let mut closed_integer_summary = false;
    let has_calls = function
        .function
        .instructions
        .iter()
        .any(|instruction| matches!(instruction.operation, Operation::Call { .. }));
    if result.is_some() || projected_result.is_some() {
        if has_calls {
            let pointer_effects = |target| {
                callees
                    .get(&target)
                    .and_then(|callee| callee.leaf_proof.as_ref())
                    .and_then(leaf::Proof::pointer_effects)
            };
            if let Some(proof) = summary::proof(
                &function,
                (&layout, &ssa),
                &inputs,
                projected_result,
                &pointer_effects,
                &imported_calls,
                cancel,
            )? {
                closed_integer_summary = true;
                if proof.memory.reads || proof.memory.writes || proof.image_memory.observed() {
                    leaf_proof = Some(proof);
                }
            }
        } else {
            leaf_proof = leaf::prove_body(
                &function,
                &layout,
                &ssa,
                &inputs,
                None,
                leaf::NestedEffects {
                    narrow_result: projected_result,
                    ..leaf::NestedEffects::default()
                },
                cancel,
            )?;
        }
    }
    if leaf_proof.is_none() && !closed_integer_summary {
        projected_result = None;
    }
    // The registers a closed callee (a leaf proof, or a closed integer
    // summary composed from its callees' proofs) with a complete frame may
    // read, for an isolated call (`frame::ProvedCall::reads`); which of its
    // results such a call trusts is `ProvedCall::returns`. Every volatile GPR
    // is live at its
    // returns, so one it leaves unchanged is read. A nested call uses the
    // registers its own callee reads and RSP, replaces the volatile GPRs, and
    // may write the flags; its callee's entry reads say nothing about the
    // flags, so the call does not kill them. A call without those facts
    // leaves no entry reads.
    let nested_reads = if has_calls {
        nested_entry_reads(&layout, sites, callees, &function.frame.proved_calls)
    } else {
        Some(BTreeMap::new())
    };
    let entry_reads = match nested_reads {
        Some(nested) if leaf_proof.is_some() || closed_integer_summary => {
            entry_reads_with(&layout, &nested, cancel)?
        }
        _ => None,
    };
    // Only callees that failed both proofs can reach the unproven-call
    // fallback, so only they pay for the entry-liveness pass. Calls get
    // precise Win64 effects here: the generic barrier would mark every
    // volatile register live at each call site and flag every non-leaf
    // callee, while a call only reads its argument registers and clobbers
    // the volatile set.
    let reads_incoming_volatile = leaf_proof.is_none()
        && !closed_integer_summary
        && match layout.index(function.function.entry_va) {
            Some(entry) => {
                let unmodeled = liveness::RegSet::gpr(crate::ir::Gpr::Rax)
                    .union(liveness::RegSet::gpr(crate::ir::Gpr::R10))
                    .union(liveness::RegSet::gpr(crate::ir::Gpr::R11))
                    .union(liveness::RegSet::FLAGS);
                let clobbered =
                    super::INTEGER_CALL_CLOBBERS.union(liveness::RegSet::gpr(crate::ir::Gpr::Rax));
                let live = liveness::Liveness::compute_with_effects(
                    &layout,
                    liveness::RegSet::WIN64_RETURN,
                    |instruction| match instruction.operation {
                        Operation::Call { .. } => Some(liveness::Effects {
                            uses: liveness::RegSet::gpr(crate::ir::Gpr::Rcx)
                                .union(liveness::RegSet::gpr(crate::ir::Gpr::Rdx))
                                .union(liveness::RegSet::gpr(crate::ir::Gpr::R8))
                                .union(liveness::RegSet::gpr(crate::ir::Gpr::R9))
                                .union(liveness::RegSet::gpr(crate::ir::Gpr::Rsp)),
                            defs: clobbered,
                            kills: clobbered,
                            reads_memory: true,
                            writes_memory: true,
                            untracked: true,
                            control: liveness::Control::Next,
                        }),
                        _ => None,
                    },
                    cancel,
                )?
                .live_in(entry);
                live.intersects(unmodeled)
            }
            None => true,
        };
    Ok(Callee {
        local: function,
        observed_result: result,
        projected_result,
        stack_inputs: inputs,
        leaf_proof,
        closed_integer_summary,
        reads_incoming_volatile,
        entry_reads,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const ENTRY: u64 = 0x1000;

    /// A function that reads through its second argument, then, unless its
    /// first is zero, calls itself with the first decremented and `setup`
    /// choosing the second and runs `after`; at zero it runs `base` instead.
    /// Each part is 5 bytes.
    pub(crate) fn self_recursive_code(setup: &[u8; 5], after: &[u8; 5], base: &[u8; 5]) -> Vec<u8> {
        [
            &[0x48, 0x83, 0xec, 0x28][..], // sub rsp,0x28
            &[0x8b, 0x02],                 // mov eax,[rdx]
            &[0x85, 0xc9],                 // test ecx,ecx
            &[0x74, 0x13],                 // je base
            &[0xff, 0xc9],                 // dec ecx
            setup,
            &[0xe8, 0xea, 0xff, 0xff, 0xff], // call itself
            after,
            &[0xeb, 0x05], // jmp out
            base,
            &[0x48, 0x83, 0xc4, 0x28, 0xc3], // out: add rsp,0x28; ret
        ]
        .concat()
    }

    pub(crate) const UNRELATED: [u8; 5] = [0x48, 0x89, 0xfa, 0x90, 0x90]; // mov rdx,rdi
    pub(crate) const DEREFERENCE: [u8; 5] = [0x8b, 0x00, 0x90, 0x90, 0x90]; // mov eax,[rax]
    pub(crate) const ZERO: [u8; 5] = [0x31, 0xc0, 0x90, 0x90, 0x90]; // xor eax,eax

    /// Third frame-track review, finding 1a. f(2) stores 5 in a local, calls
    /// f(0) (B), then f(1) (C), and writes 0 through C's result. B forms the
    /// address of f(2)'s local from its own RSP and leaves it in its own
    /// local at [rsp+20h]; C, at the same RSP, returns that slot without
    /// writing it. Read in one activation's frame, both values are
    /// `Unrelated`.
    pub(crate) const SIBLING_LEAK: [u8; 0x4a] = [
        0x48, 0x83, 0xec, 0x38, // sub rsp,38h
        0x83, 0xf9, 0x01, // cmp ecx,1
        0x72, 0x27, // jb 30h
        0x74, 0x35, // je 40h
        0xc7, 0x44, 0x24, 0x30, 0x05, 0x00, 0x00, 0x00, // mov dword [rsp+30h],5
        0x31, 0xc9, // xor ecx,ecx
        0xe8, 0xe6, 0xff, 0xff, 0xff, // call f
        0xb9, 0x01, 0x00, 0x00, 0x00, // mov ecx,1
        0xe8, 0xdc, 0xff, 0xff, 0xff, // call f
        0xc7, 0x00, 0x00, 0x00, 0x00, 0x00, // mov dword [rax],0
        0x8b, 0x44, 0x24, 0x30, // mov eax,[rsp+30h]
        0xeb, 0x15, // jmp 45h
        0x48, 0x89, 0xe0, // 30: mov rax,rsp
        0x48, 0x83, 0xc0, 0x70, // add rax,70h: the caller's [rsp+30h]
        0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+20h],rax
        0x31, 0xc0, // xor eax,eax
        0xeb, 0x05, // jmp 45h
        0x48, 0x8b, 0x44, 0x24, 0x20, // 40: mov rax,[rsp+20h], never written here
        0x48, 0x83, 0xc4, 0x38, // 45: add rsp,38h
        0xc3, // ret
    ];

    /// Third review, finding 1b: the base case publishes an address in its
    /// caller's frame, and the recursive case writes through the global
    /// after the call.
    pub(crate) const PUBLISHED: [u8; 0x37] = [
        0x48, 0x83, 0xec, 0x38, // sub rsp,38h
        0x85, 0xc9, // test ecx,ecx
        0x74, 0x18, // je 20h
        0xff, 0xc9, // dec ecx
        0xe8, 0xf1, 0xff, 0xff, 0xff, // call f
        0x48, 0x8b, 0x05, 0xea, 0x0f, 0x00, 0x00, // mov rax,[rip+0feah]: [2000h]
        0xc7, 0x00, 0x00, 0x00, 0x00, 0x00, // mov dword [rax],0
        0x31, 0xc0, // xor eax,eax
        0xeb, 0x12, // jmp 32h
        0x48, 0x89, 0xe0, // 20: mov rax,rsp
        0x48, 0x05, 0x80, 0x00, 0x00, 0x00, // add rax,80h
        0x48, 0x89, 0x05, 0xd0, 0x0f, 0x00, 0x00, // mov [rip+0fd0h],rax: [2000h]
        0x31, 0xc0, // xor eax,eax
        0x48, 0x83, 0xc4, 0x38, // 32: add rsp,38h
        0xc3, // ret
    ];

    /// Third review, finding 1c: the base case writes a qword that
    /// straddles the home area and the incoming arguments, which the frame
    /// classifies as `Unclassified`.
    pub(crate) const STRADDLE: [u8; 0x23] = [
        0x48, 0x83, 0xec, 0x38, // sub rsp,38h
        0x85, 0xc9, // test ecx,ecx
        0x74, 0x0b, // je 13h
        0xff, 0xc9, // dec ecx
        0xe8, 0xf1, 0xff, 0xff, 0xff, // call f
        0x8b, 0x00, // mov eax,[rax]
        0xeb, 0x0b, // jmp 1eh
        0x48, 0xc7, 0x44, 0x24, 0x5c, 0x00, 0x00, 0x00, 0x00, // 13: mov qword [rsp+5ch],0
        0x31, 0xc0, // xor eax,eax
        0x48, 0x83, 0xc4, 0x38, // 1e: add rsp,38h
        0xc3, // ret
    ];

    /// The base case reads its fifth argument.
    const INCOMING: [u8; 0x1c] = [
        0x48, 0x83, 0xec, 0x28, // sub rsp,28h
        0x85, 0xc9, // test ecx,ecx
        0x74, 0x0b, // je 13h
        0xff, 0xc9, // dec ecx
        0xe8, 0xf1, 0xff, 0xff, 0xff, // call f
        0x8b, 0x00, // mov eax,[rax]
        0xeb, 0x04, // jmp 17h
        0x8b, 0x44, 0x24, 0x50, // 13: mov eax,[rsp+50h]
        0x48, 0x83, 0xc4, 0x28, // 17: add rsp,28h
        0xc3, // ret
    ];

    /// `prove_self_recursion` on `code` at `ENTRY`, with no other local
    /// callee and no import contract, after checking the first pass is
    /// partial.
    fn self_recursion(code: &[u8]) -> Option<Analysis> {
        let cancel = Cancellation::NEVER;
        let decoded = crate::disasm::disassemble_linear(code, ENTRY, 64);
        let function = crate::ir::lift_function(None, ENTRY, &decoded, Vec::new(), cancel).unwrap();
        let first = crate::ir::frame::recover(&function, Ok(None), cancel)
            .unwrap()
            .0;
        assert!(first.partial, "{:?}", first.warnings);
        let layout = Layout::new(&function, cancel).unwrap();
        let ssa = Ssa::build(&layout, cancel).unwrap();
        let sites: Vec<_> = function
            .instructions
            .iter()
            .enumerate()
            .filter_map(|(index, instruction)| match instruction.operation {
                Operation::Call {
                    target: Target::Direct { va },
                    ..
                } => Some((index, va)),
                _ => None,
            })
            .collect();
        assert!(!sites.is_empty());
        let mut rerun = |calls: &BTreeMap<u64, ProvedCall>| {
            crate::ir::frame::recover_with(&function, Ok(None), Some(calls), cancel)
        };
        prove_self_recursion(
            (&layout, &ssa),
            &sites,
            &BTreeMap::new(),
            &mut rerun,
            cancel,
        )
        .unwrap()
        .map(|(frame, _)| frame)
    }

    #[test]
    fn self_call_assumptions_hold_only_against_the_recovered_frame() {
        // Assumed isolated with clean results, the self-call leaves the
        // dereference of its result resolved and the assumption holds. An
        // argument the function reads must be unrelated once the assumed
        // reads include it: a frame address escapes at any call, and an
        // incoming RBP fails isolation. A base case that returns a frame
        // address in RAX leaves RAX out of the results the calls may assume;
        // one that returns it in RCX, which the recursive path returns in
        // RAX, does so a round later. A published frame address, a straddling
        // store, and an incoming stack argument are refused outright.
        const FRAME: [u8; 5] = [0x48, 0x8d, 0x54, 0x24, 0x20]; // lea rdx,[rsp+0x20]
        const RBP: [u8; 5] = [0x48, 0x89, 0xea, 0x90, 0x90]; // mov rdx,rbp
        // mov edx,[rax]; mov rax,rcx
        const RESULT_FROM_RCX: [u8; 5] = [0x8b, 0x10, 0x48, 0x89, 0xc8];
        const RAX_LOCAL: [u8; 5] = [0x48, 0x8d, 0x44, 0x24, 0x20]; // lea rax,[rsp+0x20]
        const RCX_LOCAL: [u8; 5] = [0x48, 0x8d, 0x4c, 0x24, 0x20]; // lea rcx,[rsp+0x20]
        for (label, code, accepted) in [
            (
                "unrelated argument",
                self_recursive_code(&UNRELATED, &DEREFERENCE, &ZERO),
                true,
            ),
            (
                "frame address argument",
                self_recursive_code(&FRAME, &DEREFERENCE, &ZERO),
                false,
            ),
            (
                "incoming RBP argument",
                self_recursive_code(&RBP, &DEREFERENCE, &ZERO),
                false,
            ),
            (
                "frame address result",
                self_recursive_code(&UNRELATED, &DEREFERENCE, &RAX_LOCAL),
                false,
            ),
            (
                "frame address through RCX",
                self_recursive_code(&UNRELATED, &RESULT_FROM_RCX, &RCX_LOCAL),
                false,
            ),
            ("published frame address", PUBLISHED.to_vec(), false),
            ("straddling store", STRADDLE.to_vec(), false),
            ("incoming stack argument", INCOMING.to_vec(), false),
            // The frame cannot tell (see `prove_self_recursion`): only
            // `recursive::prove` refuses this one.
            ("sibling leak", SIBLING_LEAK.to_vec(), true),
        ] {
            let frame = self_recursion(&code);
            assert_eq!(frame.is_some(), accepted, "{label}: {frame:?}");
            if let Some(frame) = frame {
                assert!(!frame.partial && frame.isolated_returns, "{label}");
            }
        }
    }
}
