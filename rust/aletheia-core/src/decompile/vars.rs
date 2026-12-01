//! Register and flag variables recovered from native SSA and liveness.

use super::cfg;
use crate::cancellation::{Cancellation, Cancelled};
#[cfg(test)]
use crate::ir::Function;
use crate::ir::flow::{Definition as SsaDefinition, Layout, Ssa};
use crate::ir::liveness::{Control, Liveness, RegSet, effects};
use crate::ir::{Extend, Gpr, Location, Operation, RegisterPart, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) mod bindings;

const COLUMNS: usize = 17;
pub(crate) const DEFAULT_WORK: usize = 1_000_000;

pub(crate) type DefinitionId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Column {
    Register(Gpr),
    Flags,
}

impl Column {
    fn index(self) -> usize {
        match self {
            Self::Register(reg) => reg as usize,
            Self::Flags => COLUMNS - 1,
        }
    }

    fn live(self, set: RegSet) -> bool {
        match self {
            Self::Register(reg) => set.contains_gpr(reg),
            Self::Flags => set.has_flags(),
        }
    }

    fn before(self, ssa: &Ssa, at: usize) -> Option<SsaDefinition> {
        match self {
            Self::Register(reg) => ssa.register(at, reg),
            Self::Flags => ssa.flags(at),
        }
    }
}

fn columns() -> impl Iterator<Item = Column> {
    RegSet::ALL
        .gprs()
        .map(Column::Register)
        .chain([Column::Flags])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Site {
    Entry,
    Write(usize),
    Phi(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Use {
    Instruction(usize),
    PhiInput {
        join: usize,
        predecessor: Option<usize>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Definition {
    pub(crate) column: Column,
    pub(crate) site: Site,
    /// The first definition in the recovered variable class.
    pub(crate) class: DefinitionId,
    /// A removed trivial phi refers to the definition that replaced it.
    pub(crate) alias: Option<DefinitionId>,
    pub(crate) uses: Vec<Use>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Incoming {
    /// `None` identifies the initial edge of a loop headed by the entry.
    pub(crate) predecessor: Option<usize>,
    pub(crate) definition: DefinitionId,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Phi {
    pub(crate) definition: DefinitionId,
    pub(crate) incoming: Vec<Incoming>,
    pub(crate) incomplete: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Join {
    pub(crate) at: usize,
    pub(crate) dead_phis: usize,
    pub(crate) trivial_phis: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Diagnostic {
    FlagPhi { at: usize },
    Budget,
    IncompleteFlow,
}

#[cfg(test)]
impl Diagnostic {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::FlagPhi { .. } => "vars.flag_phi",
            Self::Budget => "vars.budget",
            Self::IncompleteFlow => "vars.incomplete_flow",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Recovery {
    pub(crate) definitions: Vec<Definition>,
    pub(crate) phis: Vec<Phi>,
    pub(crate) joins: Vec<Join>,
    pub(crate) diagnostics: Vec<Diagnostic>,
}

type Row = [Option<DefinitionId>; COLUMNS];

struct Index {
    entries: Row,
    writes: Vec<Row>,
    phis: Vec<Row>,
}

impl Index {
    fn new(instructions: usize) -> Self {
        Self {
            entries: [None; COLUMNS],
            writes: vec![[None; COLUMNS]; instructions],
            phis: vec![[None; COLUMNS]; instructions],
        }
    }

    fn insert(&mut self, site: Site, column: Column, recovered: &mut Recovery) -> DefinitionId {
        let row = match site {
            Site::Entry => &mut self.entries,
            Site::Write(at) => &mut self.writes[at],
            Site::Phi(at) => &mut self.phis[at],
        };
        *row[column.index()].get_or_insert_with(|| {
            let id = recovered.definitions.len();
            recovered.definitions.push(Definition {
                column,
                site,
                class: id,
                alias: None,
                uses: Vec::new(),
            });
            id
        })
    }

    fn get(&self, column: Column, definition: SsaDefinition) -> Option<DefinitionId> {
        let row = match definition {
            SsaDefinition::Entry => &self.entries,
            SsaDefinition::Write(at) => &self.writes[at],
            SsaDefinition::Phi(at) => &self.phis[at],
        };
        row[column.index()]
    }

    fn before(&self, ssa: &Ssa, at: usize, column: Column) -> Option<DefinitionId> {
        column
            .before(ssa, at)
            .and_then(|definition| self.get(column, definition))
    }
}

struct Analysis<'a, 'input> {
    layout: &'a Layout<'input>,
    ssa: &'a Ssa,
    tail_arguments: &'a BTreeMap<u64, RegSet>,
    live: Liveness,
    index: Index,
    partial_updates: Vec<(DefinitionId, DefinitionId)>,
    copies: Vec<Vec<DefinitionId>>,
}

#[cfg(test)]
fn recover(
    function: &Function,
    max_work: usize,
    cancel: Cancellation<'_>,
) -> Result<Recovery, Cancelled> {
    cancel.check()?;
    let layout = Layout::new(function, cancel)?;
    let ssa = Ssa::build(&layout, cancel)?;
    recover_with_ssa(&layout, &ssa, false, &BTreeMap::new(), max_work, cancel)
}

fn recover_with_ssa(
    layout: &Layout<'_>,
    ssa: &Ssa,
    integer_result: bool,
    tail_arguments: &BTreeMap<u64, RegSet>,
    max_work: usize,
    cancel: Cancellation<'_>,
) -> Result<Recovery, Cancelled> {
    cancel.check()?;
    let function = layout.function;
    if function.instructions.is_empty() {
        return Ok(Recovery::default());
    }
    if layout.index(function.entry_va).is_none() {
        return Ok(Recovery {
            diagnostics: vec![Diagnostic::IncompleteFlow],
            ..Recovery::default()
        });
    }
    let live = Liveness::compute_with_effects(
        layout,
        RegSet::WIN64_RETURN,
        |instruction| {
            let arguments = *tail_arguments.get(&instruction.source.va)?;
            let mut tail = effects(&instruction.operation);
            tail.uses = tail.uses.union(arguments);
            // The tail target supplies the caller's integer result.
            tail.defs = tail.defs.union(RegSet::gpr(Gpr::Rax));
            tail.kills = tail.kills.union(RegSet::gpr(Gpr::Rax));
            tail.control = Control::Return;
            Some(tail)
        },
        cancel,
    )?;
    let mut analysis = Analysis {
        layout,
        ssa,
        tail_arguments,
        live,
        index: Index::new(function.instructions.len()),
        partial_updates: Vec::new(),
        copies: Vec::new(),
    };
    let mut recovered = Recovery::default();
    analysis.build_definitions(&mut recovered, cancel)?;
    analysis.build_uses(&mut recovered, integer_result, cancel)?;

    if analysis.live.budget_exhausted() {
        recovered.diagnostics.push(Diagnostic::Budget);
    } else {
        match analysis.recover_classes(&mut recovered, max_work, cancel) {
            Ok(()) => {}
            Err(Stop::Limit) => recovered.diagnostics.push(Diagnostic::Budget),
            Err(Stop::IncompleteFlow) => recovered.diagnostics.push(Diagnostic::IncompleteFlow),
            Err(Stop::Cancelled(error)) => return Err(error),
        }
    }
    // Install edge uses after any trivial aliases have been resolved.
    for phi in &recovered.phis {
        cancel.check()?;
        let Site::Phi(join) = recovered.definitions[phi.definition].site else {
            unreachable!()
        };
        for incoming in &phi.incoming {
            recovered.definitions[incoming.definition]
                .uses
                .push(Use::PhiInput {
                    join,
                    predecessor: incoming.predecessor,
                });
        }
    }
    for definition in &mut recovered.definitions {
        cancel.check()?;
        definition.uses.sort_unstable();
        definition.uses.dedup();
    }
    Ok(recovered)
}

impl Analysis<'_, '_> {
    fn build_definitions(
        &mut self,
        recovered: &mut Recovery,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        for column in columns() {
            self.index.insert(Site::Entry, column, recovered);
        }
        for (at, instruction) in self.layout.function.instructions.iter().enumerate() {
            cancel.check()?;
            let Some(reaching) = self.ssa.register(at, Gpr::Rax) else {
                continue;
            };
            let join = reaching == SsaDefinition::Phi(at);
            let mut dead_phis = 0;
            let access = effects(&instruction.operation);
            for column in columns() {
                if join {
                    if column.live(self.live.live_in(at)) {
                        self.index.insert(Site::Phi(at), column, recovered);
                    } else {
                        dead_phis += 1;
                    }
                }
                let written = match column {
                    Column::Register(reg) => {
                        self.ssa.register_after(at, reg) == Some(SsaDefinition::Write(at))
                    }
                    Column::Flags => access.defs.has_flags(),
                };
                if written {
                    self.index.insert(Site::Write(at), column, recovered);
                }
                if let Some(SsaDefinition::Write(writer)) = column.before(self.ssa, at) {
                    self.index.insert(Site::Write(writer), column, recovered);
                }
            }
            if join {
                recovered.joins.push(Join {
                    at,
                    dead_phis,
                    trivial_phis: 0,
                });
            }
        }
        for join in &recovered.joins {
            for column in columns() {
                let Some(definition) = self.index.phis[join.at][column.index()] else {
                    continue;
                };
                let mut incoming = Vec::new();
                let mut incomplete = false;
                match column {
                    Column::Register(reg) => {
                        if self.layout.va(join.at) == self.layout.function.entry_va {
                            incoming.push(Incoming {
                                predecessor: None,
                                definition: self.index.entries[column.index()].unwrap(),
                            });
                        }
                        for &at in &self.layout.predecessors[join.at] {
                            cancel.check()?;
                            if let Some(value) = self.ssa.register_after(at, reg) {
                                if let Some(definition) = self.index.get(column, value) {
                                    incoming.push(Incoming {
                                        predecessor: Some(at),
                                        definition,
                                    });
                                } else {
                                    incomplete = true;
                                }
                            }
                        }
                    }
                    Column::Flags => {
                        incomplete = true;
                        recovered
                            .diagnostics
                            .push(Diagnostic::FlagPhi { at: join.at });
                    }
                }
                recovered.phis.push(Phi {
                    definition,
                    incoming,
                    incomplete,
                });
            }
        }
        Ok(())
    }

    fn build_uses(
        &mut self,
        recovered: &mut Recovery,
        integer_result: bool,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        self.copies
            .resize_with(recovered.definitions.len(), Vec::new);
        for (at, instruction) in self.layout.function.instructions.iter().enumerate() {
            cancel.check()?;
            let access = effects(&instruction.operation);
            let uses =
                if integer_result && matches!(instruction.operation, Operation::Return { .. }) {
                    access.uses.union(RegSet::gpr(Gpr::Rax))
                } else {
                    access.uses
                };
            let uses = uses.union(
                self.tail_arguments
                    .get(&instruction.source.va)
                    .copied()
                    .unwrap_or(RegSet::EMPTY),
            );
            for reg in uses.gprs() {
                if let Some(id) = self.index.before(self.ssa, at, Column::Register(reg)) {
                    recovered.definitions[id].uses.push(Use::Instruction(at));
                }
            }
            if access.uses.has_flags()
                && let Some(id) = self.index.before(self.ssa, at, Column::Flags)
            {
                recovered.definitions[id].uses.push(Use::Instruction(at));
            }
            for reg in access.defs.gprs() {
                if access.defs.contains(RegSet::gpr(reg)) {
                    continue;
                }
                let column = Column::Register(reg);
                if let Some((previous, written)) = self
                    .index
                    .before(self.ssa, at, column)
                    .zip(self.index.writes[at][column.index()])
                {
                    self.partial_updates.push((previous, written));
                    self.copies[previous].push(written);
                    if !access.uses.contains_gpr(reg) {
                        recovered.definitions[previous]
                            .uses
                            .push(Use::Instruction(at));
                    }
                }
            }
            self.record_copy(at, &instruction.operation);
        }
        Ok(())
    }

    fn record_copy(&mut self, at: usize, operation: &Operation) {
        let Operation::Move {
            destination: Location::Register { register: dest },
            source:
                Value::Read {
                    location: Location::Register { register: source },
                },
            extend: Extend::None,
        } = *operation
        else {
            return;
        };
        if dest.parent == source.parent
            || dest.part != source.part
            || !matches!(dest.part, RegisterPart::Full64 | RegisterPart::Low32)
        {
            return;
        }
        let column = Column::Register(dest.parent);
        if let Some((read, written)) = self
            .index
            .before(self.ssa, at, Column::Register(source.parent))
            .zip(self.index.writes[at][column.index()])
        {
            self.copies[read].push(written);
        }
    }

    fn recover_classes(
        &self,
        recovered: &mut Recovery,
        max_work: usize,
        cancel: Cancellation<'_>,
    ) -> Result<(), Stop> {
        let mut work = Work {
            remaining: max_work,
            cancel,
        };
        work.take(recovered.definitions.len())?;
        if self.layout.overlapping
            || recovered.phis.iter().any(|phi| {
                phi.incomplete && recovered.definitions[phi.definition].column != Column::Flags
            })
        {
            return Err(Stop::IncompleteFlow);
        }
        let len = recovered.definitions.len();
        let aliases = prune_trivial(recovered, &mut work)?;
        let mut partial = Classes::new(len);
        for &(old, new) in &self.partial_updates {
            work.take(1)?;
            partial.union(aliases[old], aliases[new]);
        }
        let mut classes = partial.clone();
        let mut needs_dominance = false;
        for phi in recovered
            .phis
            .iter()
            .filter(|phi| aliases[phi.definition] == phi.definition)
        {
            for incoming in &phi.incoming {
                work.take(1)?;
                needs_dominance |= classes.union(phi.definition, aliases[incoming.definition]);
            }
        }
        let split = if needs_dominance {
            self.interfering_classes(recovered, &aliases, &mut partial, &mut classes, &mut work)?
        } else {
            vec![false; len]
        };

        // Apply aliases and classes only after the merge analysis completes.
        for (id, &canonical) in aliases.iter().enumerate() {
            let class = classes.root(canonical);
            recovered.definitions[id].class = if split[class] {
                partial.root(canonical)
            } else {
                class
            };
            if id != canonical {
                let uses = std::mem::take(&mut recovered.definitions[id].uses);
                recovered.definitions[canonical].uses.extend(uses);
                recovered.definitions[id].alias = Some(canonical);
            }
        }
        recovered.phis.retain_mut(|phi| {
            if aliases[phi.definition] == phi.definition {
                for value in &mut phi.incoming {
                    value.definition = aliases[value.definition];
                }
                true
            } else {
                let Site::Phi(at) = recovered.definitions[phi.definition].site else {
                    unreachable!()
                };
                let join = recovered
                    .joins
                    .binary_search_by_key(&at, |join| join.at)
                    .unwrap();
                recovered.joins[join].trivial_phis += 1;
                false
            }
        });
        Ok(())
    }

    fn interfering_classes(
        &self,
        recovered: &Recovery,
        aliases: &[DefinitionId],
        partial: &mut Classes,
        classes: &mut Classes,
        work: &mut Work<'_>,
    ) -> Result<Vec<bool>, Stop> {
        let mut cfg_budget = cfg::Budget::new(work.cancel);
        let blocks =
            cfg::BlockGraph::from_layout(self.layout, &mut cfg_budget).map_err(Stop::from_cfg)?;
        if blocks
            .graph
            .blocks()
            .iter()
            .zip(&blocks.instructions)
            .any(|(block, span)| {
                !block.unresolved.is_empty()
                    && !(block.successors.is_empty()
                        && self
                            .tail_arguments
                            .contains_key(&self.layout.va(span.end - 1)))
            })
        {
            return Err(Stop::IncompleteFlow);
        }
        let graph = blocks
            .graph
            .analyze(&mut cfg_budget)
            .map_err(Stop::from_cfg)?;
        let mut block_at = vec![0; self.layout.function.instructions.len()];
        for (block, span) in blocks.instructions.iter().enumerate() {
            work.take(span.len())?;
            block_at[span.clone()].fill(block);
        }
        let len = recovered.definitions.len();
        let mut members = vec![Vec::new(); len];
        let mut copies = vec![Vec::new(); len];
        for (id, &canonical) in aliases.iter().enumerate() {
            work.take(self.copies[id].len() + 1)?;
            copies[canonical].extend(self.copies[id].iter().map(|&copy| aliases[copy]));
            if id == canonical {
                members[classes.root(id)].push(id);
            }
        }
        let mut phi_inputs = vec![None; len];
        for phi in &recovered.phis {
            phi_inputs[phi.definition] = Some(phi.incoming.as_slice());
        }
        let points = LivePoints {
            recovered,
            aliases,
            block_at,
            graph,
            phi_inputs,
            copies,
        };
        let mut split = vec![false; len];
        for (class, members) in members.iter().enumerate() {
            'pairs: for (index, &left) in members.iter().enumerate() {
                for &right in &members[index + 1..] {
                    work.take(1)?;
                    if partial.root(left) == partial.root(right) {
                        continue;
                    }
                    if self.call_result(&recovered.definitions[left])
                        || self.call_result(&recovered.definitions[right])
                        || self.live_across(&points, left, right, work)?
                        || self.live_across(&points, right, left, work)?
                    {
                        split[class] = true;
                        break 'pairs;
                    }
                }
            }
        }
        Ok(split)
    }

    fn call_result(&self, definition: &Definition) -> bool {
        matches!(definition.site, Site::Write(at)
            if matches!(self.layout.function.instructions[at].operation, Operation::Call { .. }))
    }

    fn live_across(
        &self,
        points: &LivePoints<'_>,
        value: DefinitionId,
        other: DefinitionId,
        work: &mut Work<'_>,
    ) -> Result<bool, Stop> {
        let (at, after) = match points.recovered.definitions[other].site {
            Site::Entry => return Ok(false),
            Site::Phi(at) => (at, false),
            Site::Write(at) => (at, true),
        };
        let live = if after {
            self.live.live_out(at)
        } else {
            self.live.live_in(at)
        };
        let mut seen = BTreeSet::new();
        let mut pending = vec![value];
        while let Some(id) = pending.pop() {
            work.take(1)?;
            if id == other || !seen.insert(id) {
                continue;
            }
            let definition = &points.recovered.definitions[id];
            if let Column::Register(reg) = definition.column
                && definition.column.live(live)
            {
                let reaching = if after {
                    self.ssa
                        .register_after(at, reg)
                        .and_then(|value| self.index.get(definition.column, value))
                } else {
                    self.index.before(self.ssa, at, definition.column)
                };
                if let Some(reaching) = reaching {
                    let reaching = points.aliases[reaching];
                    // A dominated point can still read a copied version after
                    // the original register is overwritten. A phi at the
                    // point can also carry a copy on one incoming edge.
                    if reaching != other
                        && (points.dominates(definition.site, at, after)
                            || points.phi_inputs[reaching].is_some())
                        && points.includes(reaching, id, work)?
                    {
                        return Ok(true);
                    }
                }
            }
            work.take(points.copies[id].len())?;
            pending.extend(&points.copies[id]);
        }
        Ok(false)
    }
}

struct LivePoints<'a> {
    recovered: &'a Recovery,
    aliases: &'a [DefinitionId],
    block_at: Vec<usize>,
    graph: cfg::Analysis,
    phi_inputs: Vec<Option<&'a [Incoming]>>,
    copies: Vec<Vec<DefinitionId>>,
}

impl LivePoints<'_> {
    fn dominates(&self, definition: Site, at: usize, after: bool) -> bool {
        let (start, write) = match definition {
            Site::Entry => return true,
            Site::Phi(start) => (start, false),
            Site::Write(start) => (start, true),
        };
        let (left, right) = (self.block_at[start], self.block_at[at]);
        if left == right {
            start < at || (start == at && (after || !write))
        } else {
            self.graph.dominators.dominates(left, right)
        }
    }

    fn includes(
        &self,
        reaching: DefinitionId,
        wanted: DefinitionId,
        work: &mut Work<'_>,
    ) -> Result<bool, Stop> {
        if reaching == wanted {
            return Ok(true);
        }
        if self.phi_inputs[reaching].is_none() {
            return Ok(false);
        }
        let mut pending = vec![reaching];
        let mut seen = BTreeSet::new();
        while let Some(value) = pending.pop() {
            work.take(1)?;
            let value = self.aliases[value];
            if value == wanted {
                return Ok(true);
            }
            if seen.insert(value)
                && let Some(inputs) = self.phi_inputs[value]
            {
                work.take(inputs.len())?;
                pending.extend(inputs.iter().map(|input| input.definition));
            }
        }
        Ok(false)
    }
}

fn prune_trivial(recovered: &Recovery, work: &mut Work<'_>) -> Result<Vec<DefinitionId>, Stop> {
    let mut aliases = Classes::new(recovered.definitions.len());
    loop {
        let mut changed = false;
        for phi in &recovered.phis {
            work.take(phi.incoming.len() + 1)?;
            if phi.incomplete || aliases.root(phi.definition) != phi.definition {
                continue;
            }
            let mut replacement = None;
            let mut distinct = false;
            for incoming in &phi.incoming {
                let value = aliases.root(incoming.definition);
                if value == phi.definition {
                    continue;
                }
                if replacement.is_some_and(|current| current != value) {
                    distinct = true;
                    break;
                }
                replacement = Some(value);
            }
            if !distinct && let Some(value) = replacement {
                aliases.parent[phi.definition] = value;
                changed = true;
            }
        }
        if !changed {
            return Ok((0..aliases.parent.len())
                .map(|value| aliases.root(value))
                .collect());
        }
    }
}

#[derive(Clone)]
struct Classes {
    parent: Vec<DefinitionId>,
}

impl Classes {
    fn new(count: usize) -> Self {
        Self {
            parent: (0..count).collect(),
        }
    }

    fn root(&mut self, mut id: DefinitionId) -> DefinitionId {
        while self.parent[id] != id {
            self.parent[id] = self.parent[self.parent[id]];
            id = self.parent[id];
        }
        id
    }

    fn union(&mut self, left: DefinitionId, right: DefinitionId) -> bool {
        let (left, right) = (self.root(left), self.root(right));
        self.parent[left.max(right)] = left.min(right);
        left != right
    }
}

struct Work<'a> {
    remaining: usize,
    cancel: Cancellation<'a>,
}

impl Work<'_> {
    fn take(&mut self, count: usize) -> Result<(), Stop> {
        self.cancel.check().map_err(Stop::Cancelled)?;
        self.remaining = self.remaining.checked_sub(count).ok_or(Stop::Limit)?;
        Ok(())
    }
}

enum Stop {
    Cancelled(Cancelled),
    Limit,
    IncompleteFlow,
}

impl Stop {
    fn from_cfg(error: cfg::Error) -> Self {
        match error {
            cfg::Error::Cancelled(error) => Self::Cancelled(error),
            cfg::Error::WorkLimit | cfg::Error::BlockLimit { .. } => Self::Limit,
            cfg::Error::MissingEntry | cfg::Error::InvalidEdge { .. } => Self::IncompleteFlow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{disasm, ir};

    const NEVER: Cancellation<'_> = Cancellation::NEVER;
    const BASE: u64 = 0x1_4000_0000;
    const ENTRY: u64 = BASE + 0x1000;

    fn lift(code: &[u8]) -> Function {
        let decoded = disasm::disassemble_recursive(code, ENTRY, &[ENTRY], 64);
        ir::lift_function(Some(BASE), ENTRY, &decoded, Vec::new(), NEVER).unwrap()
    }

    fn vars(code: &[u8]) -> Recovery {
        recover(&lift(code), DEFAULT_WORK, NEVER).unwrap()
    }

    fn definition(recovered: &Recovery, site: Site, column: Column) -> (DefinitionId, &Definition) {
        recovered
            .definitions
            .iter()
            .enumerate()
            .find(|(_, value)| value.column == column && value.site == site)
            .unwrap_or_else(|| panic!("missing {column:?} definition at {site:?}"))
    }

    fn write(recovered: &Recovery, at: usize, gpr: Gpr) -> (DefinitionId, &Definition) {
        definition(recovered, Site::Write(at), Column::Register(gpr))
    }

    fn phi(recovered: &Recovery, at: usize, column: Column) -> &Phi {
        let (id, _) = definition(recovered, Site::Phi(at), column);
        recovered
            .phis
            .iter()
            .find(|phi| phi.definition == id)
            .unwrap()
    }

    const DIAMOND: &[u8] = &[
        0x85, 0xc9, 0x74, 0x07, // test ecx,ecx; je other
        0xb8, 1, 0, 0, 0, 0xeb, 0x05, // mov eax,1; jmp join
        0xb8, 2, 0, 0, 0, // other: mov eax,2
        0x89, 0xc2, 0xc3, // join: mov edx,eax; ret
    ];

    #[test]
    fn diamond_merges_only_the_live_register_and_keeps_edge_uses() {
        let recovered = vars(DIAMOND);
        assert!(
            recovered.diagnostics.is_empty(),
            "{:?}",
            recovered.diagnostics
        );
        assert_eq!(
            recovered.joins,
            [Join {
                at: 5,
                dead_phis: 7,
                trivial_phis: 9
            }]
        );
        let phi = phi(&recovered, 5, Column::Register(Gpr::Rax));
        let (first, left) = write(&recovered, 2, Gpr::Rax);
        let (second, right) = write(&recovered, 4, Gpr::Rax);
        assert_eq!(
            phi.incoming,
            [
                Incoming {
                    predecessor: Some(3),
                    definition: first
                },
                Incoming {
                    predecessor: Some(4),
                    definition: second
                },
            ]
        );
        assert_eq!(left.class, right.class);
        let result = &recovered.definitions[phi.definition];
        assert_eq!(result.class, left.class);
        assert_eq!(result.uses, [Use::Instruction(5)]);
        assert_eq!(
            left.uses,
            [Use::PhiInput {
                join: 5,
                predecessor: Some(3)
            }]
        );
    }

    #[test]
    fn a_proved_tail_is_a_terminal_use_of_the_joined_register() {
        let function = lift(&[
            0x85, 0xc9, 0x74, 0x07, // test ecx,ecx; je other
            0xba, 1, 0, 0, 0, 0xeb, 0x05, // mov edx,1; jmp join
            0xba, 2, 0, 0, 0, // other: mov edx,2
            0xe9, 0, 1, 0, 0, // join: jmp to an address outside the procedure
        ]);
        let layout = Layout::new(&function, NEVER).unwrap();
        let ssa = Ssa::build(&layout, NEVER).unwrap();
        let tail = function.instructions.last().unwrap().source.va;
        let unproved =
            recover_with_ssa(&layout, &ssa, true, &BTreeMap::new(), DEFAULT_WORK, NEVER).unwrap();
        assert!(unproved.diagnostics.contains(&Diagnostic::IncompleteFlow));

        let tails = BTreeMap::from([(tail, RegSet::gpr(Gpr::Rdx))]);
        let proved = recover_with_ssa(&layout, &ssa, true, &tails, DEFAULT_WORK, NEVER).unwrap();
        assert!(!proved.diagnostics.contains(&Diagnostic::IncompleteFlow));
        let at = layout.index(tail).unwrap();
        let joined = phi(&proved, at, Column::Register(Gpr::Rdx));
        assert_eq!(joined.incoming.len(), 2);
        assert_eq!(
            proved.definitions[joined.definition].uses,
            [Use::Instruction(at)]
        );
    }

    #[test]
    fn loop_counter_keeps_one_class_and_one_loop_carried_definition() {
        let recovered = vars(&[
            0x31, 0xc0, // xor eax,eax
            0x83, 0xc0, 1, // loop: add eax,1
            0xff, 0xc9, 0x75, 0xf9, 0xc3, // dec ecx; jne loop; ret
        ]);
        assert_eq!(
            recovered.joins,
            [Join {
                at: 1,
                dead_phis: 6,
                trivial_phis: 9
            }]
        );
        let phi = phi(&recovered, 1, Column::Register(Gpr::Rax));
        let before = write(&recovered, 0, Gpr::Rax);
        let body = write(&recovered, 1, Gpr::Rax);
        assert_eq!(
            phi.incoming,
            [
                Incoming {
                    predecessor: Some(0),
                    definition: before.0
                },
                Incoming {
                    predecessor: Some(3),
                    definition: body.0
                },
            ]
        );
        assert_eq!(before.1.class, body.1.class);
        assert_eq!(recovered.definitions[phi.definition].class, body.1.class);
    }

    #[test]
    fn entry_loop_keeps_the_initial_input_edge() {
        let recovered = vars(&[0xff, 0xc9, 0x75, 0xfc, 0xc3]); // dec ecx; jne entry; ret
        let phi = phi(&recovered, 0, Column::Register(Gpr::Rcx));
        let (entry, _) = definition(&recovered, Site::Entry, Column::Register(Gpr::Rcx));
        let (loop_value, _) = write(&recovered, 0, Gpr::Rcx);
        assert_eq!(
            phi.incoming,
            [
                Incoming {
                    predecessor: None,
                    definition: entry
                },
                Incoming {
                    predecessor: Some(1),
                    definition: loop_value
                },
            ]
        );
        assert!(recovered.definitions[entry].uses.contains(&Use::PhiInput {
            join: 0,
            predecessor: None
        }));
    }

    #[test]
    fn ordinary_register_reuse_keeps_separate_definitions_and_uses() {
        let recovered = vars(&[
            0x89, 0xc8, 0x89, 0xc2, // mov eax,ecx; mov edx,eax
            0x89, 0xd8, 0x89, 0xc1, 0xc3, // mov eax,ebx; mov ecx,eax; ret
        ]);
        let (_, first) = write(&recovered, 0, Gpr::Rax);
        let (_, second) = write(&recovered, 2, Gpr::Rax);
        assert_ne!(first.class, second.class);
        assert_eq!(first.uses, [Use::Instruction(1)]);
        assert!(second.uses.contains(&Use::Instruction(3)));
        assert!(!second.uses.contains(&Use::Instruction(1)));
    }

    #[test]
    fn loop_swap_splits_the_classes_that_overlap_a_temporary_copy() {
        let recovered = vars(&[
            0x89, 0xc8, 0x89, 0xd1, // mov eax,ecx; mov ecx,edx
            0x41, 0x89, 0xc0, // loop: mov r8d,eax
            0x89, 0xc8, 0x44, 0x89, 0xc1, // mov eax,ecx; mov ecx,r8d
            0x41, 0xff, 0xc9, 0x75, 0xf3, 0xc3, // dec r9d; jne loop; ret
        ]);
        assert!(
            recovered.diagnostics.is_empty(),
            "{:?}",
            recovered.diagnostics
        );
        let input = phi(&recovered, 2, Column::Register(Gpr::Rax));
        let (_, replaced) = write(&recovered, 3, Gpr::Rax);
        assert_ne!(
            recovered.definitions[input.definition].class,
            replaced.class
        );
        assert!(
            write(&recovered, 2, Gpr::R8)
                .1
                .uses
                .contains(&Use::Instruction(4))
        );
    }

    #[test]
    fn a_narrow_update_can_leave_a_copied_value_live_across_the_swap() {
        let recovered = vars(&[
            0x89, 0xc8, 0x89, 0xd1, // mov eax,ecx; mov ecx,edx
            0x41, 0x89, 0xc0, // loop: mov r8d,eax
            0x66, 0x41, 0xb8, 1, 0, // mov r8w,1
            0x89, 0xc8, 0x44, 0x89, 0xc1, // mov eax,ecx; mov ecx,r8d
            0x41, 0xff, 0xc9, 0x75, 0xee, 0xc3, // dec r9d; jne loop; ret
        ]);
        assert!(
            recovered.diagnostics.is_empty(),
            "{:?}",
            recovered.diagnostics
        );
        let input = phi(&recovered, 2, Column::Register(Gpr::Rax));
        assert_ne!(
            recovered.definitions[input.definition].class,
            write(&recovered, 4, Gpr::Rax).1.class
        );
        assert_eq!(
            write(&recovered, 2, Gpr::R8).1.class,
            write(&recovered, 3, Gpr::R8).1.class
        );
    }

    #[test]
    fn calls_break_volatile_classes_and_preserve_nonvolatile_definitions() {
        let recovered = vars(&[
            0x89, 0xc8, 0x89, 0xd3, // mov eax,ecx; mov ebx,edx
            0xe8, 0x00, 0x04, 0, 0, // call outside the function
            0x89, 0xc2, 0x89, 0xd9, 0xc3, // mov edx,eax; mov ecx,ebx; ret
        ]);
        let (_, first) = write(&recovered, 0, Gpr::Rax);
        let (_, result) = write(&recovered, 2, Gpr::Rax);
        assert_ne!(first.class, result.class);
        assert!(first.uses.contains(&Use::Instruction(2)));
        assert!(!first.uses.contains(&Use::Instruction(3)));
        assert!(result.uses.contains(&Use::Instruction(3)));
        assert!(
            write(&recovered, 1, Gpr::Rbx)
                .1
                .uses
                .contains(&Use::Instruction(4))
        );
    }

    #[test]
    fn narrow_writes_preserve_the_parent_class_and_full_writes_replace_it() {
        let recovered = vars(&[
            0x89, 0xc8, 0xb0, 1, 0x66, 0xb8, 2, 0, // mov eax,ecx; mov al,1; mov ax,2
            0x89, 0xc2, 0x89, 0xd8, 0xc3, // mov edx,eax; mov eax,ebx; ret
        ]);
        let (_, initial) = write(&recovered, 0, Gpr::Rax);
        let (_, low_byte) = write(&recovered, 1, Gpr::Rax);
        let (_, low_word) = write(&recovered, 2, Gpr::Rax);
        let (_, new_value) = write(&recovered, 4, Gpr::Rax);
        assert_eq!(initial.class, low_byte.class);
        assert_eq!(initial.class, low_word.class);
        assert_ne!(initial.class, new_value.class);
        assert!(low_word.uses.contains(&Use::Instruction(3)));
    }

    #[test]
    fn read_flags_phi_is_retained_without_inventing_predecessor_flags() {
        let recovered = vars(&[
            0x85, 0xc9, 0x74, 5, // test ecx,ecx; je other
            0x83, 0xfa, 1, 0xeb, 3, // cmp edx,1; jmp join
            0x83, 0xfa, 2, // other: cmp edx,2
            0x0f, 0x94, 0xc0, 0xc3, // join: sete al; ret
        ]);
        let phi = phi(&recovered, 5, Column::Flags);
        assert!(phi.incomplete && phi.incoming.is_empty());
        assert_eq!(
            recovered.definitions[phi.definition].uses,
            [Use::Instruction(5)]
        );
        assert_eq!(recovered.diagnostics, [Diagnostic::FlagPhi { at: 5 }]);
        assert_eq!(recovered.diagnostics[0].code(), "vars.flag_phi");
    }

    #[test]
    fn ten_thousand_straight_line_instructions_fit_the_default_budget() {
        let mut code = [0x89, 0xc8].repeat(9999);
        code.push(0xc3);
        let function = lift(&code);
        assert_eq!(function.instructions.len(), 10_000);
        let recovered = recover(&function, DEFAULT_WORK, NEVER).unwrap();
        assert!(recovered.diagnostics.is_empty() && recovered.phis.is_empty());
        assert_eq!(
            recovered
                .definitions
                .iter()
                .filter(
                    |d| d.column == Column::Register(Gpr::Rax) && matches!(d.site, Site::Write(_))
                )
                .count(),
            9999
        );
    }

    #[test]
    fn budget_exhaustion_discards_tentative_merges_and_cancellation_returns_an_error() {
        let function = lift(DIAMOND);
        let limited = recover(&function, 50, NEVER).unwrap();
        assert_eq!(limited.diagnostics, [Diagnostic::Budget]);
        assert_eq!(limited.diagnostics[0].code(), "vars.budget");
        assert!(
            limited
                .definitions
                .iter()
                .enumerate()
                .all(|(id, value)| id == value.class && value.alias.is_none())
        );
        let cancelled = || true;
        assert!(recover(&function, DEFAULT_WORK, Cancellation::new(&cancelled)).is_err());
    }
}
