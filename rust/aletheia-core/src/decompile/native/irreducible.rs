use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::{IrreducibleEntry, IrreducibleFlow, IrreducibleRegion};
use crate::ir::flow::Layout;

const MAX_WORK: usize = 500_000;

#[derive(Default)]
pub(super) struct Scan {
    pub(super) report: IrreducibleFlow,
    pub(super) explicit: Vec<usize>,
}

pub(super) fn analyze(layout: &Layout<'_>, cancel: Cancellation<'_>) -> Result<Scan, Cancelled> {
    scan(layout, cancel, MAX_WORK)
}

fn scan(layout: &Layout<'_>, cancel: Cancellation<'_>, limit: usize) -> Result<Scan, Cancelled> {
    let mut result = Scan::default();
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(result);
    };
    let count = layout.function.instructions.len();
    let mut budget = Budget {
        remaining: limit,
        cancel,
    };
    let mut reachable = vec![false; count];
    let mut pending = vec![entry];
    let mut nodes = Vec::new();
    reachable[entry] = true;
    while let Some(at) = pending.pop() {
        let children = layout.successors(at);
        if !budget.charge(children.len() + 1)? {
            result.report.scan_limited = true;
            return Ok(result);
        }
        nodes.push(at);
        for &next in children {
            if !reachable[next] {
                reachable[next] = true;
                pending.push(next);
            }
        }
    }

    let mut states = vec![Visit::Outside; count];
    let mut in_component = vec![false; count];
    let mut scopes = vec![nodes];
    'scope: while let Some(nodes) = scopes.pop() {
        let Some(components) = components(layout, &nodes, &mut states, &mut budget)? else {
            result.report.scan_limited = true;
            break;
        };
        for mut component in components {
            for &at in &component {
                in_component[at] = true;
            }
            let mut entries = Vec::new();
            for &at in &component {
                let incoming = &layout.predecessors[at];
                if !budget.charge(incoming.len() + 1)? {
                    result.report.scan_limited = true;
                    break 'scope;
                }
                let outside: Vec<_> = incoming
                    .iter()
                    .copied()
                    .filter(|&from| reachable[from] && !in_component[from])
                    .map(|from| layout.va(from))
                    .collect();
                if at == entry || !outside.is_empty() {
                    entries.push((
                        at,
                        IrreducibleEntry {
                            address: layout.va(at),
                            predecessors: outside,
                            function_entry: at == entry,
                        },
                    ));
                }
            }
            for &at in &component {
                in_component[at] = false;
            }
            match entries.as_slice() {
                [(header, _)] if component.len() > 2 => {
                    // Removing the only entry exposes cycles nested under it.
                    component.retain(|at| at != header);
                    scopes.push(component);
                }
                [_, _, ..] => {
                    entries.sort_unstable_by_key(|(at, _)| *at);
                    result.report.regions.push(IrreducibleRegion {
                        start_address: layout.va(*component.iter().min().unwrap()),
                        instruction_count: component.len(),
                        entries: entries.into_iter().map(|(_, entry)| entry).collect(),
                    });
                    result.explicit.extend(component);
                }
                _ => {}
            }
        }
    }
    result
        .report
        .regions
        .sort_unstable_by_key(|region| region.start_address);
    result.explicit.sort_unstable();
    Ok(result)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Visit {
    Outside,
    Open,
    Forward,
    Reverse,
}

/// Iterative Kosaraju traversal over an induced subgraph. Only multi-node
/// components can have more than one entry or enclose such a component.
fn components(
    layout: &Layout<'_>,
    nodes: &[usize],
    states: &mut [Visit],
    budget: &mut Budget<'_>,
) -> Result<Option<Vec<Vec<usize>>>, Cancelled> {
    for &node in nodes {
        states[node] = Visit::Open;
    }
    let mut order = Vec::new();
    let mut path = Vec::new();
    for &root in nodes {
        if states[root] != Visit::Open {
            continue;
        }
        if !budget.charge(layout.successors(root).len() + 1)? {
            return Ok(None);
        }
        states[root] = Visit::Forward;
        path.push((root, layout.successors(root).iter()));
        while let Some((at, edges)) = path.last_mut() {
            if let Some(&next) = edges.next() {
                if states[next] == Visit::Open {
                    if !budget.charge(layout.successors(next).len() + 1)? {
                        return Ok(None);
                    }
                    states[next] = Visit::Forward;
                    path.push((next, layout.successors(next).iter()));
                }
            } else {
                order.push(*at);
                path.pop();
            }
        }
    }
    let mut result = Vec::new();
    let mut stack = Vec::new();
    for root in order.into_iter().rev() {
        if states[root] != Visit::Forward {
            continue;
        }
        let mut members = Vec::new();
        states[root] = Visit::Reverse;
        stack.push(root);
        while let Some(at) = stack.pop() {
            let incoming = &layout.predecessors[at];
            if !budget.charge(incoming.len() + 1)? {
                return Ok(None);
            }
            members.push(at);
            for &from in incoming {
                if states[from] == Visit::Forward {
                    states[from] = Visit::Reverse;
                    stack.push(from);
                }
            }
        }
        if members.len() > 1 {
            result.push(members);
        }
    }
    for &node in nodes {
        states[node] = Visit::Outside;
    }
    Ok(Some(result))
}

struct Budget<'a> {
    remaining: usize,
    cancel: Cancellation<'a>,
}

impl Budget<'_> {
    fn charge(&mut self, amount: usize) -> Result<bool, Cancelled> {
        self.cancel.check()?;
        if let Some(remaining) = self.remaining.checked_sub(amount) {
            self.remaining = remaining;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
