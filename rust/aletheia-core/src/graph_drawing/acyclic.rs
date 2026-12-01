use crate::cancellation::{Cancellation, Cancelled};

#[derive(Clone, Copy)]
pub(super) struct Arc {
    pub(super) from: usize,
    pub(super) to: usize,
    pub(super) back: bool,
}

pub(super) struct Dag {
    /// Each arc retains the index of its original edge in the sorted input.
    pub(super) arcs: Vec<Arc>,
    pub(super) outgoing: Vec<Vec<usize>>,
    pub(super) order: Vec<usize>,
}

pub(super) fn orient(
    nodes: usize,
    edges: &[[usize; 2]],
    cancel: Cancellation<'_>,
) -> Result<Dag, Cancelled> {
    let mut original = vec![Vec::new(); nodes];
    let mut arcs = Vec::with_capacity(edges.len());
    for (index, &[from, to]) in edges.iter().enumerate() {
        original[from].push(index);
        arcs.push(Arc {
            from,
            to,
            back: false,
        });
    }
    // 0 is unseen, 1 is on the DFS stack, and 2 is finished.
    let mut state = vec![0; nodes];
    let mut order = Vec::with_capacity(nodes);
    let mut work = Vec::new();
    for start in 0..nodes {
        if state[start] != 0 {
            continue;
        }
        state[start] = 1;
        work.push((start, 0));
        while let Some((from, next)) = work.last_mut() {
            cancel.check()?;
            let Some(&index) = original[*from].get(*next) else {
                state[*from] = 2;
                order.push(*from);
                work.pop();
                continue;
            };
            *next += 1;
            let arc = &mut arcs[index];
            match state[arc.to] {
                0 => {
                    state[arc.to] = 1;
                    work.push((arc.to, 0));
                }
                1 => {
                    arc.back = true;
                    std::mem::swap(&mut arc.from, &mut arc.to);
                }
                _ => {}
            }
        }
    }
    order.reverse();
    let mut outgoing = vec![Vec::new(); nodes];
    for (index, arc) in arcs.iter().enumerate() {
        if arc.from != arc.to {
            outgoing[arc.from].push(index);
        }
    }
    Ok(Dag {
        arcs,
        outgoing,
        order,
    })
}
