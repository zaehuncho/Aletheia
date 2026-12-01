use super::{Budget, Error};

#[derive(Debug, Clone, Copy)]
enum Visit {
    Outside,
    Unseen,
    Active { discovery: usize },
    Finished,
}

struct Frame<'g> {
    at: usize,
    successors: std::slice::Iter<'g, usize>,
    low: usize,
}

/// Iterative Tarjan SCC search over an induced subgraph. Membership storage
/// is reused between scopes when an outer header is removed.
pub(super) struct Components {
    visited: Vec<Visit>,
    active: Vec<usize>,
}

impl Components {
    pub(super) fn new(count: usize) -> Self {
        Self {
            visited: vec![Visit::Outside; count],
            active: Vec::new(),
        }
    }

    pub(super) fn find<'g>(
        &mut self,
        scope: &[usize],
        outgoing: impl Fn(usize) -> &'g [usize],
        budget: &mut Budget<'_>,
    ) -> Result<Vec<Vec<usize>>, Error> {
        budget.take(scope.len())?;
        for &at in scope {
            self.visited[at] = Visit::Unseen;
        }
        let mut order = 0;
        let mut stack = Vec::new();
        let mut components = Vec::new();
        for &root in scope {
            budget.take(1)?;
            if !matches!(self.visited[root], Visit::Unseen) {
                continue;
            }
            self.discover(root, &outgoing, &mut stack, &mut order);
            while let Some(frame) = stack.last_mut() {
                budget.take(1)?;
                if let Some(&next) = frame.successors.next() {
                    match self.visited[next] {
                        Visit::Unseen => self.discover(next, &outgoing, &mut stack, &mut order),
                        Visit::Active { discovery } => frame.low = frame.low.min(discovery),
                        Visit::Outside | Visit::Finished => {}
                    }
                    continue;
                }
                let Frame { at, low, .. } = stack.pop().expect("the DFS frame is present");
                if let Visit::Active { discovery } = self.visited[at]
                    && low == discovery
                {
                    let mut members = Vec::new();
                    loop {
                        budget.take(1)?;
                        let member = self
                            .active
                            .pop()
                            .expect("the component root is on the SCC stack");
                        self.visited[member] = Visit::Finished;
                        members.push(member);
                        if member == at {
                            break;
                        }
                    }
                    components.push(members);
                }
                if let Some(parent) = stack.last_mut() {
                    parent.low = parent.low.min(low);
                }
            }
        }
        budget.take(scope.len())?;
        for &at in scope {
            self.visited[at] = Visit::Outside;
        }
        Ok(components)
    }

    fn discover<'g>(
        &mut self,
        at: usize,
        outgoing: &impl Fn(usize) -> &'g [usize],
        stack: &mut Vec<Frame<'g>>,
        order: &mut usize,
    ) {
        let discovery = *order;
        *order += 1;
        self.visited[at] = Visit::Active { discovery };
        self.active.push(at);
        stack.push(Frame {
            at,
            successors: outgoing(at).iter(),
            low: discovery,
        });
    }
}
