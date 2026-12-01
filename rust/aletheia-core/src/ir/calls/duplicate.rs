//! Synchronized backward proof for XMM/GPR bit copies at Win64 calls.

use super::super::flow::written_register;
use super::super::frame::{ARG_REGS, VOLATILE_REGS, xmm_low_inputs};
use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicatedScalarArgument {
    pub call: Source,
    pub position: u8,
    pub xmm: Xmm,
    pub gpr: Register,
    pub width: ScalarWidth,
    pub transfers: Vec<Source>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    Gpr(Gpr),
    Xmm(Xmm),
}

impl Lane {
    fn key(self) -> usize {
        match self {
            Self::Gpr(register) => register as usize,
            Self::Xmm(register) => 16 + register as usize,
        }
    }
}

type XmmInputs = [[Option<Xmm>; 2]; Xmm::ALL.len()];

pub(super) fn arguments(
    layout: &Layout<'_>,
    ssa: &Ssa,
    cancel: Cancellation<'_>,
) -> Result<Vec<DuplicatedScalarArgument>, Cancelled> {
    let mut results = Vec::new();
    let mut xmm_inputs = BTreeMap::new();
    let instructions = &layout.function.instructions;
    let sites = instructions
        .iter()
        .enumerate()
        .filter(|(index, instruction)| {
            matches!(instruction.operation, Operation::Call { .. })
                && ssa.register(*index, Gpr::Rsp).is_some()
        });
    for (index, instruction) in sites.take(MAX_SITES) {
        for (position, (gpr, xmm)) in ARG_REGS.into_iter().zip(Xmm::ALL).enumerate() {
            for (width, part) in [
                (ScalarWidth::W64, RegisterPart::Full64),
                (ScalarWidth::W32, RegisterPart::Low32),
            ] {
                let mut proof = Proof {
                    layout,
                    ssa,
                    width,
                    cancel,
                    xmm_inputs: &mut xmm_inputs,
                    budget: MAX_DEFINITION_EDGES,
                    visited: BTreeMap::new(),
                    transfers: BTreeSet::new(),
                };
                if proof.equal_before(index, Lane::Xmm(xmm), Lane::Gpr(gpr))?
                    && !proof.transfers.is_empty()
                {
                    results.push(DuplicatedScalarArgument {
                        call: instruction.source,
                        position: (position + 1) as u8,
                        xmm,
                        gpr: Register { parent: gpr, part },
                        width,
                        transfers: proof
                            .transfers
                            .into_iter()
                            .map(|transfer| instructions[transfer].source)
                            .collect(),
                    });
                    break;
                }
            }
        }
    }
    Ok(results)
}

struct Proof<'a, 'image, 'cancel> {
    layout: &'a Layout<'image>,
    ssa: &'a Ssa,
    width: ScalarWidth,
    cancel: Cancellation<'cancel>,
    xmm_inputs: &'a mut BTreeMap<usize, XmmInputs>,
    budget: usize,
    visited: BTreeMap<(usize, usize, usize), bool>,
    transfers: BTreeSet<usize>,
}

impl Proof<'_, '_, '_> {
    fn equal_before(&mut self, index: usize, left: Lane, right: Lane) -> Result<bool, Cancelled> {
        self.cancel.check()?;
        if left == right {
            return Ok(true);
        }
        let key = (index, left.key(), right.key());
        if let Some(&complete) = self.visited.get(&key) {
            // A re-entry along the active proof path cannot establish equality.
            return Ok(complete);
        }
        let predecessors = &self.layout.predecessors[index];
        let Some(budget) = self.budget.checked_sub(predecessors.len() + 1) else {
            return Ok(false);
        };
        self.budget = budget;
        if self.layout.va(index) == self.layout.function.entry_va {
            return Ok(false);
        }
        self.visited.insert(key, false);
        let mut reachable = false;
        for &previous in predecessors {
            if self.ssa.register_after(previous, Gpr::Rsp).is_none() {
                continue;
            }
            reachable = true;
            let Some(prior_left) = self.before(previous, left) else {
                return Ok(false);
            };
            let Some(prior_right) = self.before(previous, right) else {
                return Ok(false);
            };
            if !self.equal_before(previous, prior_left, prior_right)? {
                return Ok(false);
            }
        }
        self.visited.insert(key, reachable);
        Ok(reachable)
    }

    fn before(&mut self, index: usize, lane: Lane) -> Option<Lane> {
        let instruction = &self.layout.function.instructions[index];
        let operation = &instruction.operation;
        let bits = self.width.width().bits();
        if matches!(operation, Operation::Unknown { .. }) {
            return None;
        }
        match lane {
            Lane::Xmm(register) => {
                if let Operation::BitsToXmm {
                    destination,
                    source: Location::Register { register: source },
                    ..
                } = *operation
                    && destination == register
                    && source.part.width().bits() >= bits
                {
                    self.transfers.insert(index);
                    return Some(Lane::Gpr(source.parent));
                }
                let inputs = self
                    .xmm_inputs
                    .entry(index)
                    .or_insert_with(|| xmm_low_inputs(instruction));
                let [low, high] = inputs[register as usize];
                (bits == 32 || low == high)
                    .then_some(low)
                    .flatten()
                    .map(Lane::Xmm)
            }
            Lane::Gpr(parent) => {
                if matches!(operation, Operation::Call { .. }) && VOLATILE_REGS.contains(&parent)
                    || parent == Gpr::Rsp
                        && matches!(operation, Operation::Push { .. } | Operation::Pop { .. })
                {
                    return None;
                }
                let Some(written) = written_register(operation, parent) else {
                    return Some(lane);
                };
                if written.part.width().bits() < bits {
                    return None;
                }
                match *operation {
                    Operation::XmmToBits { source, .. } => {
                        self.transfers.insert(index);
                        Some(Lane::Xmm(source))
                    }
                    Operation::Move {
                        source:
                            Value::Read {
                                location: Location::Register { register: source },
                            },
                        extend: Extend::None,
                        ..
                    } if source.part.width().bits() >= bits => Some(Lane::Gpr(source.parent)),
                    _ => None,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(bytes: &[u8]) -> Vec<DuplicatedScalarArgument> {
        let entry = 0x1400_01000;
        let decoded = crate::disasm::disassemble_linear(bytes, entry, 64);
        let cancel = Cancellation::NEVER;
        let function = lift_function(None, entry, &decoded, Vec::new(), cancel).unwrap();
        let layout = Layout::new(&function, cancel).unwrap();
        let ssa = Ssa::build(&layout, cancel).unwrap();
        arguments(&layout, &ssa, cancel).unwrap()
    }

    #[test]
    fn proves_calls_on_all_incoming_paths_and_lists_each_bit_transfer() {
        let mut code = [
            0x85, 0xc0, // test eax, eax
            0x74, 0x07, // je alternate
            0x66, 0x48, 0x0f, 0x7e, 0xca, // movq rdx, xmm1
            0xeb, 0x05, // jmp call_site
            0x66, 0x48, 0x0f, 0x7e, 0xca, // alternate: movq rdx, xmm1
            0xe8, 0, 0, 0, 0, // call_site: call
            0xc3,
        ];
        let evidence = analyze(&code);
        let [argument] = evidence.as_slice() else {
            panic!("expected one duplicated pair")
        };
        assert_eq!(argument.position, 2);
        assert_eq!(argument.width, ScalarWidth::W64);
        assert_eq!(argument.transfers.len(), 2);
        code[15] = 0xd2; // Alternate path now takes XMM2.
        assert!(analyze(&code).is_empty());
    }
}
