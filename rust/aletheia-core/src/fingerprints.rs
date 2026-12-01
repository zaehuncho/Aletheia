//! Versioned shape evidence for supported original Win64 functions.

use crate::analysis::{AnalysisError, AnalysisSnapshot, DisasmView};
use crate::cancellation::Cancellation;
use crate::ir::{Function, Operation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_FUNCTIONS: usize = 64;
pub const MAX_INSTRUCTIONS: u32 = 256;
const MAX_GRAPH_EDGES: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fingerprint {
    pub rva: u32,
    pub ir_sha256: String,
    pub cfg_sha256: String,
    /// Sorted multisets. Multiplicity distinguishes repeated effects or edges.
    pub ir_features: Vec<String>,
    pub cfg_features: Vec<String>,
    pub operations: usize,
    pub blocks: usize,
    pub edges: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OmissionReason {
    UnmappedEntry,
    DecodeFailed,
    PartialTraversal,
    UnsupportedEffects,
    IncompleteGraph,
    FeatureLimit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Omission {
    pub rva: u32,
    pub reason: OmissionReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Index {
    pub schema_version: u32,
    pub fingerprints: Vec<Fingerprint>,
    pub skipped: Vec<Omission>,
    pub omitted_by_limit: usize,
}

pub fn index(
    snapshot: &AnalysisSnapshot,
    rvas: &[u32],
    cancel: Cancellation<'_>,
) -> Result<Index, AnalysisError> {
    cancel.check()?;
    if !snapshot.pe.ok {
        return Err(AnalysisError::InvalidPe(
            snapshot.pe.error.clone().unwrap_or_default(),
        ));
    }
    if snapshot.pe.machine != 0x8664 {
        return Err(AnalysisError::UnsupportedIrMachine(snapshot.pe.machine));
    }
    let addresses: BTreeSet<_> = rvas.iter().copied().collect();
    let mut result = Index {
        schema_version: SCHEMA_VERSION,
        fingerprints: Vec::new(),
        skipped: Vec::new(),
        omitted_by_limit: addresses.len().saturating_sub(MAX_FUNCTIONS),
    };
    for rva in addresses.into_iter().take(MAX_FUNCTIONS) {
        cancel.check()?;
        let fingerprint = if rva == 0 || !snapshot.has_file_backed_code_at(rva) {
            Err(OmissionReason::UnmappedEntry)
        } else {
            match snapshot.fingerprint_function(rva, MAX_INSTRUCTIONS, cancel) {
                Ok((view, function)) => from_view(rva, &view, &function, MAX_GRAPH_EDGES),
                Err(cancelled @ AnalysisError::Cancelled(_)) => return Err(cancelled),
                Err(_) => Err(OmissionReason::DecodeFailed),
            }
        };
        match fingerprint {
            Ok(record) => result.fingerprints.push(record),
            Err(reason) => result.skipped.push(Omission { rva, reason }),
        }
    }
    cancel.check()?;
    Ok(result)
}

pub(crate) fn from_view(
    rva: u32,
    view: &DisasmView,
    function: &Function,
    edge_limit: usize,
) -> Result<Fingerprint, OmissionReason> {
    if view.base_rva != rva
        || !view.diagnostics.complete
        || view.diagnostics.invalid_instructions != 0
    {
        return Err(OmissionReason::PartialTraversal);
    }
    if function
        .instructions
        .iter()
        .any(|instruction| matches!(instruction.operation, Operation::Unknown { .. }))
    {
        return Err(OmissionReason::UnsupportedEffects);
    }
    let operations: BTreeMap<_, _> = function
        .instructions
        .iter()
        .map(|item| (item.source.va, item))
        .collect();
    let blocks: BTreeMap<_, _> = view
        .blocks
        .iter()
        .map(|block| (block.start, block))
        .collect();
    let mut order = vec![function.entry_va];
    let mut positions = BTreeMap::from([(function.entry_va, 0)]);
    let mut graph = Vec::new();
    let mut effects = Vec::new();
    let mut edge_count = 0;
    for cursor in 0..blocks.len() {
        let Some(&address) = order.get(cursor) else {
            break;
        };
        let block = blocks
            .get(&address)
            .ok_or(OmissionReason::IncompleteGraph)?;
        let instructions = block
            .instructions
            .iter()
            .map(|va| operations.get(va).copied())
            .collect::<Option<Vec<_>>>()
            .ok_or(OmissionReason::IncompleteGraph)?;
        let last = instructions.last().ok_or(OmissionReason::IncompleteGraph)?;
        let successors = function.successors(last);
        if successors.unresolved {
            return Err(OmissionReason::IncompleteGraph);
        }
        let mut edges = Vec::new();
        for target in successors.addresses() {
            edge_count += 1;
            if edge_count > edge_limit {
                return Err(OmissionReason::FeatureLimit);
            }
            if !blocks.contains_key(&target) {
                return Err(OmissionReason::IncompleteGraph);
            }
            let position = *positions.entry(target).or_insert_with(|| {
                let position = order.len();
                order.push(target);
                position
            });
            edges.push(position);
        }
        graph.push((operation_kind(&last.operation), edges));
        effects.push(
            instructions
                .into_iter()
                .filter(|item| !matches!(item.operation, Operation::Nop))
                .map(|item| operation_hash(&item.operation))
                .collect::<Vec<_>>(),
        );
    }
    if graph.is_empty() || graph.len() != blocks.len() {
        return Err(OmissionReason::IncompleteGraph);
    }
    let mut indegrees = vec![0usize; graph.len()];
    for (_, targets) in &graph {
        for &target in targets {
            indegrees[target] += 1;
        }
    }
    let shapes: Vec<_> = graph
        .iter()
        .zip(indegrees)
        .map(|((end, targets), incoming)| (*end, incoming, targets.len()))
        .collect();
    let mut cfg_features = Vec::new();
    for (source, (_, targets)) in graph.iter().enumerate() {
        cfg_features.push(feature_hash(&("node", shapes[source])));
        for (arm, &target) in targets.iter().enumerate() {
            cfg_features.push(feature_hash(&("edge", shapes[source], arm, shapes[target])));
        }
    }
    let mut ir_features = Vec::new();
    for block in &effects {
        for effect in block {
            ir_features.push(effect[..16].to_owned());
        }
        for pair in block.windows(2) {
            ir_features.push(feature_hash(&("adjacent", pair)));
        }
    }
    ir_features.sort_unstable();
    cfg_features.sort_unstable();
    Ok(Fingerprint {
        rva,
        ir_sha256: digest(&effects),
        cfg_sha256: digest(&graph),
        ir_features,
        cfg_features,
        operations: effects.iter().map(Vec::len).sum(),
        blocks: graph.len(),
        edges: edge_count,
    })
}

fn operation_kind(op: &Operation) -> &'static str {
    match op {
        Operation::Branch { .. } => "branch",
        Operation::Jump { .. } => "jump",
        Operation::Return { .. } => "return",
        Operation::Call { .. } => "call",
        _ => "linear",
    }
}

pub(crate) fn operation_hash(operation: &Operation) -> String {
    let mut value = serde_json::to_value(operation).expect("IR operation serializes");
    normalize(&mut value);
    // Preserve the version 1 key order when a dependency enables preserve_order.
    value.sort_all_objects();
    digest(&value)
}

fn normalize(value: &mut Value) {
    if let Value::Object(fields) = value {
        for key in [
            "va",
            "target_va",
            "fallthrough_va",
            "return_va",
            "direct_target",
        ] {
            fields.remove(key);
        }
        // The typed IR represents RIP-relative effective addresses as constants.
        // Address-free memory operands retain their width but normalize the address.
        if fields.get("base").is_some_and(Value::is_null)
            && fields.get("index").is_some_and(Value::is_null)
        {
            fields.remove("displacement");
        }
        for field in fields.values_mut() {
            normalize(field);
        }
    }
}

pub(crate) fn digest(value: &impl Serialize) -> String {
    let bytes = serde_json::to_vec(value).expect("fingerprint features serialize");
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn feature_hash(value: &impl Serialize) -> String {
    digest(value)[..16].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pe_builder::{CODE, PeBuilder};

    #[test]
    fn v1_index_golden() {
        let mut code = vec![0xcc; 0x20];
        code[..19].copy_from_slice(&[
            0xb8, 0x2a, 0, 0, 0, // mov eax,42
            0x83, 0xf8, 0x2a, // cmp eax,42
            0x74, 0x06, // je return_zero
            0xb8, 0x01, 0, 0, 0, 0xc3, // return 1
            0x31, 0xc0, 0xc3, // return_zero
        ]);
        code.extend([0xf3, 0xa5, 0xc3]); // rep movsd remains unsupported
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &code, CODE);
        builder.entry(text, 0);
        let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);
        let report = index(&snapshot, &[0x2000, 0x1020, 0x1000], Cancellation::NEVER).unwrap();
        const GOLDEN: &str = concat!(
            r#"{"schema_version":1,"fingerprints":[{"rva":4096,"#,
            r#""ir_sha256":"c3c2392f121846c8487c20c45f5537903895b5f1325687e927a961c564b4435e","#,
            r#""cfg_sha256":"30fe684e0befc95a72554e7ca15116edb191ff71406fa7535ee7a93df3f9aece","#,
            r#""ir_features":["0a1e40a69298ddc9","131b6613329fd15d","224ede4893cbd04e","2362527df5461f55","#,
            r#""50c84e4afc767349","579de605d4305c11","579de605d4305c11","a23e7da8aee41401","#,
            r#""b74460072cb855b4","bb633ccc62a656b0","d019660c33d96d19"],"#,
            r#""cfg_features":["a7695332e7092eb2","b643ebc5c4168263","bc4f062db023bef0","#,
            r#""ffc94d6e3b2150dc","ffc94d6e3b2150dc"],"operations":7,"blocks":3,"edges":2}],"#,
            r#""skipped":[{"rva":4128,"reason":"unsupported_effects"},{"rva":8192,"reason":"unmapped_entry"}],"omitted_by_limit":0}"#,
        );
        assert_eq!(serde_json::to_string(&report).unwrap(), GOLDEN);
    }
}
