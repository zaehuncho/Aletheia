use aletheia_core::analysis::drcov;
use serde::{Deserialize, Serialize};

pub(crate) const FUNCTION_BUDGET: u32 = 400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Request {
    pub addr: u64,
    pub log_path: String,
    pub module_id: u16,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Report {
    pub sample_sha256: String,
    pub coverage_sha256: String,
    pub module_id: u16,
    pub reported_module_path: String,
    pub recorded_image_base: String,
    pub unmatched_record_count: usize,
    pub executed_blocks: Vec<Block>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Block {
    pub start_va: u64,
    pub end_va: u64,
}

impl From<drcov::Overlay> for Report {
    fn from(overlay: drcov::Overlay) -> Self {
        Self {
            sample_sha256: overlay.sample_sha256,
            coverage_sha256: overlay.coverage_sha256,
            module_id: overlay.module_id,
            reported_module_path: overlay.reported_module_path,
            recorded_image_base: format!("{:#x}", overlay.recorded_image_base),
            unmatched_record_count: overlay.unmatched_record_count,
            executed_blocks: overlay
                .executed_blocks
                .into_iter()
                .map(|block| Block {
                    start_va: block.start_va,
                    end_va: block.end_va,
                })
                .collect(),
        }
    }
}
