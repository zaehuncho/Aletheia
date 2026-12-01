use aletheia_core::arm64;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub entry: String,
    pub rows: Vec<Row>,
    pub warnings: Vec<String>,
    pub block_count: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Row {
    pub address: String,
    pub file_offset: String,
    pub bytes: String,
    pub mnemonic: String,
    pub operands: String,
    pub target: Option<String>,
    pub effect: String,
}

impl Report {
    pub(crate) fn from_analysis(analysis: arm64::Analysis) -> Result<Self, String> {
        let hex = |value| format!("{value:#x}");
        let rows = analysis
            .disassembly
            .instructions
            .into_iter()
            .zip(analysis.effects)
            .map(|(instruction, effect)| {
                let effect_text = serde_json::to_string_pretty(&effect.effect)
                    .map_err(|error| error.to_string())?;
                Ok(Row {
                    address: hex(instruction.address),
                    file_offset: hex(effect.file_offset),
                    bytes: instruction
                        .bytes
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect(),
                    mnemonic: instruction.mnemonic,
                    operands: instruction.op_str,
                    target: instruction.target.map(hex),
                    effect: effect_text,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Self {
            entry: hex(analysis.entry_va),
            rows,
            warnings: analysis.warnings,
            block_count: analysis.blocks.len(),
        })
    }
}
