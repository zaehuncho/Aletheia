//! Static A64 instruction analysis and source-mapped integer effects.

mod lift;

use crate::disasm::{self, BasicBlock, DisassemblyResult};
use crate::ir::Source;
use crate::{analysis, cancellation::Cancellation};
use exarmo_aarch64::{BranchKind, Instruction, Operand, decode_word};
use serde::Serialize;

pub use lift::{
    Address, BinaryOp, Condition, Effect, Memory, Predicate, Register, RegisterName, Shift, Target,
    Value, Writeback,
};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub schema_version: u32,
    pub entry_va: u64,
    pub disassembly: DisassemblyResult,
    pub blocks: Vec<BasicBlock>,
    pub effects: Vec<LocatedEffect>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocatedEffect {
    pub source: Source,
    pub file_offset: u64,
    pub effect: Effect,
}

pub(crate) fn analyze(
    regions: &[disasm::CodeRegion<'_>],
    entry_va: u64,
    count: u32,
    follow_calls: bool,
    mut warnings: Vec<String>,
    locate: impl Fn(u64) -> Option<(Option<u32>, u64)>,
    cancel: Cancellation<'_>,
) -> Result<Analysis, analysis::AnalysisError> {
    if !entry_va.is_multiple_of(4) {
        return Err(analysis::AnalysisError::UnalignedArm64Address(entry_va));
    }
    let count = count.clamp(1, analysis::MAX_INSTRUCTION_COUNT) as usize;
    let limits = disasm::DisassemblyLimits {
        max_instructions: count,
        max_decode_attempts: count * 4,
        max_work_items: count * 4 + 64,
        follow_calls,
    };
    let disassembly = disasm::disassemble_arm64_regions(regions, &[entry_va], limits, cancel)?;
    let diagnostics = &disassembly.diagnostics;
    match diagnostics.stop_reason {
        Some(disasm::DisassemblyStopReason::InvalidRegion) => {
            return Err(analysis::AnalysisError::InvalidMapping);
        }
        Some(disasm::DisassemblyStopReason::AddressOverflow) => {
            return Err(analysis::AnalysisError::AddressOverflow);
        }
        Some(reason) => warnings.push(format!(
            "ARM64 traversal stopped at {reason:?} after {} instructions.",
            disassembly.instructions.len()
        )),
        None => {}
    }
    if diagnostics.invalid_instructions > 0 {
        warnings.push(format!(
            "{} invalid or truncated ARM64 instruction(s) ended a path.",
            diagnostics.invalid_instructions
        ));
    }
    if diagnostics.out_of_range_targets > 0 {
        warnings.push(format!(
            "{} direct target(s) were outside the mapped ARM64 executable bytes.",
            diagnostics.out_of_range_targets
        ));
    }
    let mut effects = Vec::with_capacity(disassembly.instructions.len());
    let mut unsupported = 0;
    for row in &disassembly.instructions {
        cancel.check()?;
        let bytes: [u8; 4] = row
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| analysis::AnalysisError::InvalidMapping)?;
        let (rva, file_offset) =
            locate(row.address).ok_or(analysis::AnalysisError::InvalidMapping)?;
        let effect = effect(bytes, row.address);
        unsupported += usize::from(matches!(effect, Effect::Unsupported { .. }));
        effects.push(LocatedEffect {
            source: Source {
                va: row.address,
                rva,
                byte_len: 4,
            },
            file_offset,
            effect,
        });
    }
    if unsupported > 0 {
        warnings.push(format!(
            "{unsupported} ARM64 instruction(s) have effects outside the supported integer IR."
        ));
    }
    let blocks = disasm::build_cfg_with_leaders(&disassembly.instructions, [entry_va]);
    Ok(Analysis {
        schema_version: SCHEMA_VERSION,
        entry_va,
        disassembly,
        blocks,
        effects,
        warnings,
    })
}

pub(crate) fn instruction(address: u64, bytes: [u8; 4]) -> Option<disasm::Instruction> {
    if !address.is_multiple_of(4) {
        return None;
    }
    let decoded = decode_word(u32::from_le_bytes(bytes)).ok()?;
    let at = decoded.at(address);
    let text = at.to_string();
    let (mnemonic, operands) = text.split_once('\t').unwrap_or((&text, ""));
    let branch = at.branch();
    let target = branch
        .kind
        .names_target()
        .then(|| label(&decoded, address))
        .flatten();
    let conditional = branch.conditional && !unconditional_flags(&decoded);
    let data_target = (branch.kind == BranchKind::None)
        .then(|| label(&decoded, address))
        .flatten();
    Some(disasm::Instruction {
        address,
        size: 4,
        mnemonic: mnemonic.into(),
        op_str: operands.into(),
        bytes: bytes.into(),
        target,
        is_call: matches!(
            branch.kind,
            BranchKind::DirectCall | BranchKind::IndirectCall | BranchKind::SystemCall
        ),
        is_direct_near_call: branch.kind == BranchKind::DirectCall,
        is_direct_near_jump: branch.kind == BranchKind::Direct,
        data_target,
        is_ret: matches!(
            branch.kind,
            BranchKind::Return | BranchKind::ExceptionReturn
        ),
        is_jmp: matches!(
            branch.kind,
            BranchKind::Direct | BranchKind::Indirect | BranchKind::Exception | BranchKind::Halt
        ) && !conditional,
        is_cond_jmp: conditional
            && matches!(branch.kind, BranchKind::Direct | BranchKind::Indirect),
    })
}

fn unconditional_flags(decoded: &Instruction) -> bool {
    decoded.operands().as_slice().iter().any(|operand| {
        matches!(
            operand,
            Operand::Cond(exarmo_aarch64::Cond::Al | exarmo_aarch64::Cond::Nv)
        )
    })
}

fn label(decoded: &Instruction, address: u64) -> Option<u64> {
    decoded
        .operands()
        .as_slice()
        .iter()
        .find_map(|operand| match *operand {
            Operand::Label { offset, pc } => pc.at(address).checked_add_signed(offset),
            _ => None,
        })
}

pub(crate) fn effect(bytes: [u8; 4], address: u64) -> Effect {
    let Ok(decoded) = decode_word(u32::from_le_bytes(bytes)) else {
        return Effect::Unsupported {
            encoding: "invalid".into(),
        };
    };
    if !decoded.unpredictable()
        && let Some(effect) = lift::lift(&decoded, address)
    {
        return effect;
    }
    Effect::Unsupported {
        encoding: decoded.encoding().name().into(),
    }
}
