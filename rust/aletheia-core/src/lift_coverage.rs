//! Bounded, static census of the current PE lifters.

use crate::{
    analysis::{AnalysisError, AnalysisSnapshot, MAX_MAPPED_CODE_BYTES},
    arm64,
    cancellation::{Cancellation, Cancelled},
    disasm::{
        self, CodeRegion, DisassemblyDiagnostics, DisassemblyLimits, DisassemblyResult,
        DisassemblyStopReason, Instruction,
    },
    ir,
};
use iced_x86::{Decoder, DecoderOptions, Register};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifter {
    X86_64,
    Arm64,
    NoLifter,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub lifted: usize,
    pub unknown: usize,
    pub no_lifter: usize,
}

impl Counts {
    pub fn total(self) -> usize {
        self.lifted + self.unknown + self.no_lifter
    }

    fn record(&mut self, verdict: Verdict) {
        match verdict {
            Verdict::Lifted => self.lifted += 1,
            Verdict::Unknown => self.unknown += 1,
            Verdict::NoLifter => self.no_lifter += 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Census {
    pub schema_version: u32,
    pub machine: u16,
    pub lifter: Lifter,
    pub limits_per_pass: DisassemblyLimits,
    pub file_backed_executable_bytes: u64,
    pub mapped_executable_bytes: u64,
    pub catalog_seeds: usize,
    pub mapped_seeds: usize,
    /// All known seeds and executable bytes were in scope and neither pass
    /// stopped at a budget. Unsupported effects remain visible as counts.
    pub complete: bool,
    pub recursive: Scan,
    pub linear: Scan,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Scan {
    pub counts: Counts,
    pub by_mnemonic: BTreeMap<String, Counts>,
    /// One instruction can require multiple CPUID features. ARM64 reports a
    /// single AArch64 bucket because its decoder has no ISA extension tags.
    pub by_isa_extension: BTreeMap<String, Counts>,
    pub by_prefix: BTreeMap<String, Counts>,
    /// Explicit segment overrides. Implicit DS and SS do not enter the totals.
    pub by_segment: BTreeMap<String, Counts>,
    pub diagnostics: DisassemblyDiagnostics,
    pub may_decode_data: bool,
}

#[derive(Clone, Copy)]
enum Verdict {
    Lifted,
    Unknown,
    NoLifter,
}

/// Compare recursive and linear decoding of one immutable PE snapshot.
/// Neither pass executes code. The two passes have independent decode budgets.
pub fn analyze(
    snapshot: &AnalysisSnapshot,
    limits: DisassemblyLimits,
    cancel: Cancellation<'_>,
) -> Result<Census, AnalysisError> {
    cancel.check()?;
    let pe = &snapshot.pe;
    if !pe.ok {
        return Err(AnalysisError::InvalidPe(
            pe.error
                .clone()
                .unwrap_or_else(|| "invalid PE image".into()),
        ));
    }
    let (lifter, bitness) = if pe.machine == 0xaa64 {
        (Lifter::Arm64, None)
    } else {
        let bits = snapshot.instruction_bitness()?;
        let lifter = if bits == 64 {
            Lifter::X86_64
        } else {
            Lifter::NoLifter
        };
        (lifter, Some(bits))
    };

    let executable_bytes = pe
        .sections
        .iter()
        .filter(|section| section.executable)
        .map(|section| u64::from(section.raw_size))
        .sum();
    let (regions, mut warnings) = executable_regions(snapshot, executable_bytes)?;
    let mapped_bytes = regions.iter().map(|region| region.bytes.len() as u64).sum();
    let catalog = &snapshot.function_catalog;
    let mut seeds = Vec::with_capacity(catalog.candidates.len());
    for candidate in &catalog.candidates {
        cancel.check()?;
        let Some(va) = pe.image_base.checked_add(u64::from(candidate.rva)) else {
            continue;
        };
        let at = regions.partition_point(|region| region.base <= va);
        if at != 0 && va - regions[at - 1].base < regions[at - 1].bytes.len() as u64 {
            seeds.push(va);
        }
    }
    let mapped_seeds = seeds.len();
    let catalog_seeds = catalog.candidates.len();
    if mapped_seeds < catalog_seeds {
        warnings.push(format!(
            "{} function catalog seeds were outside the mapped executable bytes.",
            catalog_seeds - mapped_seeds
        ));
    }
    warnings.extend(catalog.warnings.iter().cloned());
    let result = if let Some(bits) = bitness {
        disasm::disassemble_regions_cancellable(&regions, &seeds, bits, limits, cancel)?
    } else {
        disasm::disassemble_arm64_regions(&regions, &seeds, limits, cancel)?
    };
    let mut recursive = Scan::default();
    accumulate(&mut recursive, result, lifter, bitness, cancel)?;
    let linear = sweep(&regions, lifter, bitness, limits, cancel)?;
    let complete = executable_bytes == mapped_bytes
        && catalog_seeds == mapped_seeds
        && catalog.warnings.is_empty()
        && recursive.diagnostics.complete
        && linear.diagnostics.complete;
    Ok(Census {
        schema_version: SCHEMA_VERSION,
        machine: pe.machine,
        lifter,
        limits_per_pass: limits,
        file_backed_executable_bytes: executable_bytes,
        mapped_executable_bytes: mapped_bytes,
        catalog_seeds,
        mapped_seeds,
        complete,
        recursive,
        linear,
        warnings,
    })
}

fn executable_regions(
    snapshot: &AnalysisSnapshot,
    executable_bytes: u64,
) -> Result<(Vec<CodeRegion<'_>>, Vec<String>), AnalysisError> {
    let pe = &snapshot.pe;
    let selected = pe.sections.iter().position(|section| {
        section.executable
            && section.raw_size != 0
            && section.raw_size as usize <= MAX_MAPPED_CODE_BYTES
    });
    let Some(selected) = selected else {
        let warnings = if executable_bytes == 0 {
            Vec::new()
        } else {
            vec![format!(
                "No executable section fits the {MAX_MAPPED_CODE_BYTES}-byte mapped-code budget."
            )]
        };
        return Ok((Vec::new(), warnings));
    };
    let (mut regions, warnings) = snapshot.mapped_regions(selected, MAX_MAPPED_CODE_BYTES)?;
    regions.sort_unstable_by_key(|region| region.base);
    if regions
        .windows(2)
        .any(|pair| pair[1].base - pair[0].base < pair[0].bytes.len() as u64)
    {
        return Err(AnalysisError::InvalidMapping);
    }
    Ok((regions, warnings))
}

fn sweep(
    regions: &[CodeRegion<'_>],
    lifter: Lifter,
    bitness: Option<u32>,
    limits: DisassemblyLimits,
    cancel: Cancellation<'_>,
) -> Result<Scan, Cancelled> {
    let mut scan = Scan {
        may_decode_data: true,
        ..Scan::default()
    };
    for region in regions {
        cancel.check()?;
        let remaining = DisassemblyLimits {
            max_instructions: limits.max_instructions - scan.counts.total(),
            max_decode_attempts: limits.max_decode_attempts - scan.diagnostics.decode_attempts,
            ..limits
        };
        let result = if let Some(bits) = bitness {
            // Core x86 decode and recovery for bad bytes stay identical to the
            // normal linear disassembly view.
            disasm::disassemble_linear_bounded(region.bytes, region.base, bits, remaining)
        } else {
            arm64_sweep(region, remaining, cancel)?
        };
        accumulate(&mut scan, result, lifter, bitness, cancel)?;
        if !scan.diagnostics.complete {
            break;
        }
    }
    Ok(scan)
}

fn arm64_sweep(
    region: &CodeRegion<'_>,
    limits: DisassemblyLimits,
    cancel: Cancellation<'_>,
) -> Result<DisassemblyResult, Cancelled> {
    let mut result = DisassemblyResult::default();
    for (index, bytes) in region.bytes.chunks(4).enumerate() {
        cancel.check()?;
        let stop = if result.instructions.len() >= limits.max_instructions {
            Some(DisassemblyStopReason::InstructionLimit)
        } else if result.diagnostics.decode_attempts >= limits.max_decode_attempts {
            Some(DisassemblyStopReason::DecodeLimit)
        } else {
            None
        };
        if let Some(reason) = stop {
            result.diagnostics.stop_reason = Some(reason);
            result.diagnostics.complete = false;
            break;
        }
        result.diagnostics.decode_attempts += 1;
        let address = region.base + index as u64 * 4;
        if let Some(instruction) = <[u8; 4]>::try_from(bytes)
            .ok()
            .and_then(|bytes| arm64::instruction(address, bytes))
        {
            result.instructions.push(instruction);
        } else {
            result.diagnostics.invalid_instructions += 1;
        }
    }
    Ok(result)
}

fn accumulate(
    scan: &mut Scan,
    result: DisassemblyResult,
    lifter: Lifter,
    bitness: Option<u32>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let diagnostic = result.diagnostics;
    scan.diagnostics.complete &= diagnostic.complete;
    scan.diagnostics.stop_reason = scan.diagnostics.stop_reason.or(diagnostic.stop_reason);
    scan.diagnostics.decode_attempts += diagnostic.decode_attempts;
    scan.diagnostics.work_items += diagnostic.work_items;
    scan.diagnostics.invalid_instructions += diagnostic.invalid_instructions;
    scan.diagnostics.out_of_range_targets += diagnostic.out_of_range_targets;
    for row in &result.instructions {
        cancel.check()?;
        record(scan, row, lifter, bitness);
    }
    Ok(())
}

fn record(scan: &mut Scan, row: &Instruction, lifter: Lifter, bitness: Option<u32>) {
    let verdict = match lifter {
        Lifter::X86_64 if ir::lift_decoded(row).is_some() => Verdict::Lifted,
        Lifter::Arm64
            if <[u8; 4]>::try_from(row.bytes.as_slice())
                .ok()
                .is_some_and(|bytes| {
                    !matches!(
                        arm64::effect(bytes, row.address),
                        arm64::Effect::Unsupported { .. }
                    )
                }) =>
        {
            Verdict::Lifted
        }
        Lifter::NoLifter => Verdict::NoLifter,
        _ => Verdict::Unknown,
    };
    scan.counts.record(verdict);

    let Some(bits) = bitness else {
        scan.by_mnemonic
            .entry(row.mnemonic.clone())
            .or_default()
            .record(verdict);
        scan.by_isa_extension
            .entry("aarch64".into())
            .or_default()
            .record(verdict);
        return;
    };
    let decoded = Decoder::with_ip(bits, &row.bytes, row.address, DecoderOptions::NONE).decode();
    // The mnemonic comes from the opcode, independently of prefixes in the
    // rendered disassembly (for example "rep movsb" or "lock cmpxchg").
    let mnemonic = format!("{:?}", decoded.mnemonic()).to_ascii_lowercase();
    scan.by_mnemonic
        .entry(mnemonic)
        .or_default()
        .record(verdict);
    for feature in decoded.cpuid_features() {
        scan.by_isa_extension
            .entry(format!("{feature:?}"))
            .or_default()
            .record(verdict);
    }
    for (present, prefix) in [
        (decoded.has_lock_prefix(), "lock"),
        (decoded.has_rep_prefix(), "rep"),
        (decoded.has_repne_prefix(), "repne"),
        (decoded.has_xacquire_prefix(), "xacquire"),
        (decoded.has_xrelease_prefix(), "xrelease"),
    ] {
        if present {
            scan.by_prefix
                .entry(prefix.into())
                .or_default()
                .record(verdict);
        }
    }
    let segment = decoded.segment_prefix();
    if segment != Register::None {
        scan.by_segment
            .entry(format!("{segment:?}").to_ascii_lowercase())
            .or_default()
            .record(verdict);
    }
}
