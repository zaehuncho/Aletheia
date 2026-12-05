//! Reusable, immutable-input static analysis for the desktop workbench.
//!
//! Samples are parsed once and never executed. Each native instruction request
//! maps at most 16 MiB of file-backed executable
//! sections, prioritizing the complete selected section. A selected section
//! larger than that ceiling is rejected rather than silently losing backward
//! branch targets. Other omitted sections are reported in the returned warnings.

use crate::cancellation::{Cancellation, Cancelled};
use crate::file_input::read_open_file;
use crate::{arm64, decompile, detect, disasm, image, indirect, ir, pe, references, switches};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::sync::OnceLock;

mod call_effects;
mod callback_tails;
pub(crate) use callback_tails::CallbackTail;
mod cleanup_funclets;
pub(crate) use cleanup_funclets::CleanupFunclet;
pub mod drcov;
mod import_forwarders;
mod import_tails;
mod local_tails;

/// Shared file-input policy for callers that read samples from disk.
pub const MAX_PE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_DISASM_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MAPPED_CODE_BYTES: usize = MAX_DISASM_BYTES;
pub const MAX_INSTRUCTION_COUNT: u32 = 10_000;

#[derive(Clone, Copy)]
enum DisassemblyScope<'a> {
    Pdb(u32),
    PeRanges(&'a [pe::X64FunctionRange]),
}

/// Owns one exact file snapshot. PE views share parsed metadata and a packer
/// verdict. ELF and Mach-O views share validated load mappings over those
/// same bytes.
pub struct AnalysisSnapshot {
    raw: Vec<u8>,
    sha256: OnceLock<String>,
    cleanup_funclets: OnceLock<cleanup_funclets::CleanupFunclets>,
    format: image::Format,
    portable_images: Option<Result<image::PortableImages, image::Error>>,
    pub pe: pe::PeInfo,
    pub verdict: detect::Verdict,
    pub x64_function_table: pe::X64FunctionTable,
    pub function_catalog: pe::function_catalog::FunctionCatalog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasmView {
    pub base_rva: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_va: Option<u64>,
    pub instructions: Vec<disasm::Instruction>,
    pub blocks: Vec<disasm::BasicBlock>,
    pub function_entries: Vec<u64>,
    #[serde(default)]
    pub references: Vec<references::CrossReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jump_tables: Vec<switches::JumpTable>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indirect_targets: Vec<indirect::IndirectTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seh: Option<pe::seh::Table>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cxx_eh: Option<pe::cxx_eh::Table>,
    pub diagnostics: disasm::DisassemblyDiagnostics,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeIrAnalysis {
    pub ir: ir::Function,
    pub frame: ir::frame::Analysis,
}

/// The original lift and any frame analysis already computed for it.
pub(crate) struct PreparedWin64Ir {
    ir: ir::Function,
    frame: Option<ir::frame::Analysis>,
    pub(crate) c_refusal: Option<decompile::CRefusal>,
}

impl PreparedWin64Ir {
    pub(crate) fn function(&self) -> &ir::Function {
        &self.ir
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AnalysisError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("PE parse failed: {0}")]
    InvalidPe(String),
    #[error(
        "native instruction analysis does not support PE machine {0:#06x}; only x86/x64 are supported"
    )]
    UnsupportedMachine(u16),
    #[error("native IR requires a Windows x64 PE, found machine {0:#06x}")]
    UnsupportedIrMachine(u16),
    #[error("ARM64 instruction analysis requires an ARM64 PE, found machine {0:#06x}")]
    UnsupportedArm64Machine(u16),
    #[error("ARM64 entry address {0:#x} is not aligned to a four-byte instruction")]
    UnalignedArm64Address(u64),
    #[error("address {0:#x} is not mapped by this PE image")]
    UnmappedAddress(u64),
    #[error("RVA {0:#x} is not in an executable section")]
    NonExecutableAddress(u32),
    #[error("RVA {0:#x} is virtual zero-fill or has no file-backed code bytes")]
    NotFileBacked(u32),
    #[error("the image base and section address exceed the u64 virtual-address range")]
    AddressOverflow,
    #[error(
        "selected executable section has {size} file-backed bytes; whole-section analysis limit is {limit}"
    )]
    SectionTooLarge { size: usize, limit: usize },
    #[error("executable section mappings overlap or contain an invalid file range")]
    InvalidMapping,
    #[error("the PDB procedure range does not fit in file-backed executable code")]
    InvalidProcedureRange,
    #[error("the AST edit request has {count} variable renames; the limit is {limit}")]
    AstRenameLimit { count: usize, limit: usize },
    #[error("the AST edit request has {count} instruction comments; the limit is {limit}")]
    AstCommentLimit { count: usize, limit: usize },
    #[error("the AST edit request has {count} variable types; the limit is {limit}")]
    AstRetypeLimit { count: usize, limit: usize },
    #[error("the AST edit request has {count} constant formats; the limit is {limit}")]
    AstConstantFormatLimit { count: usize, limit: usize },
    #[error("the function's AST journal has more than {limit} edits")]
    AstJournalEditLimit { limit: usize },
}

impl AnalysisSnapshot {
    /// Read a regular file through the handle selected by the caller, with the
    /// shared sample size limit. The snapshot owns the bytes after the read.
    pub fn from_file(file: File) -> io::Result<Self> {
        read_open_file(file, MAX_PE_BYTES).map(Self::from_bytes)
    }

    /// In-memory core API: callers enforce MAX_PE_BYTES before reading a file.
    /// This constructor does not discard already-owned bytes based on size.
    pub fn from_bytes(raw: Vec<u8>) -> Self {
        Self::from_bytes_cancellable(raw, Cancellation::NEVER).expect("cancellation is disabled")
    }

    pub fn from_bytes_cancellable(
        raw: Vec<u8>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let format = image::Format::detect(&raw);
        let portable_images = image::load(&raw, format, cancel)?;
        let pe = pe::parse_bytes_cancellable(&raw, cancel)?;
        let verdict = detect::analyze_cancellable(&pe, Some(&raw), cancel)?;
        cancel.check()?;
        let x64_function_table = pe::x64_function_table(&raw, &pe);
        cancel.check()?;
        let function_catalog = pe::function_catalog::discover(&raw, &pe, &x64_function_table);
        cancel.check()?;
        Ok(Self {
            raw,
            sha256: OnceLock::new(),
            cleanup_funclets: OnceLock::new(),
            format,
            portable_images,
            pe,
            verdict,
            x64_function_table,
            function_catalog,
        })
    }

    pub fn byte_len(&self) -> usize {
        self.raw.len()
    }

    /// SHA-256 of the pinned bytes, cached after the first completed read.
    pub fn sha256(&self, cancel: Cancellation<'_>) -> Result<&str, Cancelled> {
        cancel.check()?;
        if let Some(hash) = self.sha256.get() {
            return Ok(hash);
        }
        let mut digest = Sha256::new();
        for chunk in self.raw.chunks(1024 * 1024) {
            cancel.check()?;
            digest.update(chunk);
        }
        cancel.check()?;
        let hash = format!("{:x}", digest.finalize());
        Ok(self.sha256.get_or_init(|| hash))
    }

    /// Identify the input by its magic. Check the corresponding parser result
    /// to distinguish a valid image from a truncated or unsupported candidate.
    pub fn format(&self) -> image::Format {
        self.format
    }

    /// Loaded ELF or Mach-O metadata, including any recognized format's
    /// validation error. Other formats have no portable image result.
    pub fn portable_images(&self) -> Result<Option<&image::PortableImages>, image::Error> {
        self.portable_images
            .as_ref()
            .map(|result| result.as_ref().map_err(|error| *error))
            .transpose()
    }

    /// Read a file-backed link-time VA range from an explicitly selected
    /// portable image in this snapshot.
    pub fn portable_bytes_at(
        &self,
        image_index: usize,
        address: u64,
        length: u64,
    ) -> Option<&[u8]> {
        self.portable_images()
            .ok()
            .flatten()?
            .images()
            .get(image_index)?
            .file_span_at(address, length)?
            .bytes(&self.raw)
    }

    /// Return an exact file range from the original snapshot.
    pub fn file_bytes(&self, range: std::ops::Range<usize>) -> Option<&[u8]> {
        self.raw.get(range)
    }

    /// Compare a later read without replacing this snapshot's identity.
    /// This is a preflight observation, not a lock against future file changes.
    pub fn matches_bytes(&self, bytes: &[u8]) -> bool {
        self.raw == bytes
    }

    /// Decode A64 instructions and lift supported integer effects from an
    /// original ARM64 PE. Uses the same VA/RVA selection policy as PE analysis.
    pub fn analyze_arm64(
        &self,
        addr: u64,
        count: u32,
        follow_calls: bool,
        cancel: Cancellation<'_>,
    ) -> Result<arm64::Analysis, AnalysisError> {
        cancel.check()?;
        if !self.pe.ok {
            return Err(AnalysisError::InvalidPe(
                self.pe
                    .error
                    .clone()
                    .unwrap_or_else(|| "invalid PE image".into()),
            ));
        }
        if self.pe.machine != 0xaa64 {
            return Err(AnalysisError::UnsupportedArm64Machine(self.pe.machine));
        }
        let rva = self.normalize_rva(addr)?;
        let selected = self
            .pe
            .sections
            .iter()
            .position(|section| section.executable && section.contains_rva(rva))
            .ok_or(AnalysisError::NonExecutableAddress(rva))?;
        let section = &self.pe.sections[selected];
        if (rva - section.vaddr)
            .checked_add(4)
            .is_none_or(|end| end > section.raw_size)
        {
            return Err(AnalysisError::NotFileBacked(rva));
        }
        let image_base = self.pe.image_base;
        let entry_va = image_base
            .checked_add(u64::from(rva))
            .ok_or(AnalysisError::AddressOverflow)?;
        let (regions, warnings) = self.mapped_regions(selected, MAX_MAPPED_CODE_BYTES)?;
        let locate = |va: u64| {
            let rva = u32::try_from(va.checked_sub(image_base)?).ok()?;
            let section = self.pe.sections.iter().find(|section| {
                section.executable
                    && rva
                        .checked_sub(section.vaddr)
                        .and_then(|delta| delta.checked_add(4))
                        .is_some_and(|end| end <= section.raw_size)
            })?;
            Some((
                Some(rva),
                u64::from(section.raw_ptr) + u64::from(rva - section.vaddr),
            ))
        };
        arm64::analyze(
            &regions,
            entry_va,
            count,
            follow_calls,
            warnings,
            locate,
            cancel,
        )
    }

    /// `addr == 0` selects the entry point. Otherwise, prefer an actually
    /// mapped absolute VA, then an actually mapped RVA; unmapped holes are not
    /// accepted merely because they are below SizeOfImage.
    pub fn disassemble(&self, addr: u64, count: u32) -> Result<DisasmView, AnalysisError> {
        self.disassemble_cancellable(addr, count, true, Cancellation::NEVER)
    }

    /// Inspect the selected function traversal without visiting its callees.
    pub fn disassemble_function(&self, addr: u64, count: u32) -> Result<DisasmView, AnalysisError> {
        self.disassemble_cancellable(addr, count, false, Cancellation::NEVER)
    }

    /// Map a recorded coverage log to a function from this exact snapshot.
    pub fn disassemble_with_drcov(
        &self,
        addr: u64,
        count: u32,
        log: &[u8],
        module_id: u16,
        cancel: Cancellation<'_>,
    ) -> Result<drcov::Overlay, String> {
        let view = self
            .disassemble_with_exception_data(addr, count, false, cancel)
            .map_err(|error| error.to_string())?;
        drcov::build(self, &view, log, module_id, cancel).map_err(|error| error.to_string())
    }

    pub fn disassemble_cancellable(
        &self,
        addr: u64,
        count: u32,
        follow_calls: bool,
        cancel: Cancellation<'_>,
    ) -> Result<DisasmView, AnalysisError> {
        let view = self.disassemble_with_exception_data(addr, count, follow_calls, cancel)?;
        self.attach_references(view, cancel)
    }

    /// Scope decoding to the selected procedure from an identity-matched PDB.
    pub(crate) fn disassemble_procedure(
        &self,
        procedure: &crate::debug_types::Procedure,
        count: u32,
        cancel: Cancellation<'_>,
    ) -> Result<DisasmView, AnalysisError> {
        let addr = self
            .pe
            .image_base
            .checked_add(u64::from(procedure.rva))
            .ok_or(AnalysisError::AddressOverflow)?;
        let mut view = self.disassemble_scoped(
            addr,
            count,
            false,
            Some(DisassemblyScope::Pdb(procedure.byte_size)),
            cancel,
        )?;
        self.attach_exception_data(&mut view, cancel)?;
        self.attach_references(view, cancel)
    }

    fn attach_references(
        &self,
        mut view: DisasmView,
        cancel: Cancellation<'_>,
    ) -> Result<DisasmView, AnalysisError> {
        cancel.check()?;
        view.references = references::collect(&self.raw, &self.pe, &view.instructions, |rva| {
            self.has_file_backed_code_at(rva)
        });
        for table in &view.jump_tables {
            for case in &table.cases {
                cancel.check()?;
                view.references.push(references::CrossReference {
                    source: table.dispatch_va,
                    target: case.target_va,
                    kind: references::ReferenceKind::Jump,
                    code_target: true,
                    detail: Some(references::ReferenceDetail::SwitchCase {
                        index: case.index,
                        entry_rva: case.entry_rva,
                        bytes: case.bytes.clone(),
                        remap: case.remap.clone(),
                        stack_state: table.stack_state,
                    }),
                });
            }
        }
        for proof in &view.indirect_targets {
            cancel.check()?;
            view.references.push(references::CrossReference {
                source: proof.source_va,
                target: proof.target_va,
                kind: match proof.kind {
                    indirect::Kind::Jump => references::ReferenceKind::Jump,
                    indirect::Kind::Call => references::ReferenceKind::Call,
                },
                code_target: true,
                detail: Some(references::ReferenceDetail::IndirectTarget {
                    definitions: proof.definitions.clone(),
                    pointer_slots: proof.pointer_slots.clone(),
                }),
            });
        }
        if let Some(table) = &view.seh {
            for scope in &table.scopes {
                cancel.check()?;
                for (role, target_rva) in scope.edges() {
                    view.references.push(references::CrossReference {
                        source: self.pe.image_base + u64::from(scope.begin_rva),
                        target: self.pe.image_base + u64::from(target_rva),
                        kind: references::ReferenceKind::Exception,
                        code_target: true,
                        detail: Some(references::ReferenceDetail::ExceptionScope {
                            role,
                            end_rva: scope.end_rva,
                            record_rva: scope.record_rva,
                            bytes: scope.bytes,
                        }),
                    });
                }
            }
        }
        if let Some(table) = &view.cxx_eh {
            for region in &table.regions {
                cancel.check()?;
                for edge in &region.edges {
                    view.references.push(references::CrossReference {
                        source: self.pe.image_base + u64::from(region.begin_rva),
                        target: self.pe.image_base + u64::from(edge.target_rva),
                        kind: references::ReferenceKind::Exception,
                        code_target: true,
                        detail: Some(references::ReferenceDetail::CppException {
                            role: edge.role,
                            end_rva: region.end_rva,
                            state: region.state,
                            state_record_rva: region.state_record_rva,
                            target_record_rva: edge.target_record_rva,
                        }),
                    });
                }
            }
        }
        cancel.check()?;
        Ok(view)
    }

    pub fn has_file_backed_code_at(&self, rva: u32) -> bool {
        self.file_backed_code_at(rva).is_some()
    }

    /// Decode exactly one instruction from file-backed executable bytes.
    pub fn direct_near_call_target_rva(&self, rva: u32) -> Option<u32> {
        let bitness = self.instruction_bitness().ok()?;
        let address = self.pe.image_base.checked_add(rva as u64)?;
        let target =
            disasm::direct_near_call_target(self.file_backed_code_at(rva)?, bitness, address)?;
        let target_rva = u32::try_from(target.checked_sub(self.pe.image_base)?).ok()?;
        self.has_file_backed_code_at(target_rva)
            .then_some(target_rva)
    }

    fn file_backed_code_at(&self, rva: u32) -> Option<&[u8]> {
        let section = self
            .pe
            .sections
            .iter()
            .find(|section| section.contains_rva(rva))?;
        let offset = rva - section.vaddr;
        if !section.executable || offset >= section.raw_size {
            return None;
        }
        let start = section.raw_ptr as usize;
        self.raw.get(
            start.checked_add(offset as usize)?..start.checked_add(section.raw_size as usize)?,
        )
    }

    fn scoped_code_region(
        &self,
        rva: u32,
        size: u32,
    ) -> Result<disasm::CodeRegion<'_>, AnalysisError> {
        rva.checked_add(size)
            .ok_or(AnalysisError::InvalidProcedureRange)?;
        let bytes = self
            .file_backed_code_at(rva)
            .and_then(|bytes| bytes.get(..size as usize))
            .filter(|bytes| !bytes.is_empty())
            .ok_or(AnalysisError::InvalidProcedureRange)?;
        let base = self
            .pe
            .image_base
            .checked_add(u64::from(rva))
            .ok_or(AnalysisError::AddressOverflow)?;
        Ok(disasm::CodeRegion { base, bytes })
    }

    fn import_thunk(&self, va: u64) -> Option<(ir::Source, u32)> {
        const LENGTH: u32 = 6;
        let rva = u32::try_from(va.checked_sub(self.pe.image_base)?).ok()?;
        let end = rva.checked_add(LENGTH)?;
        let mut sections = self.pe.sections.iter().filter(|section| {
            let size = section.vsize.max(section.raw_size);
            size != 0
                && section.vaddr < end
                && u64::from(section.vaddr) + u64::from(size) > u64::from(rva)
        });
        let section = sections.next()?;
        if !section.executable || section.writable || sections.next().is_some() {
            return None;
        }
        let (start, _) = pe::rva_range(
            std::slice::from_ref(section),
            0,
            rva,
            LENGTH as usize,
            self.raw.len(),
        )?;
        let &[0xff, 0x25, a, b, c, d] = self.raw.get(start..start + LENGTH as usize)? else {
            return None;
        };
        let slot = end.checked_add_signed(i32::from_le_bytes([a, b, c, d]))?;
        Some((
            ir::Source {
                va,
                rva: Some(rva),
                byte_len: LENGTH,
            },
            slot,
        ))
    }

    pub(super) fn named_imports(
        &self,
        instructions: &[disasm::Instruction],
        cancel: Cancellation<'_>,
    ) -> Result<decompile::native::ImportSlots, Cancelled> {
        let mut thunks = BTreeMap::new();
        for instruction in instructions {
            cancel.check()?;
            if (instruction.is_direct_near_call
                || instruction.is_jmp && instruction.is_direct_near_jump)
                && let Some(va) = instruction.target
                && let Some(thunk) = self.import_thunk(va)
            {
                thunks.insert(va, thunk);
            }
        }
        let slots: BTreeMap<_, _> = references::import_slots(
            &self.raw,
            &self.pe,
            instructions.iter(),
            thunks.values().map(|&(_, slot)| slot),
        )
        .into_iter()
        .filter_map(|(rva, (library, symbol))| {
            let prototype = crate::win32_api::prototype(self.pe.machine, &library, &symbol);
            let slot = self.pe.image_base.checked_add(u64::from(rva))?;
            Some((
                slot,
                decompile::native::NamedImport {
                    library,
                    symbol,
                    prototype,
                },
            ))
        })
        .collect();
        let thunks = thunks
            .into_iter()
            .filter_map(|(va, (source, rva))| {
                let slot = self.pe.image_base.checked_add(u64::from(rva))?;
                slots.contains_key(&slot).then_some((va, (source, slot)))
            })
            .collect();
        Ok(decompile::native::ImportSlots {
            slots,
            thunks,
            ..Default::default()
        })
    }

    /// Direct callees are discovered but excluded from the caller's emitted
    /// instruction stream. Tail jumps and unresolved indirect calls remain
    /// explicitly described by the normal traversal/decompiler diagnostics.
    pub fn decompile(
        &self,
        addr: u64,
        count: u32,
    ) -> Result<decompile::DecompiledFunction, AnalysisError> {
        self.decompile_cancellable(addr, count, Cancellation::NEVER)
    }

    pub fn decompile_cancellable(
        &self,
        addr: u64,
        count: u32,
        cancel: Cancellation<'_>,
    ) -> Result<decompile::DecompiledFunction, AnalysisError> {
        self.decompile_with_predicates(addr, count, false, cancel)
    }

    pub fn decompile_with_predicates(
        &self,
        addr: u64,
        count: u32,
        simplify: bool,
        cancel: Cancellation<'_>,
    ) -> Result<decompile::DecompiledFunction, AnalysisError> {
        self.decompile_with_simplifications(
            addr,
            count,
            ir::simplify::Options {
                predicates: simplify,
                ..Default::default()
            },
            cancel,
        )
    }

    pub fn decompile_with_simplifications(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        cancel: Cancellation<'_>,
    ) -> Result<decompile::DecompiledFunction, AnalysisError> {
        self.decompile_and_prepare_ir(addr, count, options, None, cancel)
            .map(|(source, _)| source)
    }

    /// Select a renderer explicitly. AST requests also include the tree and tokens.
    pub fn decompile_with_renderer(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: decompile::Renderer,
        cancel: Cancellation<'_>,
    ) -> Result<decompile::DecompiledFunction, AnalysisError> {
        self.decompile_and_prepare_ir(addr, count, options, Some(renderer), cancel)
            .map(|(source, _)| source)
    }

    /// Render the selected function and apply variable names by their stable anchors.
    /// The returned outcomes follow the order of the requested names.
    pub fn decompile_with_variable_renames(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: decompile::Renderer,
        renames: &[decompile::ast::edits::VariableRename],
        cancel: Cancellation<'_>,
    ) -> Result<decompile::ast::edits::RenameReport, AnalysisError> {
        use decompile::ast::edits::{MAX_VARIABLE_RENAMES, RenameReport, apply_variable_renames};
        cancel.check()?;
        if renames.len() > MAX_VARIABLE_RENAMES {
            return Err(AnalysisError::AstRenameLimit {
                count: renames.len(),
                limit: MAX_VARIABLE_RENAMES,
            });
        }
        let (mut decompiled, prepared) =
            self.decompile_and_prepare_ir(addr, count, options, Some(renderer), cancel)?;
        let outcomes = apply_variable_renames(
            &mut decompiled,
            prepared.as_ref().map(PreparedWin64Ir::function),
            renames,
            cancel,
        )?;
        Ok(RenameReport {
            decompiled,
            outcomes,
        })
    }

    /// Render comments at their original instruction RVAs and origin roles.
    /// The returned outcomes follow the request order.
    pub fn decompile_with_instruction_comments(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: decompile::Renderer,
        comments: &[decompile::ast::edits::InstructionComment],
        cancel: Cancellation<'_>,
    ) -> Result<decompile::ast::edits::CommentReport, AnalysisError> {
        use decompile::ast::edits::{
            CommentReport, MAX_INSTRUCTION_COMMENTS, apply_instruction_comments,
        };
        cancel.check()?;
        if comments.len() > MAX_INSTRUCTION_COMMENTS {
            return Err(AnalysisError::AstCommentLimit {
                count: comments.len(),
                limit: MAX_INSTRUCTION_COMMENTS,
            });
        }
        let (mut decompiled, prepared) =
            self.decompile_and_prepare_ir(addr, count, options, Some(renderer), cancel)?;
        let outcomes = apply_instruction_comments(
            &mut decompiled,
            prepared.as_ref().map(PreparedWin64Ir::function),
            comments,
            cancel,
        )?;
        Ok(CommentReport {
            decompiled,
            outcomes,
        })
    }

    /// Apply resolved types from the current type store to anchored AST variables.
    /// The preview adds type notes and preserves the recovered storage widths.
    pub fn decompile_with_variable_types(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: decompile::Renderer,
        (store, retypes): (
            &crate::types::TypeStore,
            &[decompile::ast::edits::VariableRetype],
        ),
        cancel: Cancellation<'_>,
    ) -> Result<decompile::ast::edits::RetypeReport, AnalysisError> {
        use decompile::ast::edits::{MAX_VARIABLE_RETYPES, RetypeReport, apply_variable_retypes};
        cancel.check()?;
        if retypes.len() > MAX_VARIABLE_RETYPES {
            return Err(AnalysisError::AstRetypeLimit {
                count: retypes.len(),
                limit: MAX_VARIABLE_RETYPES,
            });
        }
        let (mut decompiled, prepared) =
            self.decompile_and_prepare_ir(addr, count, options, Some(renderer), cancel)?;
        let outcomes = apply_variable_retypes(
            &mut decompiled,
            prepared.as_ref().map(PreparedWin64Ir::function),
            store,
            retypes,
            cancel,
        )?;
        Ok(RetypeReport {
            decompiled,
            outcomes,
        })
    }

    /// Apply presentation choices to visible, decoded immediate operands.
    pub fn decompile_with_constant_formats(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: decompile::Renderer,
        formats: &[decompile::ast::edits::ConstantFormatEdit],
        cancel: Cancellation<'_>,
    ) -> Result<decompile::ast::edits::ConstantFormatReport, AnalysisError> {
        use decompile::ast::edits::{
            ConstantFormatReport, MAX_CONSTANT_FORMATS, apply_constant_formats,
        };
        cancel.check()?;
        if formats.len() > MAX_CONSTANT_FORMATS {
            return Err(AnalysisError::AstConstantFormatLimit {
                count: formats.len(),
                limit: MAX_CONSTANT_FORMATS,
            });
        }
        let (mut decompiled, prepared) = self.decompile_internal(
            addr,
            count,
            options,
            Some(renderer),
            !formats.is_empty(),
            cancel,
        )?;
        let outcomes = apply_constant_formats(
            &mut decompiled,
            prepared.as_ref().map(PreparedWin64Ir::function),
            formats,
            cancel,
        )?;
        Ok(ConstantFormatReport {
            decompiled,
            outcomes,
        })
    }

    /// Preview a saved function's journal edits against this pinned image.
    /// An edit remains in the journal when replay returns it as an orphan.
    pub fn decompile_with_ast_journal(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: decompile::Renderer,
        journal: decompile::ast::edits::AstJournal<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<decompile::ast::edits::JournalReplayReport, AnalysisError> {
        cancel.check()?;
        let current_rva = self.normalize_rva(addr)?;
        let replay = decompile::ast::edits::Replay::collect(
            journal,
            self.sha256(cancel)?,
            current_rva,
            cancel,
        )?;
        let (decompiled, prepared) = self.decompile_internal(
            addr,
            count,
            options,
            Some(renderer),
            replay.track_operands(),
            cancel,
        )?;
        Ok(replay.apply(
            decompiled,
            prepared.as_ref().map(PreparedWin64Ir::function),
            cancel,
        )?)
    }

    /// Preview C and return metadata for the same pinned bytes and lift.
    pub fn decompile_c_preview(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        cancel: Cancellation<'_>,
    ) -> Result<decompile::DecompileReport, AnalysisError> {
        let (decompiled, prepared) = self.decompile_and_prepare_ir(
            addr,
            count,
            options,
            Some(decompile::Renderer::C),
            cancel,
        )?;
        Ok(decompile::DecompileReport::with_c_preview(
            decompiled,
            prepared.as_ref(),
            count,
        ))
    }

    /// Use a local, identity-matched PDB to scope decoding and attach type evidence.
    /// Unsupported procedure metadata falls back to normal decoding with a warning.
    pub fn decompile_with_pdb(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: Option<decompile::Renderer>,
        pdb: &[u8],
        cancel: Cancellation<'_>,
    ) -> Result<decompile::DecompileReport, crate::debug_types::Error> {
        use crate::debug_types::Error;
        let (decompiled, prepared) = match self.debug_types_cancellable(addr, pdb, cancel) {
            Ok(types) => {
                let view = self.disassemble_procedure(&types.procedure, count, cancel)?;
                self.decompile_view(&view, options, renderer, false, Some((pdb, &types)), cancel)?
            }
            Err(
                error @ (Error::ProcedureMissing(_)
                | Error::ProcedureConflict(_)
                | Error::ProcedureRange(_)
                | Error::Types),
            ) => {
                let (mut function, prepared) =
                    self.decompile_and_prepare_ir(addr, count, options, renderer, cancel)?;
                function
                    .warnings
                    .push(format!("PDB procedure evidence unavailable. {error}."));
                (function, prepared)
            }
            Err(error) => return Err(error),
        };
        Ok(if renderer == Some(decompile::Renderer::C) {
            decompile::DecompileReport::with_c_preview(decompiled, prepared.as_ref(), count)
        } else {
            decompiled.into()
        })
    }

    pub(crate) fn decompile_and_prepare_ir(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: Option<decompile::Renderer>,
        cancel: Cancellation<'_>,
    ) -> Result<(decompile::DecompiledFunction, Option<PreparedWin64Ir>), AnalysisError> {
        self.decompile_internal(addr, count, options, renderer, false, cancel)
    }

    fn decompile_internal(
        &self,
        addr: u64,
        count: u32,
        options: ir::simplify::Options,
        renderer: Option<decompile::Renderer>,
        track_operands: bool,
        cancel: Cancellation<'_>,
    ) -> Result<(decompile::DecompiledFunction, Option<PreparedWin64Ir>), AnalysisError> {
        if (options.enabled()
            || matches!(
                renderer,
                Some(decompile::Renderer::Ast | decompile::Renderer::C)
            ))
            && self.pe.ok
            && self.pe.machine != 0x8664
        {
            return Err(AnalysisError::UnsupportedIrMachine(self.pe.machine));
        }
        let view = self.disassemble_with_exception_data(addr, count, false, cancel)?;
        self.decompile_view(&view, options, renderer, track_operands, None, cancel)
    }

    pub(crate) fn decompile_view(
        &self,
        view: &DisasmView,
        options: ir::simplify::Options,
        renderer: Option<decompile::Renderer>,
        track_operands: bool,
        matched_pdb: Option<(&[u8], &crate::debug_types::Report)>,
        cancel: Cancellation<'_>,
    ) -> Result<(decompile::DecompiledFunction, Option<PreparedWin64Ir>), AnalysisError> {
        let (function, mut prepared) = self.decompile_view_attempt(
            view,
            (options, None, None),
            renderer,
            track_operands,
            matched_pdb,
            cancel,
        )?;
        if renderer == Some(decompile::Renderer::C)
            && !options.predicates
            && !options.dispatchers
            && let Some(original) = prepared.as_mut()
            && original
                .c_refusal
                .as_ref()
                .is_some_and(|refusal| !matches!(refusal, decompile::CRefusal::IncompleteTraversal))
            && original
                .ir
                .instructions
                .iter()
                .any(|instruction| matches!(instruction.operation, ir::Operation::Branch { .. }))
        {
            // C projection can reject an operand on an impossible path.
            // Recompute its frame on proved reachable instructions while
            // retaining the original lift and frame for the report.
            let reduction = ir::simplify::opaque_predicates(&original.ir, cancel)?;
            if reduction.simplified.is_some() {
                let (candidate, _) = self.decompile_view_attempt(
                    view,
                    (options, Some(reduction), None),
                    renderer,
                    track_operands,
                    matched_pdb,
                    cancel,
                )?;
                if candidate.dialect == Some(decompile::render::Dialect::C) {
                    original.c_refusal = None;
                    return Ok((candidate, prepared));
                }
            }
        }
        if renderer == Some(decompile::Renderer::C)
            && !options.predicates
            && !options.dispatchers
            && matched_pdb.is_none_or(|(_, types)| {
                types.narrow_integer_result.is_none()
                    && types
                        .declared_signature
                        .as_ref()
                        .is_none_or(|signature| signature.result.is_none())
            })
            && let Some(original) = prepared.as_mut()
            && match original.c_refusal {
                Some(decompile::CRefusal::UnresolvedReturn) => true,
                Some(decompile::CRefusal::UnsupportedProjection {
                    stage: decompile::ProjectionStage::Stack,
                    address: Some(address),
                }) => original
                    .ir
                    .instructions
                    .binary_search_by_key(&address, |instruction| instruction.source.va)
                    .is_ok_and(|at| {
                        let operation = &original.ir.instructions[at].operation;
                        let effects = ir::liveness::effects(operation);
                        (effects.reads_memory && !effects.writes_memory)
                            || matches!(
                                operation,
                                ir::Operation::Move {
                                    destination: ir::Location::Memory { .. },
                                    ..
                                } | ir::Operation::Update {
                                    destination: ir::Location::Memory { .. },
                                    ..
                                }
                            )
                    }),
                _ => false,
            }
            && let Some(cleanup) = self.cleanup_funclet(view, cancel)?
        {
            let (candidate, _) = self.decompile_view_attempt(
                view,
                (options, None, Some(cleanup)),
                renderer,
                track_operands,
                matched_pdb,
                cancel,
            )?;
            if candidate.dialect == Some(decompile::render::Dialect::C) {
                original.c_refusal = None;
                return Ok((candidate, prepared));
            }
        }
        Ok((function, prepared))
    }

    fn decompile_view_attempt(
        &self,
        view: &DisasmView,
        (options, proved_predicates, cleanup_funclet): (
            ir::simplify::Options,
            Option<ir::simplify::PredicateReduction>,
            Option<CleanupFunclet>,
        ),
        renderer: Option<decompile::Renderer>,
        track_operands: bool,
        matched_pdb: Option<(&[u8], &crate::debug_types::Report)>,
        cancel: Cancellation<'_>,
    ) -> Result<(decompile::DecompiledFunction, Option<PreparedWin64Ir>), AnalysisError> {
        let explicit_ast = matches!(
            renderer,
            Some(decompile::Renderer::Ast | decompile::Renderer::C)
        );
        cancel.check()?;
        let name = format!("func_{:x}", view.base_rva);
        let predicate_retry = proved_predicates.is_some();
        if self.pe.machine == 0x8664 && !view.instructions.is_empty() {
            let ir = self.lift_view(view, cancel)?;
            let complete_decode =
                view.diagnostics.complete && view.diagnostics.invalid_instructions == 0;
            let complete = explicit_ast && complete_decode;
            let pe_tail =
                if complete && matched_pdb.is_none() && !options.dispatchers && !options.predicates
                {
                    self.prove_pe_tail_scope(&ir, cancel)?
                } else {
                    None
                };
            let (ir, pe_tails) = match pe_tail {
                Some(scope) => (scope.function, Some(scope.evidence)),
                None => (ir, None),
            };
            let dispatchers = options
                .dispatchers
                .then(|| ir::simplify::dispatchers(&ir, cancel))
                .transpose()?;
            let after_dispatchers = dispatchers
                .as_ref()
                .and_then(|reduction| reduction.simplified.as_ref())
                .unwrap_or(&ir);
            let predicates = if let Some(proof) = proved_predicates {
                Some(proof)
            } else {
                options
                    .predicates
                    .then(|| ir::simplify::opaque_predicates(after_dispatchers, cancel))
                    .transpose()?
            };
            let selected = predicates
                .as_ref()
                .and_then(|reduction| reduction.simplified.as_ref())
                .unwrap_or(after_dispatchers);
            let original_frame = std::ptr::eq(selected, &ir);
            let stack_tail_dispatch = if complete && original_frame {
                self.prove_stack_tail_dispatch(selected, cancel)?
            } else {
                None
            };
            let callback_tail = if complete && original_frame {
                self.prove_callback_tail(selected, cancel)?
            } else {
                None
            };
            let mut imports = self.named_imports(&view.instructions, cancel)?;
            let import_targets = if complete {
                decompile::native::import_tail_targets(selected, &imports, cancel)?
            } else {
                BTreeMap::new()
            };
            let mut tail_frame =
                decompile::native::import_tail_frame_view(selected, &imports, &import_targets);
            let import_tail_transfers = if complete
                && original_frame
                && !import_targets.is_empty()
                && selected.instructions.windows(2).all(|pair| {
                    pair[0]
                        .source
                        .next_va()
                        .is_some_and(|end| end <= pair[1].source.va)
                })
                && self.prove_tail_frame(selected, &import_targets, cancel)?
            {
                local_tails::tail_frame_view(selected, &import_targets, &mut tail_frame);
                Some(&import_targets)
            } else {
                None
            };
            let import_tail = tail_frame.is_some();
            let local_tails = if let Some(tails) = pe_tails {
                tails
            } else if complete
                && original_frame
                && let Some((pdb, types)) = matched_pdb
            {
                self.prove_pdb_tails(selected, pdb, &types.procedure, cancel)?
            } else {
                local_tails::TailEvidence::default()
            };
            let local_tail_transfers =
                (!local_tails.transfers.is_empty()).then_some(&local_tails.transfers);
            let procedure_jumps =
                (!local_tails.procedure_jumps.is_empty()).then_some(&local_tails.procedure_jumps);
            local_tails.callees.frame_view(selected, &mut tail_frame);
            if let Some(transfers) = local_tail_transfers {
                local_tails::tail_frame_view(selected, transfers, &mut tail_frame);
            }
            let frame_input = tail_frame.as_ref().unwrap_or(selected);
            let prove_forwarders =
                complete && original_frame && renderer == Some(decompile::Renderer::C);
            let ((mut frame, stack_states), string_recovery) =
                if options.strings || prove_forwarders {
                    let graph_input = if options.strings { &ir } else { frame_input };
                    let (graph, limited) = self.local_call_graph(graph_input, cancel)?;
                    if prove_forwarders {
                        imports.forwarders = self.import_forwarders(frame_input, &graph, cancel)?;
                        imports.tail_wrappers =
                            self.import_tail_wrappers(frame_input, &graph, cancel)?;
                    }
                    let string_recovery = options
                        .strings
                        .then(|| self.recover_modeled_strings(&ir, &graph, cancel))
                        .transpose()?;
                    let frame = if original_frame {
                        self.summarize_call_graph(frame_input, graph, limited, None, cancel)?
                    } else {
                        self.frame_with_calls(frame_input, cancel)?
                    };
                    (frame, string_recovery)
                } else {
                    (self.frame_with_calls(frame_input, cancel)?, None)
                };
            let local_tail =
                local_tails
                    .callees
                    .bind(selected, &mut frame, &stack_states, cancel)?;
            let mba = options
                .mba
                .then(|| ir::simplify::mixed_boolean_arithmetic(selected, cancel))
                .transpose()?;
            let incomplete_c = renderer == Some(decompile::Renderer::C)
                && (!view.diagnostics.complete || view.diagnostics.invalid_instructions != 0);
            let render_mode = if incomplete_c {
                Some(decompile::Renderer::Ast)
            } else {
                renderer
            };
            let c_prototype = matched_pdb.filter(|(_, types)| {
                complete
                    && (original_frame || predicate_retry)
                    && renderer == Some(decompile::Renderer::C)
                    && types.procedure.rva == view.base_rva
            });
            let narrow_integer_result =
                c_prototype.and_then(|(_, types)| types.narrow_integer_result);
            let member_types = matched_pdb
                .filter(|(_, types)| {
                    complete_decode
                        && original_frame
                        && !matches!(
                            renderer,
                            Some(decompile::Renderer::Legacy | decompile::Renderer::C)
                        )
                        && types.procedure.rva == view.base_rva
                })
                .map(|(_, types)| types);
            let (mut function, c_refusal) = decompile::native::render_with_imports(
                &name,
                selected,
                (&frame, &stack_states),
                &view.instructions,
                mba.as_ref(),
                (
                    &imports,
                    render_mode,
                    Some(decompile::native::ImageEvidence {
                        bytes: &self.raw,
                        pe: &self.pe,
                        exception_ranges: complete_decode
                            .then_some(&self.x64_function_table.ranges),
                        strings: string_recovery.as_ref(),
                        track_operands,
                        narrow_integer_result,
                        declared_signature: c_prototype
                            .map(|(_, types)| types)
                            .or(member_types)
                            .and_then(|types| types.declared_signature.as_ref()),
                        member_types,
                        prove_image_dispatch: complete_decode && original_frame,
                        local_tail_transfers,
                        procedure_jumps,
                        import_tail_transfers,
                        stack_tail_dispatch: stack_tail_dispatch.as_ref(),
                        callback_tail: callback_tail.as_ref(),
                        cleanup_funclet,
                        switch_call_image: (complete && original_frame).then_some(
                            switches::CallImage {
                                bytes: &self.raw,
                                pe: &self.pe,
                                catalog: &self.function_catalog,
                                runtime_functions: &self.x64_function_table,
                            },
                        ),
                    }),
                ),
                cancel,
            )?;
            function.predicate_reduction = predicates.map(|reduction| reduction.report);
            function.dispatcher_reduction = dispatchers.map(|reduction| reduction.report);
            function.mba_reduction = mba;
            function.string_recovery = string_recovery;
            let prepared = PreparedWin64Ir {
                ir,
                frame: (original_frame
                    && (tail_frame.is_none()
                        || (local_tail || local_tail_transfers.is_some()) && !import_tail))
                    .then_some(frame),
                c_refusal: if incomplete_c {
                    Some(decompile::CRefusal::IncompleteTraversal)
                } else {
                    c_refusal
                },
            };
            return Ok((function, Some(prepared)));
        }
        let mut result = decompile::decompile(&name, &view.instructions, &view.blocks);
        cancel.check()?;
        if explicit_ast {
            result
                .warnings
                .push("The selected function has no lifted instructions for the AST.".into());
        }
        result.warnings.extend(view.warnings.iter().cloned());
        Ok((result, None))
    }

    /// Lift the selected Win64 function from the same snapshot and traversal
    /// used by pseudocode. Calls carry target evidence without visiting callees.
    pub fn lift_ir(&self, addr: u64, count: u32) -> Result<ir::Function, AnalysisError> {
        self.lift_ir_cancellable(addr, count, Cancellation::NEVER)
    }

    pub(crate) fn fingerprint_function(
        &self,
        rva: u32,
        count: u32,
        cancel: Cancellation<'_>,
    ) -> Result<(DisasmView, ir::Function), AnalysisError> {
        let address = self
            .pe
            .image_base
            .checked_add(u64::from(rva))
            .ok_or(AnalysisError::AddressOverflow)?;
        let view = self.disassemble_inner(address, count, false, cancel)?;
        let function = self.lift_view(&view, cancel)?;
        Ok((view, function))
    }

    pub fn lift_ir_cancellable(
        &self,
        addr: u64,
        count: u32,
        cancel: Cancellation<'_>,
    ) -> Result<ir::Function, AnalysisError> {
        cancel.check()?;
        if self.pe.ok && self.pe.machine != 0x8664 {
            return Err(AnalysisError::UnsupportedIrMachine(self.pe.machine));
        }
        let view = self.disassemble_with_exception_data(addr, count, false, cancel)?;
        self.lift_view(&view, cancel)
    }

    fn lift_view(
        &self,
        view: &DisasmView,
        cancel: Cancellation<'_>,
    ) -> Result<ir::Function, AnalysisError> {
        let entry = self
            .pe
            .image_base
            .checked_add(u64::from(view.base_rva))
            .ok_or(AnalysisError::AddressOverflow)?;
        let mut function = ir::lift_function(
            Some(self.pe.image_base),
            entry,
            &view.instructions,
            view.warnings.clone(),
            cancel,
        )?;
        function.jump_tables = view.jump_tables.clone();
        function.indirect_targets = view.indirect_targets.clone();
        function.seh = view.seh.clone();
        function.cxx_eh = view.cxx_eh.clone();
        if view.diagnostics.complete && view.diagnostics.invalid_instructions == 0 {
            self.lift_import_tails(&mut function, cancel)?;
            self.annotate_call_effects(&mut function, &view.instructions, cancel)?;
        }
        Ok(function)
    }

    pub fn codeview_identity(&self) -> Result<Option<pe::codeview::Rsds>, pe::codeview::Error> {
        pe::codeview::read(&self.raw, &self.pe)
    }

    /// Inspect PE metadata with bounded file-backed evidence and no code traversal.
    pub fn pe_metadata(&self, cancel: Cancellation<'_>) -> Result<pe::metadata::Report, Cancelled> {
        pe::metadata::inspect(&self.raw, &self.pe, cancel)
    }

    pub fn library_functions(
        &self,
        cancel: Cancellation<'_>,
    ) -> Result<crate::library_functions::Report, Cancelled> {
        crate::library_functions::inspect(self, &self.raw, cancel)
    }

    /// Scan the pinned file for bounded triage evidence and decoded references.
    pub fn pe_triage(&self, cancel: Cancellation<'_>) -> Result<crate::triage::Report, Cancelled> {
        crate::triage::inspect(self, &self.raw, cancel)
    }

    pub fn yara_rules(
        &self,
        source: &str,
        cancel: Cancellation<'_>,
    ) -> Result<crate::triage::yara::Report, crate::triage::yara::Error> {
        crate::triage::yara::inspect(self, &self.raw, source, cancel)
    }

    /// Import PDB layouts for the exact selected procedure from caller-provided bytes.
    pub fn debug_types(
        &self,
        addr: u64,
        pdb: &[u8],
    ) -> Result<crate::debug_types::Report, crate::debug_types::Error> {
        self.debug_types_cancellable(addr, pdb, Cancellation::NEVER)
    }

    pub fn debug_types_cancellable(
        &self,
        addr: u64,
        pdb: &[u8],
        cancel: Cancellation<'_>,
    ) -> Result<crate::debug_types::Report, crate::debug_types::Error> {
        cancel.check()?;
        crate::debug_types::read(&self.raw, &self.pe, pdb, self.normalize_rva(addr)?, cancel)
    }

    pub fn pdb_public_symbols(
        &self,
        pdb: &[u8],
        cancel: Cancellation<'_>,
    ) -> Result<crate::debug_types::PublicSymbols, crate::debug_types::Error> {
        crate::debug_types::read_public_symbols(&self.raw, &self.pe, pdb, cancel)
    }

    /// Recover stack, incoming-register, and local direct-call evidence.
    pub fn analyze_ir(&self, addr: u64, count: u32) -> Result<NativeIrAnalysis, AnalysisError> {
        self.analyze_ir_cancellable(addr, count, Cancellation::NEVER)
    }

    pub fn analyze_ir_cancellable(
        &self,
        addr: u64,
        count: u32,
        cancel: Cancellation<'_>,
    ) -> Result<NativeIrAnalysis, AnalysisError> {
        let ir = self.lift_ir_cancellable(addr, count, cancel)?;
        let (frame, _) = self.frame_with_calls(&ir, cancel)?;
        Ok(NativeIrAnalysis { ir, frame })
    }

    pub(crate) fn analyze_ir_view(
        &self,
        view: &DisasmView,
        cancel: Cancellation<'_>,
    ) -> Result<NativeIrAnalysis, AnalysisError> {
        let ir = self.lift_view(view, cancel)?;
        let (frame, _) = self.frame_with_calls(&ir, cancel)?;
        Ok(NativeIrAnalysis { ir, frame })
    }

    pub(crate) fn complete_ir_analysis(
        &self,
        prepared: PreparedWin64Ir,
        cancel: Cancellation<'_>,
    ) -> Result<NativeIrAnalysis, AnalysisError> {
        cancel.check()?;
        let PreparedWin64Ir { ir, frame, .. } = prepared;
        let frame = match frame {
            Some(frame) => frame,
            None => self.frame_with_calls(&ir, cancel)?.0,
        };
        Ok(NativeIrAnalysis { ir, frame })
    }

    fn frame_with_calls(
        &self,
        function: &ir::Function,
        cancel: Cancellation<'_>,
    ) -> Result<(ir::frame::Analysis, Vec<ir::frame::StackState>), AnalysisError> {
        let (graph, limited) = self.local_call_graph(function, cancel)?;
        self.summarize_call_graph(function, graph, limited, None, cancel)
    }

    fn local_call_graph(
        &self,
        function: &ir::Function,
        cancel: Cancellation<'_>,
    ) -> Result<(ir::calls::graph::Graph, bool), AnalysisError> {
        self.local_call_graph_from_roots(std::iter::once(function), cancel)
    }

    fn local_call_graph_from_roots<'a>(
        &self,
        roots: impl IntoIterator<Item = &'a ir::Function>,
        cancel: Cancellation<'_>,
    ) -> Result<(ir::calls::graph::Graph, bool), AnalysisError> {
        use ir::calls::{
            MAX_CALLEES, MAX_SITES,
            graph::{Graph, ThunkEffect},
        };
        use std::collections::{BTreeSet, VecDeque};

        let mut graph = Graph::default();
        let mut remaining_sites = MAX_SITES;
        let mut limited = false;
        let mut pending = VecDeque::new();
        let mut visited = BTreeSet::new();
        for function in roots {
            cancel.check()?;
            let sites =
                self.local_call_sites(function, &mut remaining_sites, &mut limited, cancel)?;
            pending.extend(sites.iter().map(|&(_, target)| target));
            graph.sites.insert(function.entry_va, sites);
            visited.insert(function.entry_va);
        }
        while let Some(va) = pending.pop_front() {
            cancel.check()?;
            if visited.contains(&va) {
                continue;
            }
            if visited.len() > MAX_CALLEES {
                limited = true;
                break;
            }
            visited.insert(va);
            if let Some(import) = self.thunk_import(va)
                && let Some(prototype) = import.prototype.as_ref()
            {
                if let Some(width) =
                    crate::win32_api::rotate_width(&import.library, &import.symbol, prototype)
                {
                    graph.imported_thunks.insert(va, ThunkEffect::Rotate(width));
                    continue;
                }
                if crate::win32_api::is_vcruntime_copy(&import.library, &import.symbol, prototype)
                    && let Some((_, slot)) = self.import_thunk(va)
                    && pe::metadata::read_only_import_slot(&self.raw, &self.pe, slot, cancel)?
                {
                    graph
                        .imported_thunks
                        .insert(va, ThunkEffect::ReadOnlyIatCopy);
                    continue;
                }
            }
            let Some(callee) = self.local_callee_with(va, true, cancel)? else {
                continue;
            };
            let sites = self.local_call_sites(
                &callee.function,
                &mut remaining_sites,
                &mut limited,
                cancel,
            )?;
            pending.extend(sites.iter().map(|&(_, target)| target));
            graph.sites.insert(va, sites);
            if callee.frame.partial {
                graph.partial.insert(va, callee);
            } else {
                graph.functions.insert(va, callee);
            }
        }
        Ok((graph, limited))
    }

    /// The root's frame with its local call evidence. With `confined`, it
    /// also proves which callees are transitively stack-confined (unless the
    /// graph is limited), after partial callees are promoted by their second
    /// pass.
    pub(super) fn summarize_call_graph(
        &self,
        function: &ir::Function,
        mut graph: ir::calls::graph::Graph,
        limited: bool,
        confined: Option<&mut std::collections::BTreeSet<u64>>,
        cancel: Cancellation<'_>,
    ) -> Result<(ir::frame::Analysis, Vec<ir::frame::StackState>), AnalysisError> {
        let (mut frame, stack_states) = self.frame_for(function, cancel)?;
        if limited {
            frame
                .warnings
                .push("Local call evidence reached its site or callee limit.".into());
        }
        self.prepare_scalar_reads(&mut graph, cancel)?;
        let root_image = if graph
            .sites
            .values()
            .flatten()
            .any(|&(_, target)| target == function.entry_va)
        {
            crate::decompile::render::Image(&self.raw, &self.pe).call_facts(function, cancel)?
        } else {
            Default::default()
        };
        // A callee's second frame pass recovers it as `frame_for` does, with
        // its proved local call sites added to its import contracts.
        let rerun_callee =
            |callee: &ir::calls::graph::LocalFunction,
             proved: &std::collections::BTreeMap<u64, ir::frame::ProvedCall>| {
                let metadata = pe::unwind::for_entry(
                    &self.raw,
                    &self.pe,
                    &self.x64_function_table,
                    callee.rva,
                );
                let mut calls = self.import_contracts(&callee.function, cancel)?;
                calls.extend(proved.iter().map(|(&va, &call)| (va, call)));
                ir::frame::recover_file_backed_with(
                    &callee.function,
                    metadata,
                    &self.raw,
                    &self.pe,
                    Some(&calls),
                    cancel,
                )
            };
        let options = || ir::calls::graph::SummaryOptions {
            limited,
            reduce_callee: |callee: &ir::calls::graph::LocalFunction| {
                self.reduce_local_callee(callee, cancel)
            },
            rerun_callee: Some(&rerun_callee),
        };
        if let Some(confined) = confined
            && !limited
        {
            graph.promote_partial(options(), cancel)?;
            *confined = graph.stack_confined(
                |callee| self.has_independent_local_scope(callee, function, &graph),
                cancel,
            )?;
        }
        let entry_rva = function
            .entry_va
            .checked_sub(self.pe.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .ok_or(AnalysisError::AddressOverflow)?;
        // The second frame pass (frame track, Codex #804) recovers the root
        // exactly as `frame_for` does, with the proved local call sites added
        // to its import contracts.
        let contracts = self.import_contracts(function, cancel)?;
        let mut rerun = |proved: &std::collections::BTreeMap<u64, ir::frame::ProvedCall>| {
            let metadata =
                pe::unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, entry_rva);
            let mut calls = contracts.clone();
            calls.extend(proved.iter().map(|(&va, &call)| (va, call)));
            ir::frame::recover_file_backed_with(
                function,
                metadata,
                &self.raw,
                &self.pe,
                Some(&calls),
                cancel,
            )
        };
        let (frame, second_states) = graph.summarize(
            function,
            frame,
            &stack_states,
            root_image,
            options(),
            &mut rerun,
            cancel,
        )?;
        Ok((frame, second_states.unwrap_or(stack_states)))
    }

    fn reduce_local_callee(
        &self,
        callee: &ir::calls::graph::LocalFunction,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ir::calls::graph::LocalFunction>, AnalysisError> {
        let function = &callee.function;
        if !function.call_effects.is_empty()
            || !function.shortcut_reads.is_empty()
            || !function
                .instructions
                .iter()
                .any(|instruction| matches!(instruction.operation, ir::Operation::Branch { .. }))
        {
            return Ok(None);
        }
        let reduced = ir::simplify::opaque_predicates(function, cancel)?;
        if reduced.report.changes.is_empty() || reduced.report.pruned.is_empty() {
            return Ok(None);
        }
        match reduced.simplified {
            Some(function) => self.local_callee_ir(callee.rva, function, cancel),
            None => Ok(None),
        }
    }

    fn recover_modeled_strings(
        &self,
        root: &ir::Function,
        graph: &ir::calls::graph::Graph,
        cancel: Cancellation<'_>,
    ) -> Result<ir::strings::Report, Cancelled> {
        cancel.check()?;
        let rva = root
            .entry_va
            .checked_sub(self.pe.image_base)
            .and_then(|rva| u32::try_from(rva).ok());
        if rva.is_some_and(|rva| {
            !pe::unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, rva)
                .is_ok_and(|info| info.is_none_or(|info| info.handler_flags == 0))
        }) {
            return Ok(ir::strings::Report::skipped(
                "Exception edges or unresolved unwind data are outside the string model.",
            ));
        }
        let mut helpers = Vec::new();
        for callee in graph.functions.values() {
            cancel.check()?;
            if self.has_independent_local_scope(callee, root, graph) {
                helpers.push(&callee.function);
            }
        }
        ir::strings::recover(root, &helpers, &self.raw, &self.pe, cancel)
    }

    fn has_independent_local_scope(
        &self,
        callee: &ir::calls::graph::LocalFunction,
        root: &ir::Function,
        graph: &ir::calls::graph::Graph,
    ) -> bool {
        let rva = callee.rva;
        let info = pe::unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, rva);
        let Some(last) = callee.function.instructions.last() else {
            return false;
        };
        let Some(end) = last
            .source
            .rva
            .and_then(|rva| rva.checked_add(last.source.byte_len))
        else {
            return false;
        };
        match info {
            Ok(Some(info)) if info.handler_flags == 0 && end <= info.range.end_rva => {}
            Ok(None)
                if self.x64_function_table.warnings.is_empty()
                    && !self
                        .x64_function_table
                        .ranges
                        .iter()
                        .take_while(|range| range.start_rva < end)
                        .any(|range| range.end_rva > rva) => {}
            _ => return false,
        }
        callee.function.instructions.iter().all(|instruction| {
            let Some(start) = instruction.source.rva else {
                return false;
            };
            let va = instruction.source.va;
            start >= rva
                && (va == callee.function.entry_va || !graph.functions.contains_key(&va))
                && root
                    .instructions
                    .binary_search_by_key(&va, |i| i.source.va)
                    .is_err()
        })
    }

    fn local_call_sites(
        &self,
        function: &ir::Function,
        remaining: &mut usize,
        limited: &mut bool,
        cancel: Cancellation<'_>,
    ) -> Result<Vec<(usize, u64)>, AnalysisError> {
        let mut sites = Vec::new();
        for (index, instruction) in function.instructions.iter().enumerate() {
            cancel.check()?;
            let ir::Operation::Call { target, .. } = instruction.operation else {
                continue;
            };
            let va = match target {
                ir::Target::Direct { va } => va,
                ir::Target::Indirect { .. } => {
                    let Some(proof) = function.indirect_target(instruction.source.va) else {
                        continue;
                    };
                    proof.target_va
                }
            };
            let Some(rva) = va
                .checked_sub(self.pe.image_base)
                .and_then(|rva| u32::try_from(rva).ok())
            else {
                continue;
            };
            if !self.has_file_backed_code_at(rva)
                || (va != function.entry_va
                    && function
                        .instructions
                        .binary_search_by_key(&va, |insn| insn.source.va)
                        .is_ok())
            {
                continue;
            }
            if *remaining == 0 {
                *limited = true;
                break;
            }
            *remaining -= 1;
            sites.push((index, va));
        }
        Ok(sites)
    }

    fn local_callee(
        &self,
        va: u64,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ir::calls::graph::LocalFunction>, AnalysisError> {
        self.local_callee_with(va, false, cancel)
    }

    /// `local_callee`, also returning a callee whose frame is partial when
    /// `allow_partial` is set (graph discovery, `Graph::partial`).
    fn local_callee_with(
        &self,
        va: u64,
        allow_partial: bool,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ir::calls::graph::LocalFunction>, AnalysisError> {
        let view = match self.disassemble_inner(va, ir::calls::CALLEE_INSTRUCTIONS, false, cancel) {
            Ok(view) => view,
            Err(e @ AnalysisError::Cancelled(_)) => return Err(e),
            Err(_) => return Ok(None),
        };
        self.local_callee_view(view, allow_partial, cancel)
    }

    fn local_callee_view(
        &self,
        view: DisasmView,
        allow_partial: bool,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ir::calls::graph::LocalFunction>, AnalysisError> {
        if !view.diagnostics.complete
            || view.diagnostics.invalid_instructions != 0
            || view.instructions.is_empty()
        {
            return Ok(None);
        }
        self.local_callee_ir_with(
            view.base_rva,
            self.lift_view(&view, cancel)?,
            allow_partial,
            cancel,
        )
    }

    fn local_callee_ir(
        &self,
        rva: u32,
        callee: ir::Function,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ir::calls::graph::LocalFunction>, AnalysisError> {
        self.local_callee_ir_with(rva, callee, false, cancel)
    }

    fn local_callee_ir_with(
        &self,
        rva: u32,
        callee: ir::Function,
        allow_partial: bool,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ir::calls::graph::LocalFunction>, AnalysisError> {
        if callee.instructions.windows(2).any(|pair| {
            pair[0]
                .source
                .next_va()
                .is_none_or(|end| end > pair[1].source.va)
        }) || !callee
            .instructions
            .iter()
            .any(|instruction| matches!(instruction.operation, ir::Operation::Return { .. }))
        {
            return Ok(None);
        }
        let (frame, stack_states) = self.frame_for(&callee, cancel)?;
        if frame.partial && !allow_partial {
            return Ok(None);
        }
        let mut image =
            crate::decompile::render::Image(&self.raw, &self.pe).call_facts(&callee, cancel)?;
        if image.code_is_read_only {
            for instruction in &callee.instructions {
                cancel.check()?;
                if let ir::Operation::Call {
                    target: ir::Target::Direct { va },
                    ..
                } = instruction.operation
                    && let Some(import) = self.thunk_import(va)
                    && import.prototype.as_ref().is_some_and(|prototype| {
                        crate::win32_api::is_vcruntime_fill(
                            &import.library,
                            &import.symbol,
                            prototype,
                        )
                    })
                    && let Some((_, slot)) = self.import_thunk(va)
                    && pe::metadata::read_only_import_slot(&self.raw, &self.pe, slot, cancel)?
                {
                    image.fill_thunks.insert(va);
                }
            }
        }
        Ok(Some(ir::calls::graph::LocalFunction {
            rva,
            function: callee,
            frame,
            stack_states,
            image,
        }))
    }

    fn frame_for(
        &self,
        ir: &ir::Function,
        cancel: Cancellation<'_>,
    ) -> Result<(ir::frame::Analysis, Vec<ir::frame::StackState>), AnalysisError> {
        let entry_rva = ir
            .entry_va
            .checked_sub(self.pe.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .ok_or(AnalysisError::AddressOverflow)?;
        let metadata =
            pe::unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, entry_rva);
        let contracts = self.import_contracts(ir, cancel)?;
        Ok(ir::frame::recover_file_backed_with(
            ir,
            metadata,
            &self.raw,
            &self.pe,
            (!contracts.is_empty()).then_some(&contracts),
            cancel,
        )?)
    }

    /// Calls through a verified import binding (a direct call to a `jmp
    /// [slot]` thunk or a `call [slot]`, with a read-only slot the loader
    /// fills once) whose typed contract the frame flow can use, by call site.
    fn import_contracts(
        &self,
        function: &ir::Function,
        cancel: Cancellation<'_>,
    ) -> Result<std::collections::BTreeMap<u64, ir::frame::ProvedCall>, Cancelled> {
        let mut sites = Vec::new();
        for instruction in &function.instructions {
            cancel.check()?;
            let slot = match instruction.operation {
                ir::Operation::Call {
                    target: ir::Target::Direct { va },
                    ..
                } => self.import_thunk(va).map(|(_, slot)| slot),
                ir::Operation::Call {
                    target:
                        ir::Target::Indirect {
                            location:
                                ir::Location::Memory {
                                    address,
                                    width: ir::Width::W64,
                                },
                        },
                    ..
                } if address.base.is_none() && address.index.is_none() => address
                    .displacement
                    .checked_sub(self.pe.image_base)
                    .and_then(|rva| u32::try_from(rva).ok()),
                _ => None,
            };
            if let Some(slot) = slot {
                sites.push((instruction.source.va, slot));
            }
        }
        let mut contracts = std::collections::BTreeMap::new();
        if sites.is_empty() {
            return Ok(contracts);
        }
        let imports = crate::references::import_slots(
            &self.raw,
            &self.pe,
            std::iter::empty(),
            sites.iter().map(|&(_, slot)| slot),
        );
        for (va, slot) in sites {
            cancel.check()?;
            let Some((library, symbol)) = imports.get(&slot) else {
                continue;
            };
            let Some(contract) = crate::win32_api::prototype(self.pe.machine, library, symbol)
                .and_then(|prototype| {
                    crate::decompile::render::frame_contract(library, symbol, &prototype)
                })
            else {
                continue;
            };
            if pe::metadata::read_only_import_slot(&self.raw, &self.pe, slot, cancel)? {
                contracts.insert(va, contract);
            }
        }
        Ok(contracts)
    }

    fn disassemble_inner(
        &self,
        addr: u64,
        count: u32,
        follow_calls: bool,
        cancel: Cancellation<'_>,
    ) -> Result<DisasmView, AnalysisError> {
        self.disassemble_scoped(addr, count, follow_calls, None, cancel)
    }

    fn disassemble_scoped(
        &self,
        addr: u64,
        count: u32,
        follow_calls: bool,
        scope: Option<DisassemblyScope<'_>>,
        cancel: Cancellation<'_>,
    ) -> Result<DisasmView, AnalysisError> {
        cancel.check()?;
        if !self.pe.ok {
            return Err(AnalysisError::InvalidPe(
                self.pe
                    .error
                    .clone()
                    .unwrap_or_else(|| "invalid PE image".into()),
            ));
        }
        let bits = self.instruction_bitness()?;
        let rva = self.normalize_rva(addr)?;
        let selected = self
            .pe
            .sections
            .iter()
            .position(|section| section.contains_rva(rva))
            .ok_or(AnalysisError::NonExecutableAddress(rva))?;
        let section = &self.pe.sections[selected];
        if !section.executable {
            return Err(AnalysisError::NonExecutableAddress(rva));
        }
        if rva - section.vaddr >= section.raw_size {
            return Err(AnalysisError::NotFileBacked(rva));
        }
        let virtual_addr = self
            .pe
            .image_base
            .checked_add(rva as u64)
            .ok_or(AnalysisError::AddressOverflow)?;
        let (mapped, mut warnings) = self.mapped_regions(selected, MAX_MAPPED_CODE_BYTES)?;
        let single;
        let fragments;
        let regions: &[disasm::CodeRegion<'_>] = match scope {
            Some(DisassemblyScope::Pdb(size)) => {
                single = [self.scoped_code_region(rva, size)?];
                &single
            }
            Some(DisassemblyScope::PeRanges(ranges)) => {
                fragments = ranges
                    .iter()
                    .map(|range| {
                        let size = range
                            .end_rva
                            .checked_sub(range.start_rva)
                            .ok_or(AnalysisError::InvalidProcedureRange)?;
                        self.scoped_code_region(range.start_rva, size)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                &fragments
            }
            None => &mapped,
        };
        let count = count.clamp(1, MAX_INSTRUCTION_COUNT) as usize;
        let limits = disasm::DisassemblyLimits {
            max_instructions: count,
            max_decode_attempts: count * 4,
            max_work_items: count * 4 + 64,
            follow_calls,
        };
        let mut result = disasm::disassemble_regions_cancellable(
            regions,
            &[virtual_addr],
            bits,
            limits,
            cancel,
        )?;
        let (jump_tables, indirect_targets) = if bits == 64 {
            let input = switches::ProofInput {
                bytes: &self.raw,
                pe: &self.pe,
                catalog: &self.function_catalog,
                runtime_functions: &self.x64_function_table,
                entry_rva: rva,
                regions,
                call_regions: &mapped,
                loader_slots: pe::loader_owned_pointer_range(&self.raw, &self.pe),
            };
            let (mut tables, targets) =
                switches::recover(&mut result, &input, limits, &mut warnings, cancel)?;
            if tables.is_empty()
                && targets.is_empty()
                && result.diagnostics.complete
                && result
                    .instructions
                    .iter()
                    .any(|i| i.is_jmp && i.target.is_none())
                && let Ok(Some(unwind)) =
                    pe::unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, rva)
                && let Some(table) =
                    switches::stack::recover(&mut result, &input, &unwind, limits, cancel)?
            {
                tables.push(table);
            }
            (tables, targets)
        } else {
            (Vec::new(), Vec::new())
        };
        if scope.is_some() {
            // Calls can identify an entry outside the selected procedure.
            // Its code is visited only during a separate callee analysis.
            result
                .function_entries
                .extend(result.instructions.iter().filter_map(|i| {
                    i.target
                        .filter(|&target| i.is_call && switches::executable_entry(&mapped, target))
                }));
            result.function_entries.sort_unstable();
            result.function_entries.dedup();
        }
        match result.diagnostics.stop_reason {
            Some(disasm::DisassemblyStopReason::InvalidRegion) => {
                return Err(AnalysisError::InvalidMapping);
            }
            Some(disasm::DisassemblyStopReason::AddressOverflow) => {
                return Err(AnalysisError::AddressOverflow);
            }
            Some(disasm::DisassemblyStopReason::UnsupportedBitness) => {
                return Err(AnalysisError::UnsupportedMachine(self.pe.machine));
            }
            Some(reason) => warnings.push(format!(
                "Instruction analysis is partial: {reason:?} after {} decoded instructions.",
                result.instructions.len(),
            )),
            None => {}
        }
        if result.diagnostics.invalid_instructions != 0 {
            warnings.push(format!(
                "{} invalid instruction(s) ended recursive paths; these bytes were not interpreted as code.",
                result.diagnostics.invalid_instructions,
            ));
        }
        if result.diagnostics.out_of_range_targets != 0 {
            let range = match scope {
                Some(DisassemblyScope::Pdb(_)) => "the selected PDB procedure",
                Some(DisassemblyScope::PeRanges(_)) => "the selected PE code ranges",
                None => "the mapped, file-backed executable sections",
            };
            warnings.push(format!(
                "{} direct branch/call target(s) were outside {range}.",
                result.diagnostics.out_of_range_targets
            ));
        }
        let indirect = result
            .instructions
            .iter()
            .filter(|instruction| {
                instruction.is_branch()
                    && instruction.target.is_none()
                    && switches::table_at(&jump_tables, instruction.address).is_none()
                    && indirect::target_at(&indirect_targets, instruction.address).is_none()
            })
            .count();
        if indirect != 0 {
            warnings.push(format!(
                "{indirect} indirect branch/call target(s) remain unresolved."
            ));
        }
        let additional = jump_tables
            .iter()
            .flat_map(|table| table.cases.iter().map(|case| case.target_va))
            .chain(indirect_targets.iter().map(|proof| proof.target_va));
        let mut blocks = disasm::build_cfg_with_leaders(&result.instructions, additional);
        for block in &mut blocks {
            if let Some(proof) = block
                .instructions
                .last()
                .and_then(|&va| indirect::target_at(&indirect_targets, va))
                && proof.kind == indirect::Kind::Jump
                && result
                    .instructions
                    .binary_search_by_key(&proof.target_va, |i| i.address)
                    .is_ok()
            {
                block.succs.push(proof.target_va);
            }
            if let Some(table) = block
                .instructions
                .last()
                .and_then(|&address| switches::table_at(&jump_tables, address))
            {
                block.succs.extend(table.cases.iter().filter_map(|case| {
                    result
                        .instructions
                        .binary_search_by_key(&case.target_va, |i| i.address)
                        .is_ok()
                        .then_some(case.target_va)
                }));
                block.succs.sort_unstable();
                block.succs.dedup();
            }
        }
        Ok(DisasmView {
            base_rva: rva,
            entry_va: None,
            instructions: result.instructions,
            blocks,
            function_entries: result.function_entries,
            references: Vec::new(),
            jump_tables,
            indirect_targets,
            seh: None,
            cxx_eh: None,
            diagnostics: result.diagnostics,
            warnings,
        })
    }

    fn disassemble_with_exception_data(
        &self,
        addr: u64,
        count: u32,
        follow_calls: bool,
        cancel: Cancellation<'_>,
    ) -> Result<DisasmView, AnalysisError> {
        let mut view = self.disassemble_inner(addr, count, follow_calls, cancel)?;
        if self.pe.machine == 0x8664 {
            self.attach_exception_data(&mut view, cancel)?;
        }
        Ok(view)
    }

    fn attach_exception_data(
        &self,
        view: &mut DisasmView,
        cancel: Cancellation<'_>,
    ) -> Result<(), AnalysisError> {
        let Ok(Some(info)) =
            pe::unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, view.base_rva)
        else {
            return Ok(());
        };
        let Some(handler_rva) = info.handler_rva else {
            return Ok(());
        };
        cancel.check()?;
        let Some(import) = pe::seh::handler_import(&self.raw, &self.pe, handler_rva) else {
            view.warnings
                .push(pe::seh::Error::UnknownHandler(handler_rva).to_string());
            return Ok(());
        };
        let symbol = pe::seh::c_runtime(&import.library).then_some(import.symbol.as_str());
        let format = match symbol {
            Some("__C_specific_handler") => {
                match pe::seh::recover(
                    &self.raw,
                    &self.pe,
                    &self.x64_function_table,
                    &info,
                    import,
                    &view.instructions,
                    cancel,
                ) {
                    Ok(table) => view.seh = table,
                    Err(pe::seh::Error::Cancelled(err)) => return Err(err.into()),
                    Err(err) => view.warnings.push(err.to_string()),
                }
                return Ok(());
            }
            Some("__CxxFrameHandler3") => pe::cxx_eh::Format::FrameHandler3,
            Some("__CxxFrameHandler4") => pe::cxx_eh::Format::FrameHandler4,
            _ => {
                view.warnings.push(
                    pe::seh::Error::UnsupportedHandler(import.library, import.symbol).to_string(),
                );
                return Ok(());
            }
        };
        match pe::cxx_eh::recover(
            &self.raw,
            &self.pe,
            &info,
            import,
            format,
            &view.instructions,
            cancel,
        ) {
            Ok(table) => view.cxx_eh = Some(table),
            Err(pe::cxx_eh::Error::Cancelled(err)) => return Err(err.into()),
            Err(err) => view.warnings.push(err.to_string()),
        }
        Ok(())
    }

    pub(crate) fn instruction_bitness(&self) -> Result<u32, AnalysisError> {
        match self.pe.machine {
            0x014C => Ok(32),
            0x8664 => Ok(64),
            machine => Err(AnalysisError::UnsupportedMachine(machine)),
        }
    }

    fn normalize_rva(&self, addr: u64) -> Result<u32, AnalysisError> {
        if addr == 0 {
            return self
                .is_mapped(self.pe.entry_rva)
                .then_some(self.pe.entry_rva)
                .ok_or(AnalysisError::UnmappedAddress(self.pe.entry_rva as u64));
        }
        if let Some(rva) = addr
            .checked_sub(self.pe.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .filter(|&rva| self.is_mapped(rva))
        {
            return Ok(rva);
        }
        if let Some(rva) = u32::try_from(addr).ok().filter(|&rva| self.is_mapped(rva)) {
            return Ok(rva);
        }
        Err(AnalysisError::UnmappedAddress(addr))
    }

    fn is_mapped(&self, rva: u32) -> bool {
        rva < self.pe.size_of_headers
            || self
                .pe
                .sections
                .iter()
                .any(|section| section.contains_rva(rva))
    }

    pub(crate) fn mapped_regions(
        &self,
        selected: usize,
        budget: usize,
    ) -> Result<(Vec<disasm::CodeRegion<'_>>, Vec<String>), AnalysisError> {
        let mut regions = Vec::new();
        let mut warnings = Vec::new();
        let mut mapped_bytes = 0usize;
        // Selected section first ensures an unrelated earlier section cannot
        // consume its budget. The disassembler sorts descriptors, not bytes.
        let order = std::iter::once(selected)
            .chain((0..self.pe.sections.len()).filter(|&index| index != selected));
        for index in order {
            let section = &self.pe.sections[index];
            if !section.executable || section.raw_size == 0 {
                continue;
            }
            let size = section.raw_size as usize;
            if size > budget.saturating_sub(mapped_bytes) {
                if index == selected {
                    return Err(AnalysisError::SectionTooLarge {
                        size,
                        limit: budget,
                    });
                }
                warnings.push(format!(
                    "Executable section '{}' was omitted by the {budget}-byte mapped-code budget.",
                    section.name,
                ));
                continue;
            }
            let base = self
                .pe
                .image_base
                .checked_add(section.vaddr as u64)
                .filter(|base| base.checked_add(size as u64).is_some());
            let Some(base) = base else {
                if index == selected {
                    return Err(AnalysisError::AddressOverflow);
                }
                warnings.push(format!(
                    "Executable section '{}' was omitted because its virtual address overflows u64.",
                    section.name,
                ));
                continue;
            };
            let start = section.raw_ptr as usize;
            let bytes = start
                .checked_add(size)
                .and_then(|end| self.raw.get(start..end))
                .ok_or(AnalysisError::InvalidMapping)?;
            regions.push(disasm::CodeRegion { base, bytes });
            mapped_bytes += size;
        }
        Ok((regions, warnings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe_tail_fixture(caller: &[u8], callee: &[u8]) -> AnalysisSnapshot {
        let mut code = vec![0xcc; 0x10 + callee.len()];
        code[..caller.len()].copy_from_slice(caller);
        code[0x10..].copy_from_slice(callee);
        let mut metadata = [0; 16];
        metadata[..4].copy_from_slice(&0x1010_u32.to_le_bytes());
        metadata[4..8].copy_from_slice(&(0x1010 + callee.len() as u32).to_le_bytes());
        metadata[8..12].copy_from_slice(&0x200c_u32.to_le_bytes());
        metadata[12] = 1; // Unwind version 1, no prologue or handlers.
        let mut raw = fixture(
            0x8664,
            0x1_4000_0000,
            0x1000,
            &[
                section(0x1000, &code),
                FixtureSection {
                    executable: false,
                    ..section(0x2000, &metadata)
                },
            ],
        );
        raw[0x120..0x124].copy_from_slice(&0x2000_u32.to_le_bytes());
        raw[0x124..0x128].copy_from_slice(&12_u32.to_le_bytes());
        AnalysisSnapshot::from_bytes(raw)
    }

    #[test]
    fn pe_tail_scope_requires_a_separate_callee_and_restored_stack() {
        for (caller, accepts) in [
            (&[0xeb, 0x0e][..], true),                          // jmp 1010
            (&[0x85, 0xc9, 0x74, 0x0c, 0xeb, 0x0a][..], false), // je 1010; jmp 1010
            (&[0x48, 0x83, 0xec, 0x08, 0xeb, 0x0a][..], false), // sub rsp,8; jmp 1010
            (&[0x48, 0x89, 0x14, 0x24, 0xeb, 0x0a][..], false), // mov [rsp],rdx; jmp 1010
            (&[0x48, 0x89, 0x11, 0xeb, 0x0b][..], false),       // mov [rcx],rdx; jmp 1010
            (&[0x89, 0x44, 0x0d, 0, 0xeb, 0x0a][..], false),    // mov [rbp+rcx],eax; jmp 1010
            (&[0xeb, 0x13][..], false),                         // jmp 1015, inside callee
        ] {
            let image = pe_tail_fixture(caller, &[0xb8, 7, 0, 0, 0, 0xc3]); // mov eax,7; ret
            let view = image.disassemble_function(0x1000, 20).unwrap();
            let (rendered, prepared) = image
                .decompile_view(
                    &view,
                    Default::default(),
                    Some(decompile::Renderer::Ast),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            let prepared = prepared.unwrap();
            if accepts {
                assert!(view.instructions.len() > 1);
                assert_eq!(prepared.ir.instructions.len(), 1);
                let frame = prepared.frame.unwrap();
                assert_eq!(frame.call_sites.len(), 1);
                assert!(frame.call_sites[0].tail);
                assert!(
                    rendered.source.contains("tail_call("),
                    "{}",
                    rendered.source
                );
            } else {
                assert_eq!(prepared.ir.instructions.len(), view.instructions.len());
                assert!(!rendered.source.contains("tail_call("));
                assert!(!rendered.source.contains("tail_transfer("));
            }
        }
    }

    #[test]
    fn pe_tail_transfer_preserves_the_target_without_inventing_a_result() {
        // jmp 1010; callee's mov eax,[rcx+rdx] has an unproved footprint.
        let image = pe_tail_fixture(&[0xeb, 0x0e], &[0x8b, 0x04, 0x11, 0xc3]);
        let base = image.pe.image_base;
        let view = image.disassemble_function(0x1000, 20).unwrap();
        let (rendered, prepared) = image
            .decompile_view(
                &view,
                Default::default(),
                Some(decompile::Renderer::C),
                false,
                None,
                Cancellation::NEVER,
            )
            .unwrap();
        let prepared = prepared.unwrap();
        assert_eq!(prepared.ir.instructions.len(), 1);
        assert_eq!(
            prepared.c_refusal,
            Some(decompile::CRefusal::UnprovenTailTransfer {
                address: base + 0x1000,
                target: base + 0x1010,
            })
        );
        let ast = rendered.ast.unwrap();
        assert!(ast.signature.unresolved_result);
        assert_eq!(ast.signature.integer_result, None);
        assert_eq!(rendered.control_flow.unwrap().unresolved_transfers, 0);
        assert!(ast.stmts.iter().any(
            |stmt| matches!(stmt.kind, decompile::ast::StmtKind::TailTransfer {
                target_va,
            } if target_va == base + 0x1010)
        ));
        let error = decompile::eval::run(
            &ast,
            ir::evaluate::Machine::strict(),
            20,
            Cancellation::NEVER,
        );
        assert!(
            matches!(error, Err(decompile::eval::Error::TailTransfer { target_va, .. })
            if target_va == base + 0x1010)
        );
    }

    #[test]
    fn pe_tail_transfer_allows_a_partial_frame_with_proved_stack_flow() {
        // lea rax,[rbp+rcx]; jmp 1010. Frame analysis cannot normalize the LEA.
        let image = pe_tail_fixture(
            &[0x48, 0x8d, 0x44, 0x0d, 0, 0xeb, 0x09],
            &[0xb8, 7, 0, 0, 0, 0xc3],
        );
        let view = image.disassemble_function(0x1000, 20).unwrap();
        let (rendered, prepared) = image
            .decompile_view(
                &view,
                Default::default(),
                Some(decompile::Renderer::Ast),
                false,
                None,
                Cancellation::NEVER,
            )
            .unwrap();
        let prepared = prepared.unwrap();
        assert!(prepared.frame.unwrap().partial);
        assert_eq!(prepared.ir.instructions.len(), 2);
        assert!(
            rendered.source.contains("tail_transfer("),
            "{}",
            rendered.source
        );
    }

    #[test]
    fn procedure_jumps_use_independent_ranges_without_claiming_a_tail_frame() {
        use crate::decompile::{ast, eval};
        use crate::ir::{Gpr, evaluate::Machine};
        use crate::test_pe_builder::{CODE, DIR_EXCEPTION, Format, PeBuilder, RDATA};

        let caller_store = [0x48, 0x89, 0x14, 0x24, 0xeb, 0x1a];
        for (caller, caller_extent, exported, accepts) in [
            (caller_store, Some(6), true, true),   // changed return slot
            (caller_store, None, true, false),     // no caller range
            (caller_store, Some(5), true, false),  // truncated caller range
            (caller_store, Some(6), false, false), // private destination
            ([0x48, 0x89, 0x14, 0x24, 0xeb, 0x1f], Some(6), true, false), // enters callee mid-body
            ([0x85, 0xc9, 0x74, 0x1c, 0xeb, 0x1a], Some(6), true, false), // conditional entry too
        ] {
            let mut code = [0xcc; 0x26];
            code[..6].copy_from_slice(&caller);
            code[0x20..].copy_from_slice(&[0xb8, 7, 0, 0, 0, 0xc3]);
            let mut builder = PeBuilder::new(Format::Pe32Plus);
            let text = builder.section(".text", &code, CODE);
            let entry = builder.section_rva(text);
            let unwind = builder.section(".xdata", &[1, 0, 0, 0], RDATA);
            let unwind_rva = builder.section_rva(unwind);
            let mut records = Vec::new();
            if let Some(size) = caller_extent {
                records.extend([entry, entry + size, unwind_rva]);
            }
            records.extend([entry + 0x20, entry + 0x26, unwind_rva]);
            let pdata = records
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>();
            let tables = builder.section(".pdata", &pdata, RDATA);
            builder
                .directory(DIR_EXCEPTION, tables, 0, pdata.len() as u32)
                .entry(text, 0);
            if exported {
                builder.export("destination", text, 0x20);
            }
            let image = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let view = image.disassemble_function(u64::from(entry), 30).unwrap();
            let (rendered, prepared) = image
                .decompile_view(
                    &view,
                    Default::default(),
                    Some(decompile::Renderer::C),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            let prepared = prepared.unwrap();
            let ast = rendered.ast.unwrap();
            let entry_va = image.pe.image_base + u64::from(entry);
            let target = entry_va + 0x20;
            if accepts {
                assert_eq!(prepared.ir.instructions.len(), 2);
                assert!(ast.signature.unresolved_result);
                assert_eq!(
                    prepared.c_refusal,
                    Some(decompile::CRefusal::UnprovenProcedureJump {
                        address: entry_va + 4,
                        target
                    })
                );
                assert_eq!(rendered.control_flow.unwrap().unresolved_transfers, 0);
                let jump = ast.stmts.iter().find(|stmt| {
                    matches!(stmt.kind, ast::StmtKind::ProcedureJump { target_va } if target_va == target)
                }).unwrap();
                assert_eq!(jump.origins[0].va, entry_va + 4);
                let mut machine = Machine::strict();
                machine.set_register(Gpr::Rsp, 0x8008);
                machine.set_register(Gpr::Rdx, 0x2000);
                machine.map_memory(0x8008, vec![0; 8], true).unwrap();
                assert!(matches!(
                    eval::run(&ast, machine, 40, Cancellation::NEVER),
                    Err(eval::Error::ProcedureJump { target_va, .. }) if target_va == target
                ));
            } else {
                assert_eq!(prepared.ir.instructions.len(), view.instructions.len());
                assert!(!ast.stmts.iter().any(|stmt| matches!(
                    stmt.kind,
                    ast::StmtKind::ProcedureJump { .. } | ast::StmtKind::TailTransfer { .. }
                )));
            }
        }
    }

    #[test]
    fn pe_tail_scope_keeps_chained_ranges_and_nested_callees_separate() {
        let tail = &[0xeb, 0x0e][..]; // jmp 1010
        let alternate_entry = &[0x85, 0xc9, 0x74, 0x1c, 0xeb, 0x0a][..]; // je 1020; jmp 1010
        let jump = &[0xeb, 0x0e][..]; // jmp 1020
        // test ecx,ecx; je tail; mov [rcx],eax; ret; tail: jmp 1020.
        let return_store = &[0x85, 0xc9, 0x74, 3, 0x89, 1, 0xc3, 0xeb, 7][..];
        // The store now falls through to the tail.
        let reaching_store = &[0x85, 0xc9, 0x74, 3, 0x89, 1, 0x90, 0xeb, 7][..];
        let unbalanced = &[0x53, 0xeb, 0x0d][..]; // push rbx; jmp 1020
        for (caller, body, primary_end, child_header, parent_unwind, rendered_tail) in [
            (tail, jump, 0x1012_u32, 0x21, 0x2018_u32, Some("tail_call(")),
            (tail, jump, 0x1012, 1, 0x2018, Some("tail_transfer(")),
            (
                tail,
                return_store,
                0x1019,
                1,
                0x2018,
                Some("tail_transfer("),
            ),
            (tail, reaching_store, 0x1019, 1, 0x2018, None),
            (tail, unbalanced, 0x1013, 1, 0x2018, None),
            (tail, jump, 0x1012, 0x21, 0x2030, None), // The chain names an unrecorded parent.
            (tail, jump, 0x1011, 0x21, 0x2018, None), // The primary ends inside the jump.
            (alternate_entry, jump, 0x1012, 0x21, 0x2018, None),
        ] {
            let mut code = [0xcc; 0x26];
            code[..caller.len()].copy_from_slice(caller);
            code[0x10..0x10 + body.len()].copy_from_slice(body);
            code[0x20..].copy_from_slice(&[0xb8, 7, 0, 0, 0, 0xc3]); // mov eax,7; ret
            let mut metadata = [0; 44];
            for (i, word) in [0x1010_u32, primary_end, 0x2018, 0x1020, 0x1026, 0x201c]
                .into_iter()
                .enumerate()
            {
                metadata[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
            }
            metadata[24] = 1;
            metadata[28] = child_header;
            for (trailer, word) in metadata[32..].as_chunks_mut::<4>().0.iter_mut().zip([
                0x1010_u32,
                primary_end,
                parent_unwind,
            ]) {
                *trailer = word.to_le_bytes();
            }
            let mut raw = fixture(
                0x8664,
                0x1_4000_0000,
                0x1000,
                &[
                    section(0x1000, &code),
                    FixtureSection {
                        executable: false,
                        ..section(0x2000, &metadata)
                    },
                ],
            );
            raw[0x120..0x124].copy_from_slice(&0x2000_u32.to_le_bytes());
            raw[0x124..0x128].copy_from_slice(&24_u32.to_le_bytes());
            let image = AnalysisSnapshot::from_bytes(raw);
            let view = image.disassemble_function(0x1000, 30).unwrap();
            let (rendered, prepared) = image
                .decompile_view(
                    &view,
                    Default::default(),
                    Some(decompile::Renderer::Ast),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            let prepared = prepared.unwrap();
            if let Some(text) = rendered_tail {
                assert_eq!(prepared.ir.instructions.len(), 1);
                assert!(rendered.source.contains(text), "{}", rendered.source);
            } else {
                assert_eq!(prepared.ir.instructions.len(), view.instructions.len());
                assert!(!rendered.source.contains("tail_call("));
                assert!(!rendered.source.contains("tail_transfer("));
            }
        }
    }

    #[test]
    fn pe_tail_scope_can_use_an_export_after_a_read_only_call() {
        use crate::test_pe_builder::{CODE, Format, PeBuilder};

        let read_only = &[0x8b, 1, 0xc3][..]; // mov eax,[rcx]; ret
        let writes_pointer = &[0x89, 0x11, 0x8b, 1, 0xc3][..]; // mov [rcx],edx; mov eax,[rcx]; ret
        for (stack_bytes, helper, exported, crosses_entry, scoped) in [
            (0x28, read_only, true, false, true),
            (8, read_only, true, false, false), // The call home area overlaps the return slot.
            (0x28, writes_pointer, true, false, false),
            (0x28, read_only, false, false, false),
            (0x28, read_only, true, true, false),
        ] {
            let mut code = [0xcc; 0x45];
            code[..15].copy_from_slice(&[
                0x48,
                0x83,
                0xec,
                stack_bytes, // sub rsp,stack_bytes
                0xe8,
                0x37,
                0,
                0,
                0, // call helper at +0x40
                0x48,
                0x83,
                0xc4,
                stack_bytes, // add rsp,stack_bytes
                0xeb,
                0x11, // jmp target at +0x20
            ]);
            let head = if crosses_entry {
                [0x85, 0xc9, 0x74, 0x0c] // test ecx; je neighbor
            } else {
                [0x90; 4]
            };
            code[0x20..0x24].copy_from_slice(&head);
            code[0x24..0x2a].copy_from_slice(&[0xb8, 7, 0, 0, 0, 0xc3]); // mov eax,7; ret
            code[0x30] = 0xc3;
            code[0x40..0x40 + helper.len()].copy_from_slice(helper);
            let mut builder = PeBuilder::new(Format::Pe32Plus);
            let text = builder.section(".text", &code, CODE);
            let entry = builder.section_rva(text);
            builder.entry(text, 0);
            if exported {
                builder
                    .export("target", text, 0x20)
                    .export("neighbor", text, 0x30);
            }
            let image = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let view = image.disassemble_function(entry.into(), 48).unwrap();
            let (rendered, prepared) = image
                .decompile_view(
                    &view,
                    Default::default(),
                    Some(decompile::Renderer::Ast),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            let prepared = prepared.unwrap();
            if scoped {
                assert!(image.x64_function_table.ranges.is_empty());
                assert_eq!(prepared.ir.instructions.len(), 4);
                assert!(
                    rendered.source.contains("tail_call("),
                    "{}",
                    rendered.source
                );
                let frame = prepared.frame.unwrap();
                assert!(frame.call_sites.iter().any(|site| {
                    !site.tail
                        && site.has_closed_integer_proof()
                        && site
                            .pointer_memory
                            .is_some_and(|memory| memory.reads && !memory.writes)
                }));
            } else {
                assert_eq!(prepared.ir.instructions.len(), view.instructions.len());
                assert!(!rendered.source.contains("tail_call("));
                assert!(!rendered.source.contains("tail_transfer("));
            }
        }
    }

    #[test]
    fn pe_tail_scope_requires_a_reached_call_to_a_private_leaf() {
        use crate::test_pe_builder::{CODE, DIR_EXCEPTION, Format, PeBuilder, RDATA};

        // The private leaf, witness and caller are separate blocks, in that order.
        let ret_value = &[0xb8, 7, 0, 0, 0, 0xc3][..]; // mov eax,7; ret
        let clobber = &[0xbb, 7, 0, 0, 0, 0xc3][..]; // mov ebx,7; ret
        let clean_tail = &[0xeb, 0xbe][..]; // jmp leaf
        let replaced_slot = &[0x48, 0x89, 0x14, 0x24, 0xeb, 0xba][..]; // mov [rsp],rdx; jmp leaf
        for (first_byte, transfer_opcode, leaf, tail, scoped) in [
            (0x48, 0xe8, ret_value, clean_tail, true),
            (0xc3, 0xe8, ret_value, clean_tail, false), // The call bytes are unreachable.
            (0xcc, 0xe8, ret_value, clean_tail, false), // INT3 ends the supported path before the call.
            (0x48, 0xe9, ret_value, clean_tail, false), // An ordinary jump cannot witness the entry.
            (0x48, 0xe8, clobber, clean_tail, false),   // The target clobbers a nonvolatile GPR.
            (0x48, 0xe8, ret_value, replaced_slot, false),
        ] {
            let mut code = [0xcc; 0x66];
            code[0x20..0x20 + leaf.len()].copy_from_slice(leaf);
            code[0x40..0x4e].copy_from_slice(&[
                first_byte,
                0x83,
                0xec,
                0x28, // sub rsp, 0x28
                transfer_opcode,
                0xd7,
                0xff,
                0xff,
                0xff, // call leaf
                0x48,
                0x83,
                0xc4,
                0x28,
                0xc3, // add rsp, 0x28; ret
            ]);
            code[0x60..0x60 + tail.len()].copy_from_slice(tail);

            let mut builder = PeBuilder::new(Format::Pe32Plus);
            let text = builder.section(".text", &code, CODE);
            let text_rva = builder.section_rva(text);
            let unwind = builder.section(".xdata", &[1, 4, 1, 0, 4, 0x42, 0, 0], RDATA);
            let mut records = Vec::new();
            records.extend_from_slice(&(text_rva + 0x40).to_le_bytes());
            records.extend_from_slice(&(text_rva + 0x4e).to_le_bytes());
            records.extend_from_slice(&builder.section_rva(unwind).to_le_bytes());
            let pdata = builder.section(".pdata", &records, RDATA);
            builder
                .directory(DIR_EXCEPTION, pdata, 0, records.len() as u32)
                .entry(text, 0x60);

            let image = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let view = image
                .disassemble_function(u64::from(text_rva + 0x60), 40)
                .unwrap();
            let (rendered, prepared) = image
                .decompile_view(
                    &view,
                    Default::default(),
                    Some(decompile::Renderer::Ast),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            let ir = prepared.unwrap().ir;
            assert!(view.instructions.len() > 1);
            if scoped {
                let [jump] = ir.instructions.as_slice() else {
                    panic!(
                        "the private leaf instructions were retained: {:?}",
                        ir.instructions
                    );
                };
                assert!(matches!(jump.operation, ir::Operation::Jump { .. }));
                assert!(rendered.source.contains("tail_call("));
            } else {
                assert_eq!(ir.instructions.len(), view.instructions.len());
                assert!(!rendered.source.contains("tail_call("));
                assert!(!rendered.source.contains("tail_transfer("));
            }
        }
    }

    #[test]
    fn shared_private_tail_requires_two_separate_exported_callers() {
        use crate::test_pe_builder::{CODE, Format, PeBuilder};

        let near_tail = &[0xeb, 0x0e][..]; // jmp from +0x10 to +0x20
        let pure_leaf = &[0xb8, 7, 0, 0, 0, 0xc3][..]; // mov eax,7; ret
        for (other, leaf, export_other, accepted) in [
            (near_tail, pure_leaf, true, true),
            (near_tail, pure_leaf, false, false),
            (&[0xc3, 0xeb, 0x0d], pure_leaf, true, false), // Unreached jump.
            (&[0x48, 0x83, 0xec, 8, 0xeb, 0x0a], pure_leaf, true, false), // Unrestored RSP.
            (
                &[0x85, 0xc9, 0x74, 0x0c, 0xeb, 0x0a],
                pure_leaf,
                true,
                false,
            ), // Conditional entry.
            (near_tail, &[0x89, 0x11, 0x8b, 0xc2, 0xc3], true, false), // Callee writes through RCX.
        ] {
            let mut code = [0xcc; 0x26];
            code[..2].copy_from_slice(&[0xeb, 0x1e]); // jmp to +0x20
            code[0x10..0x10 + other.len()].copy_from_slice(other);
            code[0x20..0x20 + leaf.len()].copy_from_slice(leaf);
            let mut builder = PeBuilder::new(Format::Pe32Plus);
            let text = builder.section(".text", &code, CODE);
            let entry = builder.section_rva(text);
            builder.entry(text, 0).export("wrapper", text, 0);
            if export_other {
                builder.export("other_wrapper", text, 0x10);
            }
            let image = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let entries = if accepted { &[0, 0x10][..] } else { &[0][..] };
            for &offset in entries {
                let view = image
                    .disassemble_function(u64::from(entry + offset), 20)
                    .unwrap();
                let (rendered, prepared) = image
                    .decompile_view(
                        &view,
                        Default::default(),
                        Some(decompile::Renderer::C),
                        false,
                        None,
                        Cancellation::NEVER,
                    )
                    .unwrap();
                let prepared = prepared.unwrap();
                assert!(view.instructions.len() > 1);
                if accepted {
                    assert_eq!(prepared.ir.instructions.len(), 1);
                    assert_eq!(rendered.dialect, Some(decompile::render::Dialect::C));
                    let frame = prepared.frame.unwrap();
                    assert!(
                        frame.call_sites[0].tail && frame.call_sites[0].has_closed_integer_proof()
                    );
                } else {
                    assert_eq!(prepared.ir.instructions.len(), view.instructions.len());
                    assert!(!rendered.source.contains("tail_transfer("));
                }
            }
        }
    }

    #[test]
    fn tail_ownership_uses_transitive_stack_confinement_without_a_scalar_hook() {
        use crate::test_pe_builder::{CODE, DIR_EXCEPTION, Format, PeBuilder, RDATA};

        let private_home = &[0x48, 0x89, 0x4c, 0x24, 8, 0x48, 0x8b, 0xc1, 0xc3][..];
        let pointer_store = &[0x88, 0x11, 0x48, 0x8b, 0xc1, 0xc3][..];
        let return_store = &[0x48, 0x89, 0x14, 0x24, 0x48, 0x8b, 0xc1, 0xc3][..];
        let unsaved_rbx = &[0xbb, 1, 0, 0, 0, 0x48, 0x8b, 0xc1, 0xc3][..];
        for (home, leaf, scoped) in [
            (0x20, private_home, true),
            (0x20, pointer_store, false),
            (0x20, return_store, false),
            (0x20, unsaved_rbx, false),
            (0x10, private_home, false),
        ] {
            let mut code = [0xcc; 0x1b4];
            code[..18].copy_from_slice(&[
                0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
                0xe8, 0x37, 0, 0, 0, // call helper at +0x40
                0x48, 0x83, 0xc4, 0x28, // add rsp,0x28
                0xe9, 0xee, 0, 0, 0, // jmp destination at +0x100
            ]);
            code[0x40..0x54].copy_from_slice(&[
                0x53, 0x48, 0x83, 0xec, home, // push rbx; sub rsp,home
                0x8b, 0xda, // mov ebx,edx
                0xe8, 0x14, 0, 0, 0, // call leaf at +0x60
                0x38, 0x18, // cmp byte ptr [rax],bl
                0x48, 0x83, 0xc4, home, 0x5b, 0xc3, // add rsp,home; pop rbx; ret
            ]);
            code[0x60..0x60 + leaf.len()].copy_from_slice(leaf);
            code[0x100..0x1b3].fill(0x90);
            code[0x1b3] = 0xc3;
            let mut builder = PeBuilder::new(Format::Pe32Plus);
            let text = builder.section(".text", &code, CODE);
            let entry = builder.section_rva(text);
            let xdata = builder.section(
                ".xdata",
                &[
                    1,
                    4,
                    1,
                    0,
                    4,
                    0x42,
                    0,
                    0,
                    1,
                    5,
                    2,
                    0,
                    5,
                    ((home / 8 - 1) << 4) | 2,
                    1,
                    0x30,
                    1,
                    0,
                    0,
                    0,
                ],
                RDATA,
            );
            let unwind = builder.section_rva(xdata);
            let mut records = Vec::new();
            for (start, end, info) in [(0, 18, 0), (0x40, 0x54, 8), (0x100, 0x1b4, 16)] {
                records.extend_from_slice(&(entry + start).to_le_bytes());
                records.extend_from_slice(&(entry + end).to_le_bytes());
                records.extend_from_slice(&(unwind + info).to_le_bytes());
            }
            let pdata = builder.section(".pdata", &records, RDATA);
            builder
                .directory(DIR_EXCEPTION, pdata, 0, records.len() as u32)
                .entry(text, 0);
            let image = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let view = image.disassemble_function(u64::from(entry), 300).unwrap();
            let (rendered, prepared) = image
                .decompile_view(
                    &view,
                    Default::default(),
                    Some(decompile::Renderer::C),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            let prepared = prepared.unwrap();
            if scoped {
                assert_eq!(prepared.ir.instructions.len(), 4, "{rendered:?}");
                assert!(rendered.source.contains("tail_transfer("));
                assert_eq!(rendered.dialect, Some(decompile::render::Dialect::Evidence));
                assert!(matches!(
                    prepared.c_refusal,
                    Some(decompile::CRefusal::UnprovenTailTransfer { .. })
                ));
            } else {
                assert!(prepared.ir.instructions.len() > 4);
                assert!(!rendered.source.contains("tail_transfer("));
            }
        }
    }

    #[test]
    fn stack_tail_dispatch_uses_only_initialized_guarded_callee_entries() {
        use crate::decompile::{ast, eval};
        use crate::ir::{Gpr, evaluate::Machine};
        use crate::test_pe_builder::{CODE, DIR_EXCEPTION, Format, PeBuilder, RDATA};

        let original = [
            0x48, 0x83, 0xec, 0x18, // sub rsp,24
            0x48, 0x8d, 0x05, 0x35, 0, 0, 0, // lea rax,[target at +0x40]
            0x48, 0x89, 0x04, 0x24, // mov [rsp],rax
            0x48, 0x8d, 0x05, 0x3a, 0, 0, 0, // lea rax,[target at +0x50]
            0x48, 0x89, 0x44, 0x24, 8, // mov [rsp+8],rax
            0x83, 0xf9, 2, 0x72, 7, // cmp ecx,2; jb +0x27
            0x31, 0xc0, 0x48, 0x83, 0xc4, 0x18, 0xc3, // xor eax,eax; add rsp,24; ret
            0x8b, 0xc1, // mov eax,ecx
            0x48, 0x8b, 0x04, 0xc4, // mov rax,[rsp+rax*8]
            0x48, 0x83, 0xc4, 0x18, 0xff, 0xe0, // add rsp,24; jmp rax
        ];
        for edits in [
            &[][..],
            &[(0x1d, 3)],                  // The guard includes an unwritten slot.
            &[(0x28, 0xc2)],               // The lookup uses an unchecked register.
            &[(0x30, 0x10)],               // The stack is still allocated at the jump.
            &[(7, 0x26)],                  // The destination's bytes belong to the caller.
            &[(0x50, 0xcc)],               // The destination has no closed leaf proof.
            &[(0x20, 0xeb), (0x21, 0xde)], // The default can re-enter the prologue.
        ] {
            let mut code = [0xcc; 0x56];
            code[..original.len()].copy_from_slice(&original);
            code[0x40..0x46].copy_from_slice(&[0xb8, 7, 0, 0, 0, 0xc3]);
            code[0x50..0x56].copy_from_slice(&[0xb8, 9, 0, 0, 0, 0xc3]);
            for &(at, byte) in edits {
                code[at] = byte;
            }
            let mut builder = PeBuilder::new(Format::Pe32Plus);
            let text = builder.section(".text", &code, CODE);
            let entry = builder.section_rva(text);
            let xdata = builder.section(".xdata", &[1, 4, 1, 0, 4, 0x22, 0, 0], RDATA);
            let unwind_rva = builder.section_rva(xdata);
            let mut record = Vec::new();
            record.extend_from_slice(&entry.to_le_bytes());
            record.extend_from_slice(&(entry + original.len() as u32).to_le_bytes());
            record.extend_from_slice(&unwind_rva.to_le_bytes());
            let pdata = builder.section(".pdata", &record, RDATA);
            builder
                .directory(DIR_EXCEPTION, pdata, 0, 12)
                .entry(text, 0);
            let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let raw = snapshot
                .disassemble_function(u64::from(entry), 100)
                .unwrap();
            let (rendered, prepared) = snapshot
                .decompile_view(
                    &raw,
                    Default::default(),
                    Some(decompile::Renderer::C),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            let prepared = prepared.unwrap();
            if !edits.is_empty() {
                assert!(
                    !rendered.source.contains("tail_transfer("),
                    "{edits:?}: {}",
                    rendered.source
                );
                assert!(
                    rendered.source.contains("unresolved_jump("),
                    "{edits:?}: {}",
                    rendered.source
                );
                continue;
            }
            let entry_va = snapshot.pe.image_base + u64::from(entry);
            assert_eq!(prepared.ir.instructions.len(), raw.instructions.len());
            assert_eq!(
                prepared.c_refusal,
                Some(decompile::CRefusal::UnprovenTailDispatch {
                    address: entry_va + 0x31
                })
            );
            assert_eq!(rendered.dialect, Some(decompile::render::Dialect::Evidence));
            assert_eq!(rendered.control_flow.unwrap().unresolved_transfers, 0);
            assert!(
                !prepared
                    .ir
                    .instructions
                    .iter()
                    .any(|i| i.source.va >= entry_va + 0x40)
            );
            let ast = rendered.ast.unwrap();
            assert!(ast.exprs.iter().any(|expr| matches!(
                &expr.kind, ast::ExprKind::Intrinsic {
                    native: Some(ast::NativeIntrinsic::StackTailTarget { load_va, targets, .. }), ..
                } if *load_va == entry_va + 0x29 && targets.as_slice() == [entry_va + 0x40, entry_va + 0x50]
            )));
            for (selector, expected) in [
                (0u64, Some(0x40)),
                (1, Some(0x50)),
                (2, None),
                (u32::MAX.into(), None),
            ] {
                let mut machine = Machine::strict();
                machine.set_register(Gpr::Rcx, selector | (0x1234_u64 << 32));
                machine.set_register(Gpr::Rsp, 0x8000);
                let mut stack = vec![0; 0x40];
                stack[0x20..0x28].copy_from_slice(&0x9000_u64.to_le_bytes());
                machine.map_memory(0x7fe0, stack, true).unwrap();
                let outcome = eval::run(&ast, machine, 128, Cancellation::NEVER);
                if let Some(rva) = expected {
                    let error = outcome.err();
                    assert!(
                        matches!(error, Some(eval::Error::TailTransfer { target_va, .. }) if target_va == entry_va + rva),
                        "{selector}: {error:?}"
                    );
                } else {
                    let ordinary = outcome.unwrap();
                    assert_eq!(ordinary.return_address, Some(0x9000));
                    assert_eq!(ordinary.machine.register(Gpr::Rax), 0);
                }
            }
        }
    }

    #[test]
    fn callback_tail_uses_the_original_full_width_argument_after_restoring_the_frame() {
        use crate::decompile::{ast, eval};
        use crate::ir::{Gpr, Register, RegisterPart, evaluate::Machine};
        use crate::test_pe_builder::{CODE, DIR_EXCEPTION, Format, PeBuilder, RDATA};

        let original = [
            0x48, 0x89, 0x5c, 0x24, 8,    // mov [rsp+8],rbx
            0x57, // push rdi
            0x48, 0x83, 0xec, 0x20, // sub rsp,32
            0x48, 0x85, 0xc9, 0x74, 0x15, // test rcx,rcx; je ordinary return
            0x48, 0x89, 0xd7, // mov rdi,rdx
            0x48, 0x89, 0xcb, // mov rbx,rcx
            0x48, 0x89, 0xf8, // mov rax,rdi
            0x48, 0x8b, 0x5c, 0x24, 0x30, // mov rbx,[rsp+48]
            0x48, 0x83, 0xc4, 0x20, 0x5f, // add rsp,32; pop rdi
            0xff, 0xe0, // jmp rax
            0x48, 0x83, 0xc4, 0x20, 0x5f, 0xc3, // add rsp,32; pop rdi; ret
        ];
        for edits in [
            &[][..],
            &[(4, 0)],       // Store over the return address.
            &[(0x15, 0x40)], // Copy only EDI into EAX.
            &[(0x1c, 0x28)], // Restore RBX from an uninitialized slot.
            &[(0x20, 0x18)], // Transfer with an unbalanced RSP.
        ] {
            let mut code = original;
            for &(offset, byte) in edits {
                code[offset] = byte;
            }
            let mut builder = PeBuilder::new(Format::Pe32Plus);
            let text = builder.section(".text", &code, CODE);
            let entry = builder.section_rva(text);
            let unwind = [1, 10, 4, 0, 10, 0x32, 6, 0x70, 5, 0x34, 6, 0];
            let xdata = builder.section(".xdata", &unwind, RDATA);
            let mut runtime = Vec::new();
            runtime.extend_from_slice(&entry.to_le_bytes());
            runtime.extend_from_slice(&(entry + code.len() as u32).to_le_bytes());
            runtime.extend_from_slice(&builder.section_rva(xdata).to_le_bytes());
            let pdata = builder.section(".pdata", &runtime, RDATA);
            builder
                .directory(DIR_EXCEPTION, pdata, 0, 12)
                .entry(text, 0);
            let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);
            let raw = snapshot
                .disassemble_function(u64::from(entry), 100)
                .unwrap();
            let (rendered, prepared) = snapshot
                .decompile_view(
                    &raw,
                    Default::default(),
                    Some(decompile::Renderer::C),
                    false,
                    None,
                    Cancellation::NEVER,
                )
                .unwrap();
            let ast = rendered.ast.unwrap();
            let terminal = ast
                .stmts
                .iter()
                .find(|stmt| matches!(stmt.kind, ast::StmtKind::CallbackTailTransfer { .. }));
            if !edits.is_empty() {
                assert!(terminal.is_none(), "{edits:?}: {}", rendered.source);
                assert!(rendered.source.contains("unresolved_jump("));
                continue;
            }

            let address = snapshot.pe.image_base + u64::from(entry) + 0x22;
            let register = Register {
                parent: Gpr::Rax,
                part: RegisterPart::Full64,
            };
            assert_eq!(
                terminal.map(|stmt| &stmt.kind),
                Some(&ast::StmtKind::CallbackTailTransfer {
                    register,
                    incoming: Gpr::Rdx
                }),
            );
            assert_eq!(
                prepared.unwrap().c_refusal,
                Some(decompile::CRefusal::UnprovenCallbackTail { address }),
            );
            assert_eq!(rendered.control_flow.unwrap().unresolved_transfers, 0);
            for (selector, callback) in [
                (0, 0x7fff_1234_5678),
                (1, 0x7fff_1234_5678),
                (1, 0x1234_5678),
            ] {
                let mut machine = Machine::strict();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, selector);
                machine.set_register(Gpr::Rdx, callback);
                machine.set_register(Gpr::Rdi, 0x1234);
                machine.set_register(Gpr::Rbx, 0x5678);
                let mut stack = vec![0; 0x80];
                stack[0x40..0x48].copy_from_slice(&0x9000_u64.to_le_bytes());
                machine.map_memory(0x7fc0, stack, true).unwrap();
                let outcome = eval::run(&ast, machine, 128, Cancellation::NEVER);
                if selector == 0 {
                    let ordinary = outcome.unwrap();
                    assert_eq!(ordinary.return_address, Some(0x9000));
                    assert_eq!(ordinary.machine.register(Gpr::Rbx), 0x5678);
                    assert_eq!(ordinary.machine.register(Gpr::Rdi), 0x1234);
                } else {
                    let error = outcome.err();
                    assert!(
                        matches!(error, Some(eval::Error::TailTransfer { target_va, .. }) if target_va == callback),
                        "{error:?}",
                    );
                }
            }
        }
    }

    #[test]
    fn a_procedure_boundary_keeps_local_branches_and_excludes_a_tail_target() {
        let code = [
            0x85, 0xc9, // test ecx, ecx
            0x74, 0x05, // je 0x1009
            0x8b, 0xc1, // mov eax, ecx
            0xc3, // ret
            0xcc, 0xcc, // padding
            0xeb, 0x03, // jmp 0x100e
            0xcc, 0xcc, 0xcc, // padding between procedures
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let procedure = crate::debug_types::Procedure {
            name: "wrapper".into(),
            rva: 0x1000,
            byte_size: 11,
            type_index: 0,
            id_index: None,
        };
        let base = image.pe.image_base;
        let unbounded = image.disassemble_function(0x1000, 20).unwrap();
        assert!(
            unbounded
                .instructions
                .iter()
                .any(|i| i.address == base + 0x100e)
        );

        let view = image
            .disassemble_procedure(&procedure, 20, Cancellation::NEVER)
            .unwrap();
        assert_eq!(
            view.instructions
                .iter()
                .map(|i| i.address - base)
                .collect::<Vec<_>>(),
            [0x1000, 0x1002, 0x1004, 0x1006, 0x1009],
        );
        assert!(
            view.references
                .iter()
                .any(|edge| edge.source == base + 0x1009
                    && edge.target == base + 0x100e
                    && edge.code_target)
        );
        let (rendered, prepared) = image
            .decompile_view(
                &view,
                Default::default(),
                Some(decompile::Renderer::C),
                false,
                None,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(rendered.dialect, Some(decompile::render::Dialect::Evidence));
        assert!(prepared.unwrap().c_refusal.is_some());

        for byte_size in [0, u32::MAX] {
            let malformed = crate::debug_types::Procedure {
                byte_size,
                ..procedure.clone()
            };
            assert!(matches!(
                image.disassemble_procedure(&malformed, 20, Cancellation::NEVER),
                Err(AnalysisError::InvalidProcedureRange),
            ));
        }
    }

    #[test]
    fn a_procedure_boundary_preserves_indirect_call_evidence_for_another_entry() {
        let code = [
            0x48, 0x8d, 0x05, 0x05, 0, 0, 0, // lea rax, [0x100c]
            0xff, 0xd0, // call rax
            0xc3, // ret
            0xcc, 0xcc, // padding
            0x31, 0xc0, 0xc3, // xor eax, eax; ret
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let procedure = crate::debug_types::Procedure {
            name: "caller".into(),
            rva: 0x1000,
            byte_size: 10,
            type_index: 0,
            id_index: None,
        };
        let view = image
            .disassemble_procedure(&procedure, 20, Cancellation::NEVER)
            .unwrap();
        let base = image.pe.image_base;
        let [proof] = view.indirect_targets.as_slice() else {
            panic!("expected one proof, got {:?}", view.indirect_targets);
        };
        assert_eq!(proof.kind, indirect::Kind::Call);
        assert_eq!(proof.source_va, base + 0x1007);
        assert_eq!(proof.target_va, base + 0x100c);
        assert!(view.function_entries.contains(&proof.target_va));
        assert_eq!(view.instructions.len(), 3);
    }

    #[test]
    fn snapshot_selects_c_for_a_register_only_win64_function() {
        let code = [0x8b, 0xc1, 0x83, 0xc0, 1, 0xc3]; // mov eax,ecx; add eax,1; ret
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let c = image
            .decompile_with_renderer(
                0,
                20,
                Default::default(),
                decompile::Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(
            c.dialect,
            Some(decompile::render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert!(c.source.contains("return (uint32_t)v"));
        assert!(c.ast.is_some());
        assert!(c.tokens.iter().any(|token| {
            token.var.is_some() && c.source[token.start..token.start + token.len].starts_with('v')
        }));
    }

    #[test]
    fn decompilation_prepares_only_the_original_ir_and_its_frame() {
        let code = [
            0xb8, 0, 0, 0, 0, // mov eax,0
            0x85, 0xc0, // test eax,eax
            0x75, 0x06, // jne to the second return
            0xb8, 1, 0, 0, 0, 0xc3, // return 1
            0xb8, 2, 0, 0, 0, 0xc3, // return 2
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let raw = serde_json::to_value(image.analyze_ir(0, 100).unwrap()).unwrap();
        for simplify in [false, true] {
            let (source, prepared) = image
                .decompile_and_prepare_ir(
                    0,
                    100,
                    ir::simplify::Options {
                        predicates: simplify,
                        ..Default::default()
                    },
                    Some(decompile::Renderer::Legacy),
                    Cancellation::NEVER,
                )
                .unwrap();
            let prepared = prepared.unwrap();
            assert_eq!(prepared.frame.is_some(), !simplify);
            if simplify {
                assert_eq!(source.predicate_reduction.unwrap().changes.len(), 1);
            }
            let completed = image
                .complete_ir_analysis(prepared, Cancellation::NEVER)
                .unwrap();
            assert_eq!(serde_json::to_value(completed).unwrap(), raw);
        }
    }

    #[test]
    fn c_retries_a_proved_dead_edge_and_reports_the_original_ir() {
        use decompile::render::Dialect;

        let code = [
            0x31, 0xc0, // xor eax,eax
            0x85, 0xc0, // test eax,eax
            0x74, 0x03, // je to the LEA
            0x0f, 0xa2, // cpuid
            0xc3, // ret
            0x8d, 0x41, 0x01, // lea eax,[rcx+1]
            0xc3, // ret
        ];
        let render = |bytes: &[u8]| {
            let image = snapshot(&[section(0x1000, bytes)], 0x1000);
            let (output, prepared) = image
                .decompile_and_prepare_ir(
                    0,
                    100,
                    Default::default(),
                    Some(decompile::Renderer::C),
                    Cancellation::NEVER,
                )
                .unwrap();
            let prepared = prepared.unwrap();
            assert_eq!(
                prepared.c_refusal.is_none(),
                output.dialect == Some(Dialect::C)
            );
            let completed = image
                .complete_ir_analysis(prepared, Cancellation::NEVER)
                .unwrap();
            let original = image.analyze_ir(0, 100).unwrap();
            assert_eq!(completed.ir, original.ir);
            assert_eq!(
                serde_json::to_value(completed.frame).unwrap(),
                serde_json::to_value(original.frame).unwrap()
            );
            output
        };
        let c = render(&code);
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        let proof = c.predicate_reduction.unwrap();
        assert_eq!(proof.changes.len(), 1);
        assert!(proof.changes[0].taken);
        assert_eq!(proof.changes[0].branch.rva, Some(0x1004));
        assert_eq!(
            proof.pruned.iter().map(|site| site.rva).collect::<Vec<_>>(),
            [Some(0x1006), Some(0x1008)]
        );

        let mut live = code;
        live[4] = 0x75; // jne, so CPUID remains reachable.
        let mut dynamic = code;
        dynamic[3] = 0xc9; // test ecx,ecx
        for variant in [live, dynamic] {
            let output = render(&variant);
            assert_eq!(output.dialect, Some(Dialect::Evidence));
            assert!(output.predicate_reduction.is_none());
        }
    }

    #[test]
    fn direct_call_evidence_keeps_the_forwarded_input_and_conflicting_definitions() {
        use ir::calls::ValueOrigin;

        let mut code = vec![0xcc; 0x45];
        code[..0x1e].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0x85, 0xc0, // test eax,eax
            0x74, 0x07, // je alternate
            0xba, 0x01, 0, 0, 0, // mov edx,1
            0xeb, 0x05, // jmp call
            0xba, 0x02, 0, 0, 0, // alternate mov edx,2
            0xe8, 0x27, 0, 0, 0, // call 0x1040
            0x48, 0x83, 0xc4, 0x28, 0xc3,
        ]);
        code[0x40..].copy_from_slice(&[0x8b, 0xc1, 0x33, 0xc2, 0xc3]); // mov eax,ecx; xor eax,edx; ret
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let analysis = image.analyze_ir(0, 80).unwrap();
        let [site] = analysis.frame.call_sites.as_slice() else {
            panic!("one local call site")
        };
        assert_eq!((site.source.rva, site.target_rva), (Some(0x1014), 0x1040));
        assert_eq!(site.arguments.len(), 2);
        assert_eq!(site.arguments[0].value, ValueOrigin::Forwarded);
        assert_eq!(site.arguments[1].value, ValueOrigin::Merged);
        assert_eq!(site.arguments[1].callee_uses[0].source.rva, Some(0x1042));
        assert_eq!(analysis.frame.arguments[0].uses[0].source, site.source);
        let result = site.observed_result.as_ref().unwrap();
        assert_eq!(result.width, ir::Width::W32);
        assert_eq!(result.writes[0].rva, Some(0x1042));
        assert_eq!(result.returns[0].rva, Some(0x1044));
        let source = image.decompile(0, 80).unwrap();
        assert!(source.source.contains(
            "call(fn_140001040); /* callee reads arg1 ecx, arg2 edx. observed 32-bit accumulator result */"
        ));
        assert!(
            source
                .source
                .starts_with("uint32_t func_1000(uint32_t arg1)")
        );
        assert!(source.source.contains("return eax;"));

        code[0x40..].copy_from_slice(&[0xff, 0xe0, 0x90, 0x90, 0xc3]); // unresolved callee jump
        let incomplete = snapshot(&[section(0x1000, &code)], 0x1000);
        assert!(
            incomplete
                .analyze_ir(0, 80)
                .unwrap()
                .frame
                .call_sites
                .is_empty()
        );
        assert!(
            !incomplete
                .decompile(0, 80)
                .unwrap()
                .source
                .contains("callee reads")
        );
    }

    #[test]
    fn narrower_register_write_does_not_supply_a_full_call_value() {
        use ir::calls::ValueOrigin;

        let mut code = vec![0xcc; 0x43];
        code[..0x10].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0xb2, 0x2a, // mov dl,0x2a
            0xe8, 0x35, 0, 0, 0, // call 0x1040
            0x48, 0x83, 0xc4, 0x28, 0xc3,
        ]);
        code[0x40..].copy_from_slice(&[0x8b, 0xc2, 0xc3]); // mov eax,edx; ret
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 80).unwrap().frame;
        let [site] = frame.call_sites.as_slice() else {
            panic!("one local call")
        };
        assert_eq!(site.arguments[0].position, 2);
        assert_eq!(site.arguments[0].value, ValueOrigin::Unknown);
        assert!(frame.arguments.is_empty());
        assert!(
            image
                .decompile(0, 80)
                .unwrap()
                .source
                .contains("callee reads arg2 edx. observed 32-bit accumulator result */")
        );
    }

    #[test]
    fn call_result_preserves_mixed_writes_and_requires_a_value_at_every_return() {
        let mut code = vec![0xcc; 0x52];
        code[..14].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0xe8, 0x37, 0, 0, 0, // call 0x1040
            0x48, 0x83, 0xc4, 0x28, 0xc3,
        ]);
        code[0x40..].copy_from_slice(&[
            0x85, 0xc9, // test ecx,ecx
            0x74, 0x07, // je alternate
            0xb8, 1, 0, 0, 0, // mov eax,1
            0xeb, 5, // jmp return
            0xb8, 2, 0, 0, 0, // alternate mov eax,2
            0xc3, 0xc3, // return and an unreachable ret
        ]);
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let analysis = image.analyze_ir(0, 80).unwrap();
        let result = analysis.frame.call_sites[0]
            .observed_result
            .as_ref()
            .unwrap();
        assert_eq!(result.width, ir::Width::W32);
        assert_eq!(
            result
                .writes
                .iter()
                .map(|source| source.rva)
                .collect::<Vec<_>>(),
            [Some(0x1044), Some(0x104b)]
        );
        assert_eq!(result.returns.len(), 1);
        assert_eq!(result.returns[0].rva, Some(0x1050));

        code[0x49] = 0xc3; // return directly on the first arm
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let analysis = image.analyze_ir(0, 80).unwrap();
        let result = analysis.frame.call_sites[0]
            .observed_result
            .as_ref()
            .unwrap();
        assert_eq!(result.returns.len(), 2);
        assert_eq!(result.returns[0].rva, Some(0x1049));
        assert_eq!(result.returns[1].rva, Some(0x1050));

        for (alternate, width, declaration) in [
            (
                [0x48, 0x8d, 0x41, 1, 0x90],
                Some(ir::Width::W64),
                "uint64_t func_1000(",
            ),
            ([0x90; 5], None, "unknown func_1000("),
        ] {
            code[0x4b..0x50].copy_from_slice(&alternate);
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let analysis = image.analyze_ir(0, 80).unwrap();
            let [site] = analysis.frame.call_sites.as_slice() else {
                panic!("callees with uncertain results still provide call sites")
            };
            assert_eq!(
                site.observed_result.as_ref().map(|result| result.width),
                width
            );
            assert_eq!(site.arguments[0].position, 1);
            let source = image.decompile(0, 80).unwrap().source;
            assert!(source.starts_with(declaration), "{source}");
        }
    }

    #[test]
    fn stack_call_evidence_links_reads_to_live_outgoing_writes() {
        use ir::calls::ValueOrigin;

        let mut code = vec![0xcc; 0x9a];
        let caller = [
            0x48, 0x83, 0xec, 0x38, // sub rsp,0x38
            0xb8, 0x44, 0x33, 0x22, 0x11, // mov eax,0x11223344
            0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20],eax
            0x48, 0xc7, 0x44, 0x24, 0x28, 0xff, 0xff, 0xff, 0xff, // arg6 = -1
            0xe8, 0x65, 0, 0, 0, // call 0x1080
            0x48, 0x83, 0xc4, 0x38, 0xc3,
        ];
        let callee = [
            0x8b, 0x44, 0x24, 0x28, // mov eax,[rsp+0x28]
            0x33, 0x44, 0x24, 0x34, // xor eax,[rsp+0x34], upper half of arg6
            0xc7, 0x44, 0x24, 0x38, 7, 0, 0, 0, // mov dword [rsp+0x38],7
            0x33, 0x44, 0x24, 0x38, // xor eax,[rsp+0x38], no longer incoming
            0xc3,
        ];
        code[..caller.len()].copy_from_slice(&caller);
        code[0x80..][..callee.len()].copy_from_slice(&callee);
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let result = image.analyze_ir(0, 100).unwrap();
        let [fifth, sixth] = result.frame.call_sites[0].stack_arguments.as_slice() else {
            panic!("two inputs with entry bytes");
        };
        assert_eq!(
            (fifth.position, fifth.width, fifth.callee_entry_offset),
            (5, ir::Width::W32, 0x28)
        );
        assert_eq!(
            (fifth.caller_rsp_offset, fifth.caller_entry_offset),
            (0x20, Some(-0x18))
        );
        assert_eq!(fifth.callee_reads[0].rva, Some(0x1080));
        let ValueOrigin::Constant { bits, definition } = fifth.value else {
            panic!("{fifth:?}");
        };
        assert_eq!(bits, 0x11223344);
        assert_eq!(definition.rva, Some(0x1009));
        assert_eq!((sixth.position, sixth.caller_rsp_offset), (6, 0x2c));
        let ValueOrigin::Constant { bits, definition } = sixth.value else {
            panic!("{sixth:?}");
        };
        assert_eq!(bits, 0xffffffff);
        assert_eq!(definition.rva, Some(0x100d));
        assert!(
            image.decompile(0, 100).unwrap().source.contains(
                "callee reads stack arg5 [rsp+0x20]=0x11223344, arg6 [rsp+0x2c]=0xffffffff"
            )
        );
    }

    #[test]
    fn stack_call_evidence_preserves_join_and_clobber_uncertainty() {
        use ir::calls::ValueOrigin;

        let mut code = vec![0xcc; 0x85];
        let mut branch = [
            0x48, 0x83, 0xec, 0x38, // sub rsp,0x38
            0x85, 0xc9, 0x74, 0x0a, // test ecx,ecx; je alternate
            0xc7, 0x44, 0x24, 0x20, 1, 0, 0, 0, // first store
            0xeb, 8, // jmp call
            0xc7, 0x44, 0x24, 0x20, 2, 0, 0, 0, // alternate store
            0xe8, 0x61, 0, 0, 0, // call 0x1080
            0x48, 0x83, 0xc4, 0x38, 0xc3,
        ];
        code[0x80..].copy_from_slice(&[0x8b, 0x44, 0x24, 0x28, 0xc3]); // read arg5
        code[0x70] = 0xc3;
        let read = |code: &[u8]| {
            let image = snapshot(&[section(0x1000, code)], 0x1000);
            let analysis = image.analyze_ir(0, 100).unwrap();
            let site = analysis
                .frame
                .call_sites
                .iter()
                .find(|site| site.target_rva == 0x1080)
                .unwrap();
            let [argument] = site.stack_arguments.as_slice() else {
                panic!("one callee stack read");
            };
            argument.value
        };
        code[..branch.len()].copy_from_slice(&branch);
        assert_eq!(read(&code), ValueOrigin::Merged);

        for alternate in [
            [0x90; 8],
            [0xc6, 0x44, 0x24, 0x20, 2, 0x90, 0x90, 0x90], // byte store
            [0x89, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90], // opaque store through RCX
        ] {
            branch[18..26].copy_from_slice(&alternate);
            code[..branch.len()].copy_from_slice(&branch);
            assert_eq!(read(&code), ValueOrigin::Unknown);
        }
        for barrier in [
            [0x48, 0x83, 0xc4, 0x38, 0x48, 0x83, 0xec, 0x38], // free and reallocate
            [0xe8, 0x5f, 0, 0, 0, 0x90, 0x90, 0x90],          // prior call to 0x1070
        ] {
            let caller = [
                0x48, 0x83, 0xec, 0x38, // sub rsp,0x38
                0xc7, 0x44, 0x24, 0x20, 1, 0, 0, 0, // original store
                barrier[0], barrier[1], barrier[2], barrier[3], barrier[4], barrier[5], barrier[6],
                barrier[7], 0xe8, 0x67, 0, 0, 0, // call 0x1080
                0x48, 0x83, 0xc4, 0x38, 0xc3,
            ];
            code[..caller.len()].copy_from_slice(&caller);
            assert_eq!(read(&code), ValueOrigin::Unknown);
        }
    }

    #[test]
    fn local_call_chain_keeps_return_register_and_stack_provenance() {
        use ir::calls::ValueOrigin;

        let mut code = vec![0xcc; 0x88];
        call_wrapper(&mut code, 0, &[0xba, 0x2a, 0, 0, 0], &[0x40]); // mov edx,42
        call_wrapper(
            &mut code,
            0x40,
            &[
                0x8b, 0xca, // mov ecx,edx
                0xc7, 0x44, 0x24, 0x20, 7, 0, 0, 0, // fifth arg
            ],
            &[0x80],
        );
        code[0x80..0x87].copy_from_slice(&[0x8b, 0xc1, 0x33, 0x44, 0x24, 0x28, 0xc3]);
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 100).unwrap().frame;
        let [first] = frame.call_sites.as_slice() else {
            panic!("root call")
        };
        let [wrapper] = frame.call_functions.as_slice() else {
            panic!("nested wrapper")
        };
        let [second] = wrapper.call_sites.as_slice() else {
            panic!("nested call")
        };
        assert_eq!(first.target_va, wrapper.entry_va);
        assert_eq!(wrapper.entry_rva, 0x1040);
        let result = first.observed_result.as_ref().unwrap();
        assert_eq!(result.width, ir::Width::W32);
        assert_eq!(result.writes, [second.source]);
        assert_eq!(
            second.observed_result.as_ref().unwrap().writes[0].rva,
            Some(0x1082)
        );
        assert_eq!(first.arguments[0].position, 2);
        assert!(matches!(
            first.arguments[0].value,
            ValueOrigin::Constant { bits: 42, .. }
        ));
        assert!(
            first.arguments[0]
                .callee_uses
                .iter()
                .any(|use_| use_.source == second.source)
        );
        let ValueOrigin::ForwardedRegister { input, definition } = second.arguments[0].value else {
            panic!("wrapper copies the entry EDX to ECX");
        };
        assert_eq!(
            input,
            ir::Register {
                parent: ir::Gpr::Rdx,
                part: ir::RegisterPart::Low32
            }
        );
        assert_eq!(definition.rva, Some(0x1044));
        assert!(matches!(
            second.stack_arguments[0].value,
            ValueOrigin::Constant { bits: 7, .. }
        ));
        let output = image.decompile(0, 100).unwrap().source;
        assert!(output.starts_with("uint32_t func_1000("));
        assert!(output.contains("return eax;"));

        code[0x80..0x82].copy_from_slice(&[0xff, 0xe0]); // unresolved jump in leaf
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 100).unwrap().frame;
        assert!(frame.call_sites[0].observed_result.is_none());
        assert!(frame.call_functions.is_empty());
    }

    #[test]
    fn local_call_chain_shares_summaries_and_stops_on_recursive_edges() {
        let mut code = vec![0xcc; 0x104];
        call_wrapper(&mut code, 0, &[], &[0x40, 0x80]);
        call_wrapper(&mut code, 0x40, &[], &[0xc0]);
        call_wrapper(&mut code, 0x80, &[], &[0xc0]);
        call_wrapper(&mut code, 0xc0, &[], &[0x100]);
        code[0x100..].copy_from_slice(&[0x48, 0x31, 0xc0, 0xc3]);
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 100).unwrap().frame;
        assert_eq!(
            frame
                .call_functions
                .iter()
                .map(|node| node.entry_rva)
                .collect::<Vec<_>>(),
            [0x1040, 0x1080, 0x10c0],
        );
        assert!(frame.call_sites.iter().all(|site| {
            site.observed_result
                .as_ref()
                .is_some_and(|result| result.width == ir::Width::W64)
        }));
        assert!(
            frame
                .call_sites
                .iter()
                .all(|site| site.closed_integer_summary)
        );

        call_wrapper(&mut code, 0, &[], &[0x40]);
        call_wrapper(&mut code, 0x40, &[], &[0x100, 0x80]);
        call_wrapper(&mut code, 0x80, &[], &[0x40]);
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 100).unwrap().frame;
        assert!(
            frame
                .warnings
                .iter()
                .any(|warning| warning.contains("recursive call edges"))
        );
        assert_eq!(frame.call_sites.len(), 1);
        assert!(frame.call_sites[0].observed_result.is_none());
        let [wrapper] = frame.call_functions.as_slice() else {
            panic!("wrapper with acyclic edge")
        };
        assert_eq!(wrapper.call_sites.len(), 1);
        assert_eq!(wrapper.call_sites[0].target_rva, 0x1100);
        assert!(wrapper.call_sites[0].observed_result.is_some());

        // An explicit result after the recursive call does not prove its effects.
        code[0x4e..0x58].copy_from_slice(&[
            0xb8, 1, 0, 0, 0, // mov eax,1
            0x48, 0x83, 0xc4, 0x38, 0xc3, // add rsp,0x38; ret
        ]);
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 100).unwrap().frame;
        assert!(frame.call_sites[0].observed_result.is_some());
        assert!(!frame.call_sites[0].has_closed_integer_proof());
    }

    #[test]
    fn local_call_summary_requires_private_home_space_and_dead_volatile_state() {
        let leaf = [0x48, 0x31, 0xc0, 0xc3]; // xor rax,rax; ret
        let mut code = call_summary_fixture(&[], &[], &leaf);
        assert!(call_summary_frame(&code).call_sites[0].closed_integer_summary);

        // The call stays aligned, but its home space overlaps the return slot.
        code[0x43] = 0x18;
        code[0x4c] = 0x18;
        let frame = call_summary_frame(&code);
        assert!(frame.call_sites[0].observed_result.is_some());
        assert!(!frame.call_sites[0].has_closed_integer_proof());

        let cases: [(&str, &[u8], &[u8]); 3] = [
            (
                "zero flag",
                &[0x83, 0xf9, 1], // cmp ecx,1
                &[
                    0x74, 7, // je epilogue
                    0x48, 0xc7, 0xc0, 2, 0, 0, 0, // mov rax,2
                ],
            ),
            (
                "volatile scratch",
                &[0x41, 0xba, 5, 0, 0, 0], // mov r10d,5
                &[0x44, 0x01, 0xd0],       // add eax,r10d
            ),
            (
                "volatile outgoing argument",
                &[0xb9, 7, 0, 0, 0], // mov ecx,7
                &[0x01, 0xc8],       // add eax,ecx
            ),
        ];
        for (name, before, after) in cases {
            let frame = call_summary_frame(&call_summary_fixture(before, after, &leaf));
            assert!(frame.call_sites[0].observed_result.is_some(), "{name}");
            assert!(
                frame.call_functions[0].call_sites[0].closed_integer_leaf,
                "{name}"
            );
            assert!(!frame.call_sites[0].has_closed_integer_proof(), "{name}");
        }
    }

    #[test]
    fn local_call_summary_preserves_only_locals_beyond_child_home_space() {
        let leaf = [
            0x48, 0xc7, 0x44, 0x24, 0x18, 0, 0, 0, 0, // mov qword [rsp+0x18],0
            0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0, // mov qword [rsp+0x20],0
            0x31, 0xc0, 0xc3, // xor eax,eax; ret
        ];
        for (offset, wide, proven) in [
            (0x10, false, false),
            (0x20, false, true),
            (0x1c, true, false),
        ] {
            let mut before = vec![0x89, 0x4c, 0x24, offset]; // mov [rsp+offset],ecx
            let mut after = vec![0x8b, 0x44, 0x24, offset]; // mov eax,[rsp+offset]
            if wide {
                before.insert(0, 0x48);
                after.insert(0, 0x48);
            }
            let frame = call_summary_frame(&call_summary_fixture(&before, &after, &leaf));
            assert!(frame.call_sites[0].observed_result.is_some());
            assert!(frame.call_functions[0].call_sites[0].closed_integer_leaf);
            assert_eq!(
                frame.call_sites[0].closed_integer_summary, proven,
                "stack offset {offset:#x}"
            );
        }
    }

    #[test]
    fn local_call_summary_requires_stack_argument_initialization_on_every_path() {
        let leaf = [0x8b, 0x44, 0x24, 0x28, 0xc3]; // mov eax,[rsp+0x28]; ret
        let store = [0xc7, 0x44, 0x24, 0x20, 7, 0, 0, 0]; // mov dword [rsp+0x20],7
        let frame = call_summary_frame(&call_summary_fixture(&store, &[], &leaf));
        assert!(frame.call_sites[0].closed_integer_summary);

        let mut conditional = vec![0x85, 0xc9, 0x74, 8]; // test ecx,ecx; je call
        conditional.extend_from_slice(&store);
        let frame = call_summary_frame(&call_summary_fixture(&conditional, &[], &leaf));
        let nested = &frame.call_functions[0].call_sites[0];
        assert!(nested.closed_integer_leaf);
        assert_eq!(
            nested.stack_arguments[0].value,
            ir::calls::ValueOrigin::Unknown
        );
        assert!(frame.call_sites[0].observed_result.is_some());
        assert!(!frame.call_sites[0].has_closed_integer_proof());
    }

    #[test]
    fn return_observation_distinguishes_narrow_local_and_imported_results() {
        use ir::calls::{CallResultWidth, ReturnObservation, observed_result};
        let mut code = [0xcc; 0x43];
        code[..22].copy_from_slice(&[
            0x85, 0xc9, 0x74, 14, // test ecx,ecx; je other
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0xe8, 0x33, 0, 0, 0, // call 0x1040
            0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp,0x28; ret
            0x48, 0x89, 0xc8, 0xc3, // other: mov rax,rcx; ret
        ]);
        code[0x40..].copy_from_slice(&[0x31, 0xc0, 0xc3]); // xor eax,eax; ret
        let function = snapshot(&[section(0x1000, &code)], 0x1000)
            .lift_ir(0, 100)
            .unwrap();
        let cancel = Cancellation::NEVER;
        let layout = ir::flow::Layout::new(&function, cancel).unwrap();
        let ssa = ir::flow::Ssa::build(&layout, cancel).unwrap();
        let observed = |imported| {
            observed_result(
                &layout,
                &ssa,
                |_| {
                    Some(if imported {
                        CallResultWidth::Imported(ir::Width::W32)
                    } else {
                        CallResultWidth::Local(ir::Width::W32)
                    })
                },
                cancel,
            )
            .unwrap()
        };
        assert_eq!(observed(false).integer().unwrap().width, ir::Width::W64);
        assert!(matches!(observed(true), ReturnObservation::Unresolved));
    }

    #[test]
    fn local_call_summary_composes_integer_bit_updates() {
        let leaf = [
            0x89, 0xc8, // mov eax,ecx
            0xf7, 0xd0, // not eax
            0x0f, 0xba, 0xf0, 5, // btr eax,5
            0x0f, 0xba, 0xf8, 7, // btc eax,7
            0xf7, 0xd8, // neg eax
            0xd1, 0xe0, // shl eax,1
            0xc3, // ret
        ];
        let frame = call_summary_frame(&call_summary_fixture(&[], &[], &leaf));
        assert!(frame.call_functions[0].call_sites[0].closed_integer_leaf);
        assert!(frame.call_sites[0].closed_integer_summary);

        let leaf = [
            0x89, 0xc8, // mov eax,ecx
            0xd1, 0x25, 8, 0, 0, 0,    // shl dword [rip+8],1
            0xc3, // ret
        ];
        let frame = call_summary_frame(&call_summary_fixture(&[], &[], &leaf));
        assert!(frame.call_sites[0].observed_result.is_some());
        assert!(!frame.call_functions[0].call_sites[0].has_closed_integer_proof());
        assert!(!frame.call_sites[0].has_closed_integer_proof());
    }

    #[test]
    fn local_call_summary_propagates_proved_image_data_effects() {
        use crate::test_pe_builder::{CODE, DATA, Import, PeBuilder, RDATA};
        use ir::calls::ImageMemory;

        for (name, characteristics, writes, offset, proved) in [
            ("read_only", RDATA, false, 0, true),
            ("relocated_data", RDATA, false, 0, true),
            ("relocated_code", RDATA, false, 0, false),
            ("mutable", DATA, true, 0, true),
            ("write_read_only", RDATA, true, 0, false),
            ("crosses_end", DATA, true, 14, false),
            ("executable", CODE, false, 0, false),
            ("iat", DATA, true, 0, false),
        ] {
            let mut leaf = vec![0x8b, 0x05, 0, 0, 0, 0, 0x01, 0xc8]; // mov eax,[rip+data]; add eax,ecx
            if writes {
                leaf.extend([0x89, 0x05, 0, 0, 0, 0]); // mov [rip+data],eax
            }
            leaf.push(0xc3);
            let code = call_summary_fixture(&[], &[], &leaf);
            let mut builder = PeBuilder::pe32_plus();
            let text = builder.section(".text", &code, CODE);
            let data = builder.section(".data", &[0; 16], characteristics);
            let data_rva = builder.section_rva(data) + offset;
            builder.entry(text, 0);
            let relocated_rva = match name {
                "relocated_data" => Some(data_rva),
                "relocated_code" => Some(builder.section_rva(text) + 0x82),
                _ => None,
            };
            if let Some(rva) = relocated_rva {
                let mut table = [0; 12];
                table[..4].copy_from_slice(&(rva & !0xfff).to_le_bytes());
                table[4..8].copy_from_slice(&12u32.to_le_bytes());
                table[8..10].copy_from_slice(&((10 << 12) | (rva & 0xfff) as u16).to_le_bytes());
                let section = builder.section(".reloc", &table, RDATA);
                builder.directory(5, section, 0, 12);
            }
            if name == "iat" {
                builder.import("kernel32.dll", &[Import::named("GetLastError")]);
            }
            let mut built = builder.build();
            let target = if name == "iat" {
                built.layout.imports[0].slots[0].slot_rva
            } else {
                data_rva
            };
            let leaf = built.layout.entry_rva + 0x80;
            let patch = |built: &mut crate::test_pe_builder::BuiltPe, operand: u32| {
                let relative = i32::try_from(i64::from(target) - i64::from(operand + 4)).unwrap();
                built.patch(operand, &relative.to_le_bytes());
            };
            patch(&mut built, leaf + 2);
            if writes {
                patch(&mut built, leaf + 10);
            }
            let frame = AnalysisSnapshot::from_bytes(built.bytes)
                .analyze_ir(0, 100)
                .unwrap()
                .frame;
            let inner = &frame.call_functions[0].call_sites[0];
            let outer = &frame.call_sites[0];
            assert_eq!(inner.closed_integer_leaf, proved, "{name}");
            assert_eq!(outer.closed_integer_summary, proved, "{name}");
            for site in [inner, outer] {
                assert_eq!(
                    site.image_memory,
                    proved.then_some(ImageMemory {
                        reads: true,
                        writes
                    }),
                    "{name}"
                );
                assert!(site.pointer_memory.is_none(), "{name}");
            }
        }
    }

    #[test]
    fn composed_table_selectors_propagate_read_only_call_proofs() {
        use crate::test_pe_builder::{CODE, DATA, PeBuilder, RDATA};
        use ir::calls::ImageMemory;

        for (characteristics, select, offset, proved) in [
            (RDATA, 0xca, 1, true),
            (DATA, 0xca, 1, false),
            (RDATA, 0xc9, 1, false),
            (RDATA, 0xca, 0xfe, false),
        ] {
            let mut leaf = vec![
                0x31, 0xd2, // xor edx,edx
                0x41, 0xb9, 3, 0, 0, 0, // mov r9d,3
                0x83, 0xf9, 3, // cmp ecx,3
                0x4c, 0x0f, 0x42, select, // cmovb r9,rdx (or rcx)
                0x4d, 0x8d, 0x49, offset, // lea r9,[r9+disp8]
                0x31, 0xc0, // xor eax,eax
                0x83, 0xf9, 5, // cmp ecx,5
                0x0f, 0x93, 0xc0, // setae al
                0x4c, 0x11, 0xc8, // adc rax,r9
            ];
            let displacement = leaf.len() as u32 + 3;
            leaf.extend([
                0x4c, 0x8d, 0x05, 0, 0, 0, 0, // lea r8,[rip+table]
                0x41, 0x8b, 0x04, 0x80, // mov eax,[r8+rax*4]
                0xc3, // ret
            ]);
            let code = call_summary_fixture(&[], &[], &leaf);
            let mut builder = PeBuilder::pe32_plus();
            let text = builder.section(".text", &code, CODE);
            let table = builder.section(".data", &[0; 32], characteristics);
            let target = builder.section_rva(table);
            builder.entry(text, 0);
            let mut built = builder.build();
            let operand = built.layout.entry_rva + 0x80 + displacement;
            let relative = i32::try_from(i64::from(target) - i64::from(operand + 4)).unwrap();
            built.patch(operand, &relative.to_le_bytes());
            let frame = AnalysisSnapshot::from_bytes(built.bytes)
                .analyze_ir(0, 100)
                .unwrap()
                .frame;
            let inner = &frame.call_functions[0].call_sites[0];
            let outer = &frame.call_sites[0];
            assert_eq!(inner.closed_integer_leaf, proved);
            assert_eq!(outer.closed_integer_summary, proved);
            for site in [inner, outer] {
                assert_eq!(
                    site.image_memory,
                    proved.then_some(ImageMemory {
                        reads: true,
                        writes: false,
                    }),
                );
                assert!(site.pointer_memory.is_none());
            }
        }
    }

    #[test]
    fn joined_image_indices_bind_unscaled_address_operands_in_either_order() {
        use crate::test_pe_builder::{CODE, DATA, PeBuilder, RDATA};
        use ir::calls::ImageMemory;

        for (arm, sib, characteristics, proved) in [
            ([0xb8, 4, 0, 0, 0], 0x10, RDATA, true),
            ([0xb8, 4, 0, 0, 0], 0x02, RDATA, true),
            ([0xb8, 4, 0, 0, 0], 0x50, RDATA, false),
            ([0x48, 0x89, 0xc8, 0x90, 0x90], 0x10, RDATA, false),
            ([0xb8, 4, 0, 0, 0], 0x10, DATA, false),
        ] {
            let mut leaf = vec![
                0x48, 0x8d, 0x15, 0, 0, 0, 0, // lea rdx,[rip+table]
                0x85, 0xc9, // test ecx,ecx
                0x74, 7, // jz the zero arm
            ];
            leaf.extend(arm); // mov eax,4, or the unbounded mov rax,rcx
            leaf.extend([
                0xeb, 2, // jmp the load
                0x31, 0xc0, // xor eax,eax
                0x8b, 0x04, sib,  // mov eax,[rax+rdx] (or alternate SIB)
                0xc3, // ret
            ]);
            let code = call_summary_fixture(&[], &[], &leaf);
            let mut builder = PeBuilder::pe32_plus();
            let text = builder.section(".text", &code, CODE);
            let table = builder.section(".data", &[0; 8], characteristics);
            let target = builder.section_rva(table);
            builder.entry(text, 0);
            let mut built = builder.build();
            let operand = built.layout.entry_rva + 0x83;
            let relative = i32::try_from(i64::from(target) - i64::from(operand + 4)).unwrap();
            built.patch(operand, &relative.to_le_bytes());
            let frame = AnalysisSnapshot::from_bytes(built.bytes)
                .analyze_ir(0, 100)
                .unwrap()
                .frame;
            let inner = &frame.call_functions[0].call_sites[0];
            let outer = &frame.call_sites[0];
            assert_eq!(inner.closed_integer_leaf, proved, "{arm:?}, {sib:#04x}");
            assert_eq!(outer.closed_integer_summary, proved, "{arm:?}, {sib:#04x}");
            for site in [inner, outer] {
                assert_eq!(
                    site.image_memory,
                    proved.then_some(ImageMemory {
                        reads: true,
                        writes: false,
                    }),
                );
                assert!(site.pointer_memory.is_none());
            }
        }
    }

    #[test]
    fn bounded_cursor_reads_require_ordered_loader_stable_limits() {
        use crate::test_pe_builder::{CODE, DATA, PeBuilder, RDATA};
        use ir::calls::ImageMemory;

        let leaf = [
            0x44, 0x8b, 0xd1, // mov r10d,ecx
            0x41, 0x83, 0xe2, 3, // and r10d,3
            0x4c, 0x8d, 0x05, 0, 0, 0, 0, // lea r8,[rip+limits]
            0x43, 0x8b, 0x04, 0x90, // mov eax,[r8+r10*4]
            0xc1, 0xe8, 21, // shr eax,21
            0x47, 0x8b, 0x4c, 0x90, 4, // mov r9d,[r8+r10*4+4]
            0x41, 0xc1, 0xe9, 21, // shr r9d,21
            0x4c, 0x8b, 0xc0, // mov r8,rax
            0x49, 0xf7, 0xd0, // not r8
            0x4d, 0x03, 0xc1, // add r8,r9
            0x74, 0x22, // jz done
            0x49, 0xff, 0xc9, // dec r9
            0x45, 0x33, 0xc0, // xor r8d,r8d
            0x48, 0x8d, 0x15, 0, 0, 0, 0, // lea rdx,[rip+bytes]
            0x44, 0x0f, 0xb6, 0x1c, 0x10, // loop: movzx r11d,byte [rax+rdx]
            0x45, 0x03, 0xc3, // add r8d,r11d
            0x44, 0x3b, 0xc1, // cmp r8d,ecx
            0x77, 8, // ja done
            0x48, 0xff, 0xc0, // inc rax
            0x4c, 0x3b, 0xc8, // cmp r9,rax
            0x75, 0xeb, // jne loop
            0xc3, // done: ret
        ];
        let mut code = [0xcc; 0xe0];
        call_wrapper(&mut code, 0, &[], &[0x40]);
        call_wrapper(&mut code, 0x40, &[], &[0x80]);
        code[0x80..0x80 + leaf.len()].copy_from_slice(&leaf);
        let base = 0x1_4000_0000u64;
        for control in ["ordered", "reverse", "writable", "relocation", "tls"] {
            let mut limits = [0u32, 1, 4, 6, 10];
            if control == "reverse" {
                limits[2] = 0;
            }
            let mut bytes: Vec<u8> = limits
                .into_iter()
                .flat_map(|n| (n << 21).to_le_bytes())
                .collect();
            bytes.extend(1..=10);
            let mut builder = PeBuilder::pe32_plus();
            builder.image_base(base);
            let text = builder.section(".text", &code, CODE);
            let data = builder.section(
                ".data",
                &bytes,
                if control == "writable" { DATA } else { RDATA },
            );
            let table = builder.section_rva(data);
            if control == "relocation" {
                let mut block = [0; 12];
                block[..4].copy_from_slice(&(table & !0xfff).to_le_bytes());
                block[4..8].copy_from_slice(&12u32.to_le_bytes());
                block[8..10].copy_from_slice(&(0xa000u16 | (table & 0xfff) as u16).to_le_bytes());
                let section = builder.section(".reloc", &block, RDATA);
                builder.directory(5, section, 0, 12);
            } else if control == "tls" {
                let mut header = [0; 40];
                header[16..24].copy_from_slice(&(base + u64::from(table)).to_le_bytes());
                let section = builder.section(".tls", &header, RDATA);
                builder.directory(9, section, 0, 40);
            }
            builder.entry(text, 0);
            let mut built = builder.build();
            let leaf = built.layout.entry_rva + 0x80;
            for (offset, target) in [(0x0a, table), (0x32, table + 20)] {
                let operand = leaf + offset;
                let relative = i32::try_from(i64::from(target) - i64::from(operand + 4)).unwrap();
                built.patch(operand, &relative.to_le_bytes());
            }
            let frame = AnalysisSnapshot::from_bytes(built.bytes)
                .analyze_ir(0, 160)
                .unwrap()
                .frame;
            let inner = &frame.call_functions[0].call_sites[0];
            let outer = &frame.call_sites[0];
            let proved = control == "ordered";
            assert_eq!(inner.closed_integer_leaf, proved, "{control}");
            assert_eq!(outer.closed_integer_summary, proved, "{control}");
            for site in [inner, outer] {
                assert_eq!(
                    site.image_memory,
                    proved.then_some(ImageMemory {
                        reads: true,
                        writes: false
                    }),
                    "{control}",
                );
            }
        }
    }

    #[test]
    fn local_call_summary_separates_mapped_arguments_from_entry_objects() {
        use crate::test_pe_builder::{CODE, DATA, Import, PeBuilder, RDATA};
        use ir::calls::{ImageMemory, PointerMemory};

        let leaf = [
            0x8b, 0x01, // mov eax,[rcx]
            0x03, 0x02, // add eax,[rdx]
            0x89, 0x02, // mov [rdx],eax
            0xc3, // ret
        ];
        for (label, characteristics, offset, move_prefix, proved) in [
            ("mapped", DATA, 6, 0x48, true),
            ("section end", DATA, 14, 0x48, false),
            ("read-only", RDATA, 6, 0x48, false),
            ("truncated pointer", DATA, 6, 0x40, false),
            ("IAT", DATA, 0, 0x48, false),
            ("incomplete import table", DATA, 6, 0x48, false),
        ] {
            let prepare = [
                0x48,
                0x8d,
                0x05,
                0,
                0,
                0,
                0, // lea rax,[rip+data]
                0x48,
                0x83,
                0xc0,
                offset, // add rax,offset
                move_prefix,
                0x89,
                0xc2, // mov rdx,rax (or edx,eax)
            ];
            let code = call_summary_fixture(&prepare, &[], &leaf);
            let mut builder = PeBuilder::pe32_plus();
            let text = builder.section(".text", &code, CODE);
            let data = builder.section(".data", &[0; 16], characteristics);
            let data_rva = builder.section_rva(data);
            builder.entry(text, 0);
            if matches!(label, "IAT" | "incomplete import table") {
                builder.import("kernel32.dll", &[Import::named("GetLastError")]);
            }
            let mut built = builder.build();
            if label == "incomplete import table" {
                let header =
                    u32::from_le_bytes(built.bytes[0x3c..0x40].try_into().unwrap()) as usize;
                // Advertise the real descriptor but leave its null terminator out of the directory.
                let size = header + 24 + 112 + 8 + 4;
                built.bytes[size..size + 4].copy_from_slice(&20u32.to_le_bytes());
            }
            let target = if label == "IAT" {
                built.layout.imports[0].slots[0].slot_rva
            } else {
                data_rva
            };
            let operand = built.layout.entry_rva + 0x40 + 4 + 3;
            let displacement = i32::try_from(i64::from(target) - i64::from(operand + 4)).unwrap();
            built.patch(operand, &displacement.to_le_bytes());
            let frame = AnalysisSnapshot::from_bytes(built.bytes)
                .analyze_ir(0, 100)
                .unwrap()
                .frame;
            let inner = &frame.call_functions[0].call_sites[0];
            let outer = &frame.call_sites[0];
            assert!(inner.closed_integer_leaf, "{label}");
            assert_eq!(outer.closed_integer_summary, proved, "{label}");
            if proved {
                assert_eq!(outer.arguments.len(), 1);
                assert_eq!(outer.arguments[0].register.parent, ir::Gpr::Rcx);
                assert_eq!(outer.arguments[0].minimum_object_size, Some(4));
                // The leaf's whole-contract read and write flags are a
                // conservative bound on the effects of each argument.
                assert_eq!(
                    outer.pointer_memory,
                    Some(PointerMemory {
                        reads: true,
                        writes: true
                    })
                );
                assert_eq!(
                    outer.image_memory,
                    Some(ImageMemory {
                        reads: true,
                        writes: true
                    })
                );
            }
        }
    }

    #[test]
    fn local_call_summary_preserves_read_only_cursor_identity() {
        use ir::calls::PointerMemory;

        let length = [
            0x80, 0x39, 0, // cmp byte ptr [rcx],0
            0x48, 0x89, 0xca, // mov rdx,rcx
            0x74, 8, // je length
            0x48, 0xff, 0xc1, // loop: inc rcx
            0x80, 0x39, 0, // cmp byte ptr [rcx],0
            0x75, 0xf8, // jne loop
            0x48, 0x29, 0xd1, // length: sub rcx,rdx
            0x48, 0x89, 0xc8, 0xc3, // mov rax,rcx; ret
        ];
        let spill = [
            0x48, 0x89, 0x4c, 0x24, 0x28, // mov [rsp+40],rcx
            0x48, 0x8b, 0x4c, 0x24, 0x28, // mov rcx,[rsp+40]
        ];
        let cases: &[(&str, &[u8], bool)] = &[
            ("entry", &[], true),
            ("private spill", &spill, true),
            ("adjusted", &[0x48, 0xff, 0xc1], false), // inc rcx
            ("truncated", &[0x89, 0xc9], false),      // mov ecx,ecx
            ("pointee", &[0x48, 0x8b, 0x09], false),  // mov rcx,[rcx]
            ("local buffer", &[0x48, 0x8d, 0x4c, 0x24, 0x28], false), // lea rcx,[rsp+40]
            ("writes", &[0xc6, 0x01, 1], false),      // mov byte ptr [rcx],1
            (
                "mixed roots",
                &[0x85, 0xd2, 0x74, 3, 0x48, 0x89, 0xd1],
                false,
            ),
        ];
        for &(label, setup, proved) in cases {
            let mut code = [0xcc; 0xe0];
            call_wrapper(&mut code, 0, &[], &[0x30]);
            call_wrapper(&mut code, 0x30, setup, &[0x70]);
            call_wrapper(&mut code, 0x70, &[], &[0xb0]);
            code[0xb0..0xb0 + length.len()].copy_from_slice(&length);
            let frame = call_summary_frame(&code);
            let outer = &frame.call_sites[0];
            assert_eq!(outer.closed_integer_summary, proved, "{label}");
            if proved {
                assert_eq!(
                    outer.pointer_memory,
                    Some(PointerMemory {
                        reads: true,
                        writes: false
                    })
                );
                assert_eq!(outer.arguments.len(), 1);
                let pointer = &outer.arguments[0];
                assert_eq!(pointer.minimum_object_size, Some(0));
                assert_eq!(pointer.nul_terminated_unit, None);
                assert!(!pointer.relocatable_pointer);
                let nested = frame.call_functions.iter().flat_map(|f| &f.call_sites);
                assert!(nested.clone().any(|site| site.closed_integer_summary));
                assert!(nested.clone().any(|site| {
                    site.arguments
                        .iter()
                        .any(|arg| arg.nul_terminated_unit == Some(ir::Width::W8))
                }));
            }
        }
    }

    #[test]
    fn local_call_summary_composes_direct_byte_cursor_writes() {
        use crate::decompile::render::Dialect;
        use ir::calls::PointerMemory;

        let copy = [
            0x48, 0x89, 0xc8, // mov rax,rcx
            0x4d, 0x85, 0xc0, 0x74, 17, // test r8,r8; je done
            0x44, 0x8a, 0x0a, // loop: mov r9b,[rdx]
            0x44, 0x88, 0x09, // mov [rcx],r9b
            0x48, 0xff, 0xc2, // inc rdx
            0x48, 0xff, 0xc1, // inc rcx
            0x49, 0xff, 0xc8, 0x75, 0xef, // dec r8; jne loop
            0xc3, // done: ret
        ];
        let mut read_modify_write = copy;
        read_modify_write[12] = 0x30; // xor [rcx],r9b
        let mut derived_pointee = copy;
        derived_pointee[17..20].copy_from_slice(&[0x48, 0x8b, 0x09]); // mov rcx,[rcx]
        let shifted = [0x48, 0xff, 0xc1]; // inc rcx
        let private = [0x48, 0x8d, 0x4c, 0x24, 0x20]; // lea rcx,[rsp+32]
        for (label, body, setup, proved) in [
            ("entry objects", &copy, &[][..], true),
            ("shifted destination", &copy, shifted.as_slice(), false),
            ("private buffer", &copy, private.as_slice(), false),
            ("pointee cursor", &derived_pointee, &[][..], false),
            ("read-modify-write", &read_modify_write, &[][..], false),
        ] {
            let code = call_summary_fixture(setup, &[], body);
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 100).unwrap().frame;
            let site = &frame.call_sites[0];
            assert_eq!(site.closed_integer_summary, proved, "{label}");
            if proved {
                assert_eq!(
                    site.pointer_memory,
                    Some(PointerMemory {
                        reads: true,
                        writes: true
                    })
                );
                assert_eq!(site.arguments.len(), 3);
                assert_eq!(site.arguments[0].minimum_object_size, Some(0));
                assert_eq!(site.arguments[1].minimum_object_size, Some(0));
                assert!(site.arguments[2].minimum_object_size.is_none());
                assert!(
                    site.arguments
                        .iter()
                        .all(|argument| !argument.relocatable_pointer)
                );
            }
            let c = image
                .decompile_c_preview(0, 100, Default::default(), Cancellation::NEVER)
                .unwrap();
            assert_eq!(
                c.decompiled.dialect == Some(Dialect::C),
                proved,
                "{label}: {}",
                c.decompiled.source
            );
        }
    }

    /// A frame address handed to a callee without a proved interface can come
    /// back through the result, an argument object, or the callee's own store.
    /// Each caller below returns 5 natively, yet C with a promoted local and
    /// an argument-free call returns 1, so every one must stay Evidence.
    #[test]
    fn escaped_frame_addresses_keep_unproven_calls_out_of_c() {
        use crate::decompile::render::Dialect;
        const CALLEE: usize = 0x80;
        // sub rsp,38h; mov dword [rsp+20h],1
        let prologue = [
            0x48, 0x83, 0xec, 0x38, 0xc7, 0x44, 0x24, 0x20, 0x01, 0, 0, 0,
        ];
        let lea_rcx = [0x48, 0x8d, 0x4c, 0x24, 0x20]; // lea rcx,[rsp+20h]
        let store_through_rax = [0xc7, 0x00, 0x05, 0, 0, 0]; // mov dword [rax],5
        let epilogue = [0x8b, 0x44, 0x24, 0x20, 0x48, 0x83, 0xc4, 0x38, 0xc3];
        let rdtsc = [0x0f, 0x31]; // no modeled effect: the callee stays unproven
        let returns_rcx = [&rdtsc[..], &[0x48, 0x8b, 0xc1, 0xc3]].concat(); // mov rax,rcx
        let returns_r8 = [&rdtsc[..], &[0x4c, 0x89, 0xc0, 0xc3]].concat(); // mov rax,r8
        let writes_rcx = [&rdtsc[..], &[0xc7, 0x01, 0x05, 0, 0, 0, 0xc3]].concat();
        // mov [rdx],rcx; rdtsc; ret
        let publishes = [0x48, 0x89, 0x0a, 0x0f, 0x31, 0xc3];
        // push rbx; sub rsp,30h; mov rbx,rcx; mov dword [rsp+20h],1;
        // lea rcx,[rsp+20h]; mov rdx,rbx
        let object_prologue = [
            0x53, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8b, 0xd9, 0xc7, 0x44, 0x24, 0x20, 0x01, 0, 0, 0,
            0x48, 0x8d, 0x4c, 0x24, 0x20, 0x48, 0x8b, 0xd3,
        ];
        // mov rax,[rbx]; mov dword [rax],5; mov eax,[rsp+20h]; add rsp,30h; pop rbx; ret
        let object_epilogue = [
            0x48, 0x8b, 0x03, 0xc7, 0x00, 0x05, 0, 0, 0, 0x8b, 0x44, 0x24, 0x20, 0x48, 0x83, 0xc4,
            0x30, 0x5b, 0xc3,
        ];
        let rcx_setup = [&prologue[..], &lea_rcx].concat();
        // lea r8,[rsp+20h]; xor ecx,ecx
        let r8_setup = [&prologue[..], &[0x4c, 0x8d, 0x44, 0x24, 0x20, 0x31, 0xc9]].concat();
        let after_store = [&store_through_rax[..], &epilogue].concat();
        for (label, before, callee, after) in [
            (
                "result written through",
                &rcx_setup,
                &returns_rcx,
                &after_store,
            ),
            ("r8 returned", &r8_setup, &returns_r8, &after_store),
            (
                "callee writes the slot",
                &rcx_setup,
                &writes_rcx,
                &epilogue.to_vec(),
            ),
            (
                "published into the argument object",
                &object_prologue.to_vec(),
                &publishes.to_vec(),
                &object_epilogue.to_vec(),
            ),
        ] {
            let mut code = vec![0xcc; 0xa0];
            let call_end = before.len() + 5;
            let rel = i32::try_from(CALLEE).unwrap() - i32::try_from(call_end).unwrap();
            let caller = [&before[..], &[0xe8], &rel.to_le_bytes(), &after[..]].concat();
            code[..caller.len()].copy_from_slice(&caller);
            code[CALLEE..CALLEE + callee.len()].copy_from_slice(callee);
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let c = image
                .decompile_c_preview(0, 100, Default::default(), Cancellation::NEVER)
                .unwrap();
            assert_ne!(
                c.decompiled.dialect,
                Some(Dialect::C),
                "{label}: {}",
                c.decompiled.source
            );
        }
    }

    #[test]
    fn local_call_summary_requires_a_fault_free_divide() {
        let guarded = [
            0x85, 0xd2, // test edx,edx
            0x74, 0x0b, // je zero
            0x44, 0x8b, 0xc2, // mov r8d,edx
            0x8b, 0xc1, // mov eax,ecx
            0x33, 0xd2, // xor edx,edx
            0x41, 0xf7, 0xf0, 0xc3, // div r8d; ret
            0x33, 0xc0, 0xc3, // zero: xor eax,eax; ret
        ];
        let mut may_be_zero = guarded;
        may_be_zero[2] = 0x75; // jne zero
        let mut high_half = guarded;
        high_half[9..11].copy_from_slice(&[0x8b, 0xd1]); // mov edx,ecx
        let mut live_flags = [
            &guarded[..14],
            &[0x0f, 0x92, 0xc2, 0x0f, 0xb6, 0xc2], // setb dl; movzx eax,dl
            &guarded[14..],
        ]
        .concat();
        live_flags[3] += 6;

        let mut uninitialized = STACK_GUARDED_DIVIDE;
        uninitialized[..4].fill(0x90);

        for (name, body, proven) in [
            ("register guard", guarded.as_slice(), true),
            ("zero edge", may_be_zero.as_slice(), false),
            ("high half", high_half.as_slice(), false),
            ("live flags", live_flags.as_slice(), false),
            (
                "private initialized slot",
                STACK_GUARDED_DIVIDE.as_slice(),
                true,
            ),
            ("uninitialized slot", uninitialized.as_slice(), false),
        ] {
            let frame = call_summary_frame(&call_summary_fixture(&[], &[], body));
            assert_eq!(
                frame.call_functions[0].call_sites[0].closed_integer_leaf, proven,
                "{name}"
            );
            assert_eq!(frame.call_sites[0].closed_integer_summary, proven, "{name}");
        }
    }

    const STACK_GUARDED_DIVIDE: [u8; 23] = [
        0x89, 0x54, 0x24, 0x10, // mov [rsp+16],edx
        0x83, 0x7c, 0x24, 0x10, 0, // cmp dword ptr [rsp+16],0
        0x74, 9, // je zero
        0x8b, 0xc1, // mov eax,ecx
        0x33, 0xd2, // xor edx,edx
        0xf7, 0x74, 0x24, 0x10, 0xc3, // div dword ptr [rsp+16]; ret
        0x33, 0xc0, 0xc3, // zero: xor eax,eax; ret
    ];

    #[test]
    fn division_call_summaries_reject_overflow_and_width_mismatches() {
        let signed_overflow = [
            0x44, 0x8b, 0xc2, 0x45, 0x85, 0xc0, 0x74, 7, // mov r8d,edx; test r8d,r8d; je zero
            0x8b, 0xc1, 0x99, 0x41, 0xf7, 0xf8, 0xc3, // mov eax,ecx; cdq; idiv r8d; ret
            0x33, 0xc0, 0xc3, // zero: xor eax,eax; ret
        ];
        let minus_one = [
            0x8b, 0xc1, 0x99, // mov eax,ecx; cdq
            0x41, 0xb8, 0xff, 0xff, 0xff, 0xff, // mov r8d,-1
            0x41, 0xf7, 0xf8, 0xc3, // idiv r8d; ret
        ];
        let path_dependent_high = [
            0x44, 0x8b, 0xc2, 0x45, 0x85, 0xc0, 0x74,
            15, // mov r8d,edx; test r8d,r8d; je zero
            0x33, 0xd2, 0x85, 0xc9, 0x75, 3, // xor edx,edx; test ecx,ecx; jne divide
            0x41, 0x8b, 0xd1, // mov edx,r9d
            0x8b, 0xc1, 0x41, 0xf7, 0xf0, 0xc3, // divide: mov eax,ecx; div r8d; ret
            0x33, 0xc0, 0xc3, // zero: xor eax,eax; ret
        ];
        let truncated_constant = [
            0x49, 0xb8, 0, 0, 0, 0, 1, 0, 0, 0, // mov r8,0x100000000
            0x8b, 0xc1, 0x33, 0xd2, 0x41, 0xf7, 0xf0,
            0xc3, // mov eax,ecx; xor edx,edx; div r8d; ret
        ];
        let wide_guard = [
            0x4c, 0x8b, 0xc2, 0x4d, 0x85, 0xc0, 0x74, 8, // mov r8,rdx; test r8,r8; je zero
            0x8b, 0xc1, 0x33, 0xd2, 0x41, 0xf7, 0xf0,
            0xc3, // mov eax,ecx; xor edx,edx; div r8d; ret
            0x33, 0xc0, 0xc3, // zero: xor eax,eax; ret
        ];
        for (name, body) in [
            (
                "MIN/-1 with an argument divisor",
                signed_overflow.as_slice(),
            ),
            ("MIN/-1 with a constant divisor", minus_one.as_slice()),
            ("high half zero on one path", path_dependent_high.as_slice()),
            (
                "nonzero constant with a zero low half",
                truncated_constant.as_slice(),
            ),
            ("wide test of a narrow divisor", wide_guard.as_slice()),
        ] {
            let frame = call_summary_frame(&call_summary_fixture(&[], &[], body));
            assert!(
                !frame.call_functions[0].call_sites[0].has_closed_integer_proof(),
                "{name}"
            );
            assert!(!frame.call_sites[0].has_closed_integer_proof(), "{name}");
        }
    }

    #[test]
    fn division_call_summaries_require_a_private_unchanged_divisor_slot() {
        let mut overwritten = [
            &STACK_GUARDED_DIVIDE[..11],
            &[0x44, 0x89, 0x4c, 0x24, 0x10], // mov [rsp+16],r9d
            &STACK_GUARDED_DIVIDE[11..],
        ]
        .concat();
        overwritten[10] += 5;

        let mut other_slot = STACK_GUARDED_DIVIDE;
        other_slot[18] = 0x18; // div dword ptr [rsp+24]
        let other_slot = [
            &other_slot[..4],
            &[0x44, 0x89, 0x44, 0x24, 0x18], // mov [rsp+24],r8d
            &other_slot[4..],
        ]
        .concat();

        for (name, body) in [
            ("guarded slot overwritten", overwritten),
            ("different slot", other_slot),
        ] {
            let frame = call_summary_frame(&call_summary_fixture(&[], &[], &body));
            assert!(
                !frame.call_functions[0].call_sites[0].has_closed_integer_proof(),
                "{name}"
            );
            assert!(!frame.call_sites[0].has_closed_integer_proof(), "{name}");
        }

        let mut incoming = STACK_GUARDED_DIVIDE;
        incoming[7] = 0x28; // cmp dword ptr [rsp+40],0
        incoming[18] = 0x28; // div dword ptr [rsp+40]
        let outgoing = [0x89, 0x4c, 0x24, 0x20]; // mov [rsp+32],ecx in the caller
        let frame = call_summary_frame(&call_summary_fixture(&outgoing, &[], &incoming[4..]));
        let site = &frame.call_functions[0].call_sites[0];
        assert_eq!(site.stack_arguments.len(), 1);
        assert_eq!(site.stack_arguments[0].position, 5);
        assert!(!site.has_closed_integer_proof());
        assert!(!frame.call_sites[0].has_closed_integer_proof());
    }

    #[test]
    fn a_callee_with_a_closed_child_still_needs_a_fault_free_divide() {
        let guarded = [
            0x44, 0x89, 0x44, 0x24, 0x18, // mov [rsp+24],r8d
            0x48, 0x83, 0xec, 0x28, // sub rsp,40
            0x83, 0x7c, 0x24, 0x40, 0, // cmp dword ptr [rsp+64],0
            0x74, 0x1f, // je zero
            0x48, 0x63, 0xc1, 0x48, 0x63, 0xca, // movsxd rax,ecx; movsxd rcx,edx
            0x48, 0x0f, 0xaf, 0xc1, // imul rax,rcx
            0x48, 0x63, 0x4c, 0x24, 0x40, // movsxd rcx,dword ptr [rsp+64]
            0x48, 0x99, 0x48, 0xf7, 0xf9, // cqo; idiv rcx
            0x8b, 0xc8, 0x33, 0xd2, // mov ecx,eax; xor edx,edx
            0xe8, 0x13, 0, 0, 0, // call leaf at fixture offset 0x80
            0xeb, 2, 0x33, 0xc0, // jmp done; zero: xor eax,eax
            0x48, 0x83, 0xc4, 0x28, 0xc3, // done: add rsp,40; ret
        ];
        let mut unbounded = guarded;
        unbounded[16..19].copy_from_slice(&[0x48, 0x8b, 0xc1]); // mov rax,rcx
        let mut overwritten = guarded;
        overwritten[22..26].copy_from_slice(&[0x89, 0x4c, 0x24, 0x40]); // mov [rsp+64],ecx
        let leaf = [0x8b, 0xc1, 0x83, 0xc0, 3, 0xc3]; // mov eax,ecx; add eax,3; ret
        for (body, proven) in [(guarded, true), (unbounded, false), (overwritten, false)] {
            let mut code = call_summary_fixture(&[], &[], &leaf);
            code[0x40..0x40 + body.len()].copy_from_slice(&body);
            let frame = call_summary_frame(&code);
            assert!(frame.call_functions[0].call_sites[0].closed_integer_leaf);
            assert_eq!(frame.call_sites[0].closed_integer_summary, proven);
        }
    }

    #[test]
    fn local_call_summary_refuses_unproved_memory_and_child_transfers() {
        let leaf = [0x31, 0xc0, 0xc3]; // xor eax,eax; ret
        let global = call_summary_fixture(&[], &[0x8b, 5, 0x21, 0, 0, 0], &leaf);
        let reader = call_summary_fixture(&[], &[], &[0x8b, 0x01, 0xc3]); // mov eax,[rcx]; ret
        let frame = call_summary_frame(&reader);
        assert!(frame.call_sites[0].closed_integer_summary);
        assert_eq!(
            frame.call_sites[0].arguments[0].minimum_object_size,
            Some(4)
        );
        let indirect_read = call_summary_fixture(
            &[],
            &[],
            &[
                0x48, 0x8b, 0x01, // mov rax,[rcx]
                0x8b, 0x00, // mov eax,[rax]
                0xc3,
            ],
        );
        let mut indirect = call_summary_fixture(&[], &[], &leaf);
        indirect[0x44..0x53].copy_from_slice(&[
            0x48, 0x8d, 0x05, 0x35, 0, 0, 0, // lea rax,[rip+0x35] => 0x80
            0xff, 0xd0, // call rax
            0x31, 0xc0, // xor eax,eax
            0x48, 0x83, 0xc4, 0x38, // add rsp,0x38
        ]);
        indirect[0x53] = 0xc3;
        assert!(call_summary_frame(&indirect).call_sites[0].closed_integer_summary);
        let mut unresolved = indirect;
        unresolved[0x44..0x4b].fill(0x90); // RAX has no proven target at the call.
        let mut recursive = call_summary_fixture(&[], &[], &leaf);
        call_wrapper(&mut recursive, 0x40, &[], &[0x80, 0x40]);
        recursive[0x4e..0x55].copy_from_slice(&[
            0x31, 0xc0, // xor eax,eax
            0x48, 0x83, 0xc4, 0x38, 0xc3, // add rsp,0x38; ret
        ]);
        let mut tail = call_summary_fixture(&[], &[], &leaf);
        tail[0x4d..0x52].copy_from_slice(&[0xe9, 0x2e, 0, 0, 0]); // jmp 0x80
        let narrow_leaf = [0x66, 0xb8, 1, 0, 0xc3]; // mov ax,1; ret
        let unused_result = call_summary_fixture(&[], &[0x31, 0xc0], &narrow_leaf);
        assert!(call_summary_frame(&unused_result).call_sites[0].closed_integer_summary);
        // ADD consumes all of EAX, including lanes the child leaves unchanged.
        let narrow = call_summary_fixture(&[], &[0x83, 0xc0, 1], &narrow_leaf);
        for (name, code) in [
            ("global read", global),
            ("child with unbounded indirect read", indirect_read),
            ("unresolved indirect child", unresolved),
            ("recursive child", recursive),
            ("tail transfer", tail),
            ("wide use of a partial child result", narrow),
        ] {
            let frame = call_summary_frame(&code);
            assert!(!frame.call_sites[0].has_closed_integer_proof(), "{name}");
        }
    }

    #[test]
    fn local_call_summary_composes_bounded_writes_through_entry_objects() {
        use decompile::render::Dialect;

        let writer = [
            0x8b, 0x01, // mov eax,[rcx]
            0x03, 0xc2, // add eax,edx
            0x89, 0x01, // mov [rcx],eax
            0xc3,
        ];
        let after = [
            0x48, 0x8b, 0x4c, 0x24, 0x40, // reload the original pointer above outgoing home
            0x01, 0x01, // add [rcx],eax
            0x8b, 0x01, // mov eax,[rcx]
        ];
        let save = [0x48, 0x89, 0x4c, 0x24, 0x40];
        let direct = [0x48, 0x8d, 0x49, 0x04]; // lea rcx,[rcx+4]
        let indirect = [0x48, 0x8b, 0x09]; // mov rcx,[rcx]
        let partial = [0x85, 0xd2, 0x0f, 0x94, 0xc1]; // test edx,edx; sete cl
        for (pointer, proved) in [
            (&direct[..], true),
            (&indirect[..], false),
            (&partial[..], false),
        ] {
            let code = call_summary_fixture(&[save.as_slice(), pointer].concat(), &after, &writer);
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 100).unwrap().frame;
            let site = &frame.call_sites[0];
            assert_eq!(site.closed_integer_summary, proved);
            let c = image
                .decompile_with_renderer(
                    0,
                    100,
                    Default::default(),
                    decompile::Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            if proved {
                assert_eq!(
                    site.pointer_memory,
                    Some(ir::calls::PointerMemory {
                        reads: true,
                        writes: true
                    })
                );
                assert_eq!(site.arguments[0].minimum_object_size, Some(8));
                assert!(!site.arguments[0].relocatable_pointer);
                assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
                let child = image
                    .decompile_with_renderer(
                        0x1040,
                        100,
                        Default::default(),
                        decompile::Renderer::C,
                        Cancellation::NEVER,
                    )
                    .unwrap();
                assert_eq!(child.dialect, Some(Dialect::C), "{}", child.source);
            } else {
                assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
            }
        }
    }

    #[test]
    fn local_call_summary_accepts_proved_indexed_object_spans() {
        use decompile::render::Dialect;

        let fixed = [
            0x41, 0xb8, 2, 0, 0, 0, // mov r8d,2
            0x42, 0x8b, 0x04, 0x81, // mov eax,[rcx+r8*4]
            0x31, 0xd0, // xor eax,edx
            0x42, 0x89, 0x04, 0x81, // mov [rcx+r8*4],eax
            0xc3,
        ];
        let plain = [0x8b, 0x01, 0x31, 0xd0, 0x89, 0x01, 0xc3];
        let mask = [
            0x8b, 0xc2, // mov eax,edx
            0x83, 0xe0, 3, // and eax,3
            0x48, 0x8d, 0x0c, 0x81, // lea rcx,[rcx+rax*4]
        ];
        let unbounded = [0x8b, 0xc2, 0x48, 0x8d, 0x0c, 0x81];
        let below_entry = [0x8b, 0xc2, 0x83, 0xe0, 3, 0x48, 0x8d, 0x4c, 0x81, 0xff];
        for (before, leaf, extent) in [
            (&[][..], &fixed[..], Some(12)),
            (&mask[..], &plain[..], Some(16)),
            (&unbounded[..], &plain[..], None),
            (&below_entry[..], &plain[..], None),
        ] {
            let code = call_summary_fixture(before, &[], leaf);
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 100).unwrap().frame;
            let site = &frame.call_sites[0];
            assert_eq!(site.closed_integer_summary, extent.is_some());
            if let Some(extent) = extent {
                assert_eq!(site.arguments[0].minimum_object_size, Some(extent));
                assert!(
                    site.pointer_memory
                        .is_some_and(|memory| memory.reads && memory.writes)
                );
            }
            let c = image
                .decompile_with_renderer(
                    0,
                    100,
                    Default::default(),
                    decompile::Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(
                c.dialect,
                Some(if extent.is_some() {
                    Dialect::C
                } else {
                    Dialect::Evidence
                }),
                "{}",
                c.source
            );
        }
    }

    #[test]
    fn local_call_summary_bounds_spilled_cursors_with_a_scalar_trip_count() {
        use decompile::render::Dialect;

        let writer = [0x8b, 0x01, 0xff, 0xc0, 0x89, 0x01, 0xc3];
        let mut before = [
            0x48, 0x89, 0x4c, 0x24, 0x40, // mov [rsp+40h],rcx
            0x8b, 0xc2, // mov eax,edx
            0x83, 0xe0, 3, // and eax,3
            0xff, 0xc0, // inc eax
            0x89, 0x44, 0x24, 0x30, // mov [rsp+30h],eax
            0x48, 0x8b, 0x4c, 0x24, 0x40, // loop: mov rcx,[rsp+40h]
        ];
        let mut after = [
            0x48, 0x8b, 0x4c, 0x24, 0x40, // mov rcx,[rsp+40h]
            0x48, 0x83, 0xc1, 4, // add rcx,4
            0x48, 0x89, 0x4c, 0x24, 0x40, // mov [rsp+40h],rcx
            0x8b, 0x44, 0x24, 0x30, // mov eax,[rsp+30h]
            0x83, 0xe8, 1, // sub eax,1
            0x89, 0x44, 0x24, 0x30, // mov [rsp+30h],eax
            0x75, 0xdb, // jne loop
        ];
        let bounded = call_summary_fixture(&before, &after, &writer);
        before[7..10].fill(0x90);
        let unbounded = call_summary_fixture(&before, &after, &writer);
        before[7..10].copy_from_slice(&[0x83, 0xe0, 3]);
        before[15] = 0x18;
        after[17] = 0x18;
        after[24] = 0x18;
        let clobbered = call_summary_fixture(&before, &after, &writer);

        for (name, code, extent) in [
            ("masked count", bounded, Some(16)),
            ("unbounded count", unbounded, None),
            ("child home", clobbered, None),
        ] {
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 100).unwrap().frame;
            let site = &frame.call_sites[0];
            assert_eq!(
                site.closed_integer_summary,
                extent.is_some(),
                "{name}: {site:?}"
            );
            if let Some(extent) = extent {
                assert_eq!(site.arguments[0].minimum_object_size, Some(extent));
                assert!(
                    site.pointer_memory
                        .is_some_and(|memory| memory.reads && memory.writes)
                );
            }
            let c = image
                .decompile_with_renderer(
                    0,
                    100,
                    Default::default(),
                    decompile::Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            let expected = if extent.is_some() {
                Dialect::C
            } else {
                Dialect::Evidence
            };
            assert_eq!(c.dialect, Some(expected), "{name}: {}", c.source);
        }
    }

    #[test]
    fn local_call_summary_checks_pointer_order_on_both_sides_of_wrap() {
        use decompile::render::Dialect;

        let writer = [0x8b, 0x01, 0xff, 0xc0, 0x89, 0x01, 0xc3];
        let before = [
            0x48, 0x89, 0x4c, 0x24, 0x40, // mov [rsp+40h],rcx
            0x8b, 0xc2, // mov eax,edx
            0x83, 0xe0, 3, // and eax,3
            0x48, 0x8d, 0x04, 0x81, // lea rax,[rcx+rax*4]
            0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp+30h],rax
            0xeb, 0x18, // jmp check
            0x48, 0x8b, 0x4c, 0x24, 0x40, // loop: mov rcx,[rsp+40h]
        ];
        let after = [
            0x48, 0x8b, 0x4c, 0x24, 0x40, // mov rcx,[rsp+40h]
            0x48, 0x83, 0xc1, 4, // add rcx,4
            0x48, 0x89, 0x4c, 0x24, 0x40, // mov [rsp+40h],rcx
            0x48, 0x3b, 0x4c, 0x24, 0x30, // check: cmp rcx,[rsp+30h]
            0x72, 0xe1, // jb loop
            0x31, 0xc0, // xor eax,eax
        ];
        let guarded = call_summary_fixture(&before, &after, &writer);
        let mut post_test = before;
        post_test[19..21].fill(0x90);
        let mut other_base = before;
        other_base[13] = 0x82; // lea rax,[rdx+rax*4]
        let mut signed = after;
        signed[19] = 0x7c; // jl loop

        for (name, code, extent) in [
            ("guard before the first call", guarded, Some(12)),
            (
                "guard after the first call",
                call_summary_fixture(&post_test, &after, &writer),
                None,
            ),
            (
                "different pointer origins",
                call_summary_fixture(&other_base, &after, &writer),
                None,
            ),
            (
                "signed pointer order",
                call_summary_fixture(&before, &signed, &writer),
                None,
            ),
        ] {
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 100).unwrap().frame;
            let site = &frame.call_sites[0];
            assert_eq!(
                site.closed_integer_summary,
                extent.is_some(),
                "{name}: {site:?}"
            );
            if let Some(extent) = extent {
                assert_eq!(site.arguments[0].minimum_object_size, Some(extent));
                assert!(
                    site.pointer_memory
                        .is_some_and(|memory| memory.reads && memory.writes)
                );
            }
            let c = image
                .decompile_with_renderer(
                    0,
                    100,
                    Default::default(),
                    decompile::Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            let expected = if extent.is_some() {
                Dialect::C
            } else {
                Dialect::Evidence
            };
            assert_eq!(c.dialect, Some(expected), "{name}: {}", c.source);
        }
    }

    #[test]
    fn c_reads_the_low_byte_of_initialized_register_home_storage() {
        use decompile::render::Dialect;

        let low_read = [0x89, 0x4c, 0x24, 8, 0x0f, 0xb6, 0x44, 0x24, 8, 0xc3];
        let high_read = [0x89, 0x4c, 0x24, 8, 0x0f, 0xb6, 0x44, 0x24, 9, 0xc3];
        let partial_write = [
            0x89, 0x4c, 0x24, 8, // mov [rsp+8],ecx
            0x88, 0x54, 0x24, 8, // mov [rsp+8],dl
            0x8b, 0x44, 0x24, 8, // mov eax,[rsp+8]
            0xc3,
        ];
        let maybe_uninitialized = [
            0x85, 0xd2, 0x74, 4, // test edx,edx; je read
            0x89, 0x4c, 0x24, 8, // mov [rsp+8],ecx
            0x0f, 0xb6, 0x44, 0x24, 8, // read: movzx eax,byte [rsp+8]
            0xc3,
        ];
        let saved_register = [
            0x48, 0x89, 0x5c, 0x24, 8, // mov [rsp+8],rbx
            0x0f, 0xb6, 0x44, 0x24, 8, // movzx eax,byte [rsp+8]
            0x48, 0x8b, 0x5c, 0x24, 8, // mov rbx,[rsp+8]
            0xc3,
        ];
        for (description, code, expected) in [
            ("low read", low_read.as_slice(), Dialect::C),
            ("high read", high_read.as_slice(), Dialect::Evidence),
            ("partial write", partial_write.as_slice(), Dialect::Evidence),
            (
                "possibly uninitialized",
                maybe_uninitialized.as_slice(),
                Dialect::Evidence,
            ),
            (
                "saved register",
                saved_register.as_slice(),
                Dialect::Evidence,
            ),
        ] {
            let image = snapshot(&[section(0x1000, code)], 0x1000);
            let c = image
                .decompile_with_renderer(
                    0,
                    100,
                    Default::default(),
                    decompile::Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(c.dialect, Some(expected), "{description}: {}", c.source);
            if expected == Dialect::C {
                assert_eq!(c.source.matches("uint32_t local_home_8;").count(), 1);
                assert!(c.source.contains("(uint8_t)local_home_8"), "{}", c.source);
            }
        }
    }

    fn call_summary_fixture(before: &[u8], after: &[u8], leaf: &[u8]) -> [u8; 0xc0] {
        let mut code = [0xcc; 0xc0];
        call_wrapper(&mut code, 0, &[], &[0x40]);
        call_wrapper(&mut code, 0x40, before, &[0x80]);
        let continuation = 0x49 + before.len();
        code.copy_within(continuation..continuation + 5, continuation + after.len());
        code[continuation..continuation + after.len()].copy_from_slice(after);
        code[0x80..0x80 + leaf.len()].copy_from_slice(leaf);
        code
    }

    fn call_summary_frame(code: &[u8]) -> ir::frame::Analysis {
        snapshot(&[section(0x1000, code)], 0x1000)
            .analyze_ir(0, 100)
            .unwrap()
            .frame
    }

    #[test]
    fn local_predicate_retry_retains_pruned_call_evidence() {
        for (condition, closed) in [([0x31, 0xc0], true), ([0x85, 0xc9], false)] {
            let mut code = [0xcc; 0x84];
            call_wrapper(&mut code, 0, &[], &[0x40]);
            let setup = [condition[0], condition[1], 0x74, 5]; // je past the dead call
            call_wrapper(&mut code, 0x40, &setup, &[0x80]);
            code[0x80..].copy_from_slice(&[0x44, 0x89, 0xd0, 0xc3]); // mov eax,r10d; ret
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 100).unwrap().frame;
            assert_eq!(frame.call_sites[0].has_closed_integer_proof(), closed);
            let [wrapper] = frame.call_functions.as_slice() else {
                panic!("the original wrapper remains in the report")
            };
            assert_eq!(wrapper.entry_rva, 0x1040);
            let original = image.analyze_ir(0x1040, 100).unwrap();
            assert_eq!(wrapper.call_sites, original.frame.call_sites);
            assert_eq!(wrapper.call_sites[0].source.rva, Some(0x1048));
            assert_eq!(wrapper.call_sites[0].target_rva, 0x1080);
            assert!(!wrapper.call_sites[0].has_closed_integer_proof());
        }
    }

    #[test]
    fn an_isolated_call_keeps_a_volatile_register_its_callee_passes_through() {
        // A closed identity callee leaves RDX unchanged, so RDX after the
        // call is what it was before: the incoming RBP stays unresolved,
        // while an incoming argument copy is `Unrelated`.
        for (source, partial) in [(0xd1, false), (0xd5, true)] {
            let mut code = [0xcc; 0x74];
            code[..17].copy_from_slice(&[
                0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
                0x48, 0x8b, source, // mov rdx,rcx or mov rdx,rbp
                0xe8, 0x64, 0, 0, 0, // call identity at +0x70
                0x8b, 0x02, // mov eax,[rdx]
                0x48, 0x83, 0xc4, // add rsp,
            ]);
            code[17..19].copy_from_slice(&[0x28, 0xc3]); // 0x28; ret
            code[0x70..0x74].copy_from_slice(&[0x48, 0x89, 0xc8, 0xc3]); // mov rax,rcx; ret
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let analysis = image.analyze_ir(0, 100).unwrap();
            assert_eq!(
                analysis.frame.partial, partial,
                "{source:#x}: {:?}",
                analysis.frame.warnings
            );
        }
    }

    /// A closed leaf G at +0x70: an identity, or one that returns a stack
    /// address and so has no closed proof.
    const IDENTITY_LEAF: &[u8] = &[0x48, 0x89, 0xc8, 0xc3]; // mov rax,rcx; ret
    const STACK_LEAF: &[u8] = &[0x48, 0x8d, 0x44, 0x24, 0x08, 0xc3]; // lea rax,[rsp+8]; ret

    /// Root at +0, F at +0x40 (calls G, then `after`), G at +0x70.
    fn three_level_image(
        root_after_call: &[u8],
        f_after_call: &[u8],
        leaf: &[u8],
    ) -> AnalysisSnapshot {
        three_level_image_with(&[], root_after_call, f_after_call, leaf)
    }

    fn three_level_image_with(
        root_before_call: &[u8],
        root_after_call: &[u8],
        f_after_call: &[u8],
        leaf: &[u8],
    ) -> AnalysisSnapshot {
        let mut code = vec![0xcc; 0x80];
        let call = 0x40 - (4 + root_before_call.len() as u8 + 5);
        let root = [
            &[0x48, 0x83, 0xec, 0x28][..], // sub rsp,0x28
            root_before_call,
            &[0xe8, call, 0, 0, 0], // call F
            root_after_call,
            &[0x48, 0x83, 0xc4, 0x28, 0xc3], // add rsp,0x28; ret
        ]
        .concat();
        code[..root.len()].copy_from_slice(&root);
        let f = [
            &[0x48, 0x83, 0xec, 0x28, 0xe8, 0x27, 0, 0, 0][..], // sub rsp,0x28; call G
            f_after_call,
            &[0x48, 0x83, 0xc4, 0x28, 0xc3], // add rsp,0x28; ret
        ]
        .concat();
        code[0x40..0x40 + f.len()].copy_from_slice(&f);
        code[0x70..0x70 + leaf.len()].copy_from_slice(leaf);
        snapshot(&[section(0x1000, &code)], 0x1000)
    }

    #[test]
    fn a_callee_second_pass_lets_its_caller_isolate_it() {
        // F returns rcx + 8 through G and the root dereferences it. F's
        // first pass treats its call to G as unproved, so its returns are
        // not clean. Its own second pass isolates G, F gets entry reads
        // through G's, and the root's call to F is isolated. Without a
        // closed G nothing is proved and the root stays partial.
        for (leaf, partial) in [(IDENTITY_LEAF, false), (STACK_LEAF, true)] {
            let image = three_level_image(
                &[0x8b, 0x00],             // mov eax,[rax]
                &[0x48, 0x83, 0xc0, 0x08], // add rax,8
                leaf,
            );
            let analysis = image.analyze_ir(0, 100).unwrap();
            assert_eq!(
                analysis.frame.partial, partial,
                "{leaf:x?}: {:?}",
                analysis.frame.warnings
            );
        }
    }

    #[test]
    fn a_self_recursive_frame_needs_a_closed_recursive_proof() {
        // Each frame is complete with its self-calls assumed proved, and the
        // first passes its induction checks, but only a closed body
        // justifies the assumption (`recursive::prove`), so each root keeps
        // its partial first pass. The first reads memory through an
        // argument; the others are the third frame-track review's
        // counterexamples: a caller-frame address formed from RSP that a
        // sibling activation leaves in an uninitialized local, one published
        // in a global, and a store straddling into the incoming arguments.
        use crate::ir::calls::graph::tests::{
            DEREFERENCE, PUBLISHED, SIBLING_LEAK, STRADDLE, UNRELATED, ZERO, self_recursive_code,
        };
        for (label, code) in [
            (
                "argument memory",
                self_recursive_code(&UNRELATED, &DEREFERENCE, &ZERO),
            ),
            ("sibling leak", SIBLING_LEAK.to_vec()),
            ("published frame address", PUBLISHED.to_vec()),
            ("straddling store", STRADDLE.to_vec()),
        ] {
            let analysis = snapshot(&[section(0x1000, &code)], 0x1000)
                .analyze_ir(0, 100)
                .unwrap();
            assert!(
                analysis.frame.partial,
                "{label}: {:?}",
                analysis.frame.warnings
            );
            assert!(
                !analysis
                    .frame
                    .warnings
                    .iter()
                    .any(|warning| warning.contains("induction")),
                "{label}: {:?}",
                analysis.frame.warnings
            );
        }
    }

    /// ackermann_bounded -O2 in miniature (see the test below).
    const BOUNDED_ACKERMANN: [u8; 33] = [
        0x53, // push rbx
        0x48, 0x83, 0xec, 0x20, // sub rsp,0x20
        0x89, 0xcb, // mov ebx,ecx
        0x85, 0xdb, // loop: test ebx,ebx
        0x74, 0x0d, // je out
        0xff, 0xcb, // dec ebx
        0x89, 0xd9, // mov ecx,ebx
        0xe8, 0xec, 0xff, 0xff, 0xff, // call itself
        0x89, 0xc2, // mov edx,eax
        0xeb, 0xef, // jmp loop
        0x8d, 0x42, 0x01, // out: lea eax,[rdx+1]
        0x48, 0x83, 0xc4, 0x20, // add rsp,0x20
        0x5b, // pop rbx
        0xc3, // ret
    ];

    #[test]
    fn a_self_call_proved_by_induction_gets_a_c_interface() {
        // ackermann_bounded -O2 in miniature: a loop passes each self-call's
        // result to the next. In the first pass the second call receives a
        // callee value, so its result may be a frame address and the `lea`
        // on the last result is unresolved. With the self-calls proved by
        // induction the frame is complete, and `recursive::prove` gives the
        // self-call its closed integer interface, so C renders it.
        let code = BOUNDED_ACKERMANN;
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let analysis = image.analyze_ir(0, 100).unwrap();
        assert!(!analysis.frame.partial, "{:?}", analysis.frame.warnings);
        assert!(
            analysis
                .frame
                .warnings
                .iter()
                .any(|warning| warning.contains("induction")),
            "{:?}",
            analysis.frame.warnings
        );
        assert!(
            analysis
                .frame
                .call_sites
                .iter()
                .any(|site| site.target_rva == 0x1000 && site.has_closed_integer_proof()),
            "{:?}",
            analysis.frame.call_sites
        );
        let c = image
            .decompile_with_renderer(
                0,
                100,
                Default::default(),
                decompile::Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(
            c.dialect,
            Some(decompile::render::Dialect::C),
            "{:?}
{}",
            c.warnings,
            c.source
        );
        assert!(c.source.contains("aletheia_call_1000("), "{}", c.source);
    }

    #[test]
    fn a_self_recursive_callee_proved_by_induction_gives_its_caller_c() {
        // The same function as a callee: its first frame pass is partial, so
        // it starts among the partial callees, and only the induction,
        // confirmed by `recursive::prove`, gives the root's call to it a
        // closed integer interface.
        let root = [
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0xb9, 0x05, 0x00, 0x00, 0x00, // mov ecx,5
            0xe8, 0xd1, 0xff, 0xff, 0xff, // call the callee at 0x1000
            0x83, 0xc0, 0x01, // add eax,1
            0x48, 0x83, 0xc4, 0x28, // add rsp,0x28
            0xc3, // ret
        ];
        let code = [&BOUNDED_ACKERMANN[..], &root].concat();
        let image = snapshot(&[section(0x1000, &code)], 0x1021);
        let analysis = image.analyze_ir(0, 100).unwrap();
        assert!(
            analysis
                .frame
                .call_sites
                .iter()
                .any(|site| site.target_rva == 0x1000 && site.has_closed_integer_proof()),
            "{:?} {:?}",
            analysis.frame.warnings,
            analysis.frame.call_sites
        );
        let c = image
            .decompile_with_renderer(
                0,
                100,
                Default::default(),
                decompile::Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(
            c.dialect,
            Some(decompile::render::Dialect::C),
            "{:?}
{}",
            c.warnings,
            c.source
        );
        assert!(c.source.contains("aletheia_call_1000("), "{}", c.source);
    }

    #[test]
    fn a_callee_reads_what_its_nested_callee_reads() {
        // G returns RDX and F returns G's result plus 8, so F reads RDX only
        // through G. An incoming RBP passed in RDX escapes nothing at the
        // call, so only F's reads keep the call from being isolated: F hands
        // the value back and the root's dereference of it is unresolved. A
        // frame address in RDX escapes at the call whatever F reads; a
        // constant RDX keeps the root complete.
        const RDX_LEAF: &[u8] = &[0x48, 0x89, 0xd0, 0xc3]; // mov rax,rdx; ret
        for (before, partial) in [
            (&[0x48, 0x8b, 0xd5][..], true),             // mov rdx,rbp
            (&[0x48, 0x8d, 0x54, 0x24, 0x10][..], true), // lea rdx,[rsp+16]
            (&[0xba, 1, 0, 0, 0][..], false),            // mov edx,1
        ] {
            let image = three_level_image_with(
                before,
                &[0x8b, 0x00],             // mov eax,[rax]
                &[0x48, 0x83, 0xc0, 0x08], // add rax,8
                RDX_LEAF,
            );
            let analysis = image.analyze_ir(0, 100).unwrap();
            assert_eq!(
                analysis.frame.partial, partial,
                "{before:x?}: {:?}",
                analysis.frame.warnings
            );
        }
    }

    #[test]
    fn a_partial_callee_is_kept_when_its_second_pass_is_complete() {
        // F dereferences G's result, so its first pass is partial and graph
        // discovery used to drop it. Its second pass isolates G and is
        // complete, so F stays in the root's call evidence.
        for (leaf, kept) in [(IDENTITY_LEAF, true), (STACK_LEAF, false)] {
            let image = three_level_image(&[], &[0x8b, 0x00], leaf); // F: mov eax,[rax]
            let analysis = image.analyze_ir(0, 100).unwrap();
            assert!(!analysis.frame.partial, "{:?}", analysis.frame.warnings);
            assert_eq!(
                analysis
                    .frame
                    .call_functions
                    .iter()
                    .any(|function| function.entry_rva == 0x1040),
                kept,
                "{leaf:x?}: {:?}",
                analysis.frame.call_functions
            );
        }
    }

    /// A local byte loop: mov rax,rcx; test r8,r8; je done; loop: mov [rcx],<source>;
    /// add rcx,1; sub r8,1; jne loop; done: ret
    fn byte_loop(source: u8) -> [u8; 21] {
        [
            0x48, 0x89, 0xc8, 0x4d, 0x85, 0xc0, 0x74, 0x0c, 0x88, source, 0x48, 0x83, 0xc1, 0x01,
            0x49, 0x83, 0xe8, 0x01, 0x75, 0xf4, 0xc3,
        ]
    }

    /// sub rsp,0x48; lea rcx,[rsp+0x20]; xor edx,edx; <count into r8, six
    /// bytes>; call +0x70; <after>; add rsp,0x48; ret
    fn calls_fill(count: &[u8; 6], after: &[u8]) -> Vec<u8> {
        let call = 0x70 - 22;
        [
            &[
                0x48, 0x83, 0xec, 0x48, 0x48, 0x8d, 0x4c, 0x24, 0x20, 0x31, 0xd2,
            ][..],
            count,
            &[0xe8, call, 0, 0, 0],
            after,
            &[0x48, 0x83, 0xc4, 0x48, 0xc3],
        ]
        .concat()
    }

    const MOV_R8D_16: [u8; 6] = [0x41, 0xb8, 16, 0, 0, 0];
    const MOV_R8_R9: [u8; 6] = [0x4d, 0x89, 0xc8, 0x90, 0x90, 0x90];
    /// mov rax,[rsp+0x20]
    const RELOAD_FILLED: [u8; 5] = [0x48, 0x8b, 0x44, 0x24, 0x20];
    /// movzx edx,byte ptr [rsp+0x20]; and edx,3; mov ecx,[rsp+rdx*4+0x20];
    /// mov eax,edx
    const INDEXED_FILLED: [u8; 14] = [
        0x0f, 0xb6, 0x54, 0x24, 0x20, 0x83, 0xe2, 0x03, 0x8b, 0x4c, 0x94, 0x20, 0x89, 0xd0,
    ];

    #[test]
    fn a_proved_local_fill_initializes_its_frame_bytes() {
        // The root fills 16 bytes of a local buffer through a local byte loop
        // and dereferences a word it reloads from them. The second pass
        // proves the fill for the constant value and count, so the bytes are
        // `Unrelated`. A count that is not a constant, or a loop that stores
        // its pointer rather than the value, leaves the call unproved.
        for (label, count, source, partial) in [
            ("fill", MOV_R8D_16, 0x11, false),
            ("count not constant", MOV_R8_R9, 0x11, true),
            ("not a fill", MOV_R8D_16, 0x09, true), // mov [rcx],cl
        ] {
            let mut code = vec![0xcc; 0x90];
            let root = calls_fill(&count, &[&RELOAD_FILLED[..], &[0x8b, 0x00]].concat()); // mov eax,[rax]
            code[..root.len()].copy_from_slice(&root);
            code[0x70..0x70 + 21].copy_from_slice(&byte_loop(source));
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let analysis = image.analyze_ir(0, 100).unwrap();
            assert_eq!(
                analysis.frame.partial, partial,
                "{label}: {:?}",
                analysis.frame.warnings
            );
        }
    }

    #[test]
    fn a_caller_trusts_only_the_clean_results_of_a_filling_callee() {
        // F fills its own buffer and reads it through a bounded index, as
        // musl's strcspn reads its byte set; after the fill its other
        // volatile registers may hold addresses into its frame. Returning a
        // value computed from a filled byte leaves RAX among its clean
        // results, and the root, which dereferences it, stays complete.
        // Returning the fill's destination is not clean.
        // RCX, which F loads through the index, is not among them.
        for (label, after, dereferenced, partial) in [
            ("indexed word", &INDEXED_FILLED[..], 0x00, false), // mov eax,[rax]
            ("result left in RCX", &INDEXED_FILLED[..], 0x01, true), // mov eax,[rcx]
            ("fill destination", &[0x90; 14][..], 0x00, true),
        ] {
            // `calls_fill` calls 0x70 past its own start: G is at 0xb0.
            let mut code = vec![0xcc; 0xd0];
            code[..16].copy_from_slice(&[
                0x48,
                0x83,
                0xec,
                0x28, // sub rsp,0x28
                0xe8,
                0x37,
                0,
                0,
                0, // call F at +0x40
                0x8b,
                dereferenced,
                0x48,
                0x83,
                0xc4,
                0x28,
                0xc3, // add rsp,0x28; ret
            ]);
            let f = calls_fill(&MOV_R8D_16, after);
            code[0x40..0x40 + f.len()].copy_from_slice(&f);
            code[0xb0..0xb0 + 21].copy_from_slice(&byte_loop(0x11));
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let analysis = image.analyze_ir(0, 100).unwrap();
            assert_eq!(
                analysis.frame.partial, partial,
                "{label}: {:?}",
                analysis.frame.warnings
            );
        }
    }

    #[test]
    fn c_reads_a_call_result_from_an_exact_private_spill() {
        use crate::decompile::render::Dialect;

        let cases: &[(&str, u8, &[u8], bool, bool)] = &[
            ("full pointer", 0x20, &[], false, true),
            (
                "disjoint store",
                0x20,
                &[0xc6, 0x44, 0x24, 0x28, 0],
                false,
                true,
            ),
            ("closed call outside home", 0x20, &[], true, true),
            ("closed call inside home", 0x18, &[], true, false),
            (
                "partial overwrite",
                0x20,
                &[0xc6, 0x44, 0x24, 0x21, 0],
                false,
                false,
            ),
            ("unaccounted write", 0x20, &[0xf6, 0x18], false, false), // neg byte ptr [rax]
            (
                "alternate full store",
                0x20,
                &[
                    0x85, 0xc0, 0x74, 9, // test eax,eax; je reload
                    0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0, // mov qword ptr [rsp+32],0
                ],
                false,
                false,
            ),
        ];
        for &(label, slot, middle, another_call, admitted) in cases {
            let mut code = [0xcc; 0x84];
            let mut body = vec![
                0x48, 0x83, 0xec, 0x38, // sub rsp,56
                0xe8, 0x67, 0, 0, 0, // call identity at +0x70
                0x48, 0x89, 0x44, 0x24, slot, // mov [rsp+slot],rax
            ];
            body.extend_from_slice(middle);
            if another_call {
                let relative = 0x80 - (body.len() + 5) as i32;
                body.push(0xe8);
                body.extend(relative.to_le_bytes());
            }
            body.extend([
                0x48, 0x8b, 0x44, 0x24, slot, // mov rax,[rsp+slot]
                0x0f, 0xb6, 0x00, // movzx eax,byte ptr [rax]
                0x48, 0x83, 0xc4, 0x38, 0xc3, // add rsp,56; ret
            ]);
            code[..body.len()].copy_from_slice(&body);
            code[0x70..0x74].copy_from_slice(&[0x48, 0x89, 0xc8, 0xc3]); // mov rax,rcx; ret
            code[0x80..].copy_from_slice(&[0x31, 0xc0, 0xc3, 0xcc]); // xor eax,eax; ret
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let report = image
                .decompile_c_preview(0, 100, Default::default(), Cancellation::NEVER)
                .unwrap();
            assert_eq!(
                report.decompiled.dialect == Some(Dialect::C),
                admitted,
                "{label}"
            );
        }
    }

    #[test]
    fn c_divide_uses_liveness_at_proved_calls() {
        use crate::decompile::{CRefusal, render::Dialect};
        use crate::engines::EngineId;

        let run = |code: &[u8]| {
            let image = snapshot(&[section(0x1000, code)], 0x1000);
            (
                image
                    .decompile_c_preview(0, 100, Default::default(), Cancellation::NEVER)
                    .unwrap(),
                image.pe.image_base + 0x1000,
            )
        };
        let assert_refused = |report: decompile::DecompileReport, address, name| {
            assert_eq!(report.decompiled.dialect, Some(Dialect::Evidence), "{name}");
            assert_eq!(
                report.engines[&EngineId::Decompiler]
                    .value
                    .as_ref()
                    .unwrap()
                    .refusal,
                Some(CRefusal::UnsupportedInstruction { address }),
                "{name}"
            );
        };
        let preview = |quotient, before_call: &[u8], after_call: &[u8], callee: &[u8]| {
            const TARGET: usize = 0x40;
            let mut code = vec![
                0x48,
                0x83,
                0xec,
                0x28, // sub rsp, 0x28
                0x85,
                0xc9, // test ecx, ecx
                0x74,
                0, // je zero
                0x89,
                0xd0, // mov eax, edx
                0x31,
                0xd2, // xor edx, edx
                0xf7,
                0xf1, // div ecx
                0x89,
                if quotient { 0xc1 } else { 0xd1 }, // mov ecx, eax/edx
            ];
            code.extend_from_slice(before_call);
            let return_offset = code.len() + 5;
            code.push(0xe8);
            code.extend_from_slice(&((TARGET - return_offset) as u32).to_le_bytes());
            code.extend_from_slice(after_call);
            code.extend_from_slice(&[0xeb, 2]); // jmp epilogue
            code[7] = (code.len() - 8) as u8;
            code.extend_from_slice(&[
                0x31, 0xc0, // zero: xor eax, eax
                0x48, 0x83, 0xc4, 0x28, 0xc3, // epilogue: add rsp, 0x28; ret
            ]);
            code.resize(TARGET, 0xcc);
            code.extend_from_slice(callee);
            run(&code)
        };
        let add_one = &[0x8d, 0x41, 1, 0xc3]; // lea eax, [rcx+1]; ret
        let read_carry = &[0x89, 0xc8, 0x11, 0xc8, 0xc3]; // mov eax, ecx; adc eax, ecx; ret
        let read_rax = &[0x01, 0xc8, 0xc3]; // add eax, ecx; ret
        let add_rdx = &[0x8d, 0x04, 0x11, 0xc3]; // lea eax, [rcx+rdx]; ret
        let (control, _) = preview(false, &[], &[], add_one);
        assert_eq!(control.decompiled.dialect, Some(Dialect::C));
        assert!(control.decompiled.source.contains(" % "));
        assert!(control.decompiled.source.contains("aletheia_call_1040"));

        for (quotient, before, callee) in [
            (false, &[0x01, 0xc1][..], &add_one[..]), // add quotient to the remainder
            (true, &[][..], &add_rdx[..]),            // pass quotient and remainder separately
        ] {
            let (report, _) = preview(quotient, before, &[], callee);
            assert_eq!(report.decompiled.dialect, Some(Dialect::C));
            assert!(report.decompiled.source.contains("_dividend / div_"));
            assert!(report.decompiled.source.contains("_dividend % div_"));
            assert!(report.decompiled.source.contains("aletheia_call_1040"));
        }

        for (name, quotient, before, after, callee, offset) in [
            (
                "divide flags used",
                false,
                &[0x0f, 0x92, 0xc1][..],
                &[][..],
                &add_one[..],
                12,
            ),
            (
                "call-clobbered flags used",
                false,
                &[][..],
                &[0x0f, 0x92, 0xc0][..],
                &add_one[..],
                16,
            ),
            (
                "callee reads incoming flags",
                false,
                &[][..],
                &[][..],
                &read_carry[..],
                12,
            ),
            (
                "callee reads incoming rax",
                false,
                &[][..],
                &[][..],
                &read_rax[..],
                12,
            ),
            (
                "call-clobbered rdx read",
                true,
                &[][..],
                &[0x89, 0xd0][..],
                &add_one[..],
                16,
            ),
        ] {
            let (report, entry) = preview(quotient, before, after, callee);
            assert_refused(report, entry + offset, name);
        }

        let unresolved = [
            0x48, 0x83, 0xec, 0x28, 0x85, 0xc9, 0x74, 0x0f, 0x8b, 0xc2, 0x33, 0xd2, 0xf7, 0xf1,
            0x8b, 0xca, 0x4c, 0x89, 0xc8, 0xff, 0xd0, // mov rax, r9; call rax
            0xeb, 2, 0x33, 0xc0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        let (report, entry) = run(&unresolved);
        assert_refused(report, entry + 12, "indirect target has no proof");

        let mut other_path = vec![
            0x48, 0x83, 0xec, 0x28, 0x85, 0xc9, 0x74, 0x0f, 0x8b, 0xc2, 0x33, 0xd2, 0xf7, 0xf1,
            0x8b, 0xca, 0xe8, 0x2b, 0, 0, 0, // closed direct call to 0x1040
            0xeb, 5, 0x4c, 0x89, 0xc8, 0xff, 0xd0, // unresolved alternate call
            0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        other_path.resize(0x40, 0xcc);
        other_path.extend_from_slice(add_one);
        let (report, entry) = run(&other_path);
        assert_refused(report, entry + 12, "indirect call on the alternate path");

        let quotient = [
            0x48, 0x83, 0xec, 0x28, 0x85, 0xc9, 0x74, 0x0f, 0x8b, 0xc2, 0x33, 0xd2, 0xf7, 0xf1,
            0x8b, 0xd0, // pass quotient in edx
            0xe8, 0xeb, 0xff, 0xff, 0xff, // recursive call
            0xeb, 2, 0x8b, 0xc2, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        let (report, _) = run(&quotient);
        assert_eq!(report.decompiled.dialect, Some(Dialect::C));
        assert!(report.decompiled.source.contains(" / "));
        let recursive_both = [
            0x48, 0x83, 0xec, 0x28, 0x85, 0xc9, 0x74, 0x10, 0x8b, 0xc2, 0x33, 0xd2, 0xf7, 0xf1,
            0x41, 0x89, 0xc0, // quotient in r8d
            0xe8, 0xea, 0xff, 0xff, 0xff, // recursive call also receives remainder in edx
            0xeb, 3, 0x44, 0x89, 0xc0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        let (report, _) = run(&recursive_both);
        assert_eq!(report.decompiled.dialect, Some(Dialect::C));
        assert!(report.decompiled.source.contains("_dividend / div_"));
        assert!(report.decompiled.source.contains("_dividend % div_"));
        assert!(report.decompiled.source.contains("aletheia_call_1000"));
    }

    #[test]
    fn local_byte_results_require_defined_lanes_and_a_matching_caller() {
        use crate::decompile::render::Dialect;

        let consume_byte = [0x0f, 0xb6, 0xc0]; // movzx eax,al
        let consume_high = [0x0f, 0xb6, 0xc4]; // movzx eax,ah
        let consume_wide = [0x48, 0xc1, 0xe8, 32]; // shr rax,32
        let consume_word = [0x0f, 0xb7, 0xc0]; // movzx eax,ax
        let word = [0x66, 0xb8, 0xcd, 0xab, 0xc3]; // mov ax,0xabcd; ret
        let hidden = [0x84, 0xe4, 0x0f, 0x95, 0xc0, 0xc3]; // test ah,ah; setne al; ret
        let complete = [
            0x85, 0xc9, 0x74, 3, // test ecx,ecx; je alternate
            0x88, 0xc8, 0xc3, // mov al,cl; ret
            0xb0, 1, 0xc3, // mov al,1; ret
        ];
        let missing = [0x85, 0xc9, 0x74, 2, 0xb0, 1, 0xc3]; // one path leaves AL untouched
        for (name, caller, callee, guaranteed, emits_c) in [
            (
                "defined",
                consume_byte.as_slice(),
                complete.as_slice(),
                Some(ir::Width::W8),
                true,
            ),
            (
                "missing",
                consume_byte.as_slice(),
                missing.as_slice(),
                None,
                false,
            ),
            (
                "hidden",
                consume_byte.as_slice(),
                hidden.as_slice(),
                None,
                false,
            ),
            (
                "high",
                consume_high.as_slice(),
                complete.as_slice(),
                Some(ir::Width::W8),
                false,
            ),
            (
                "wide",
                consume_wide.as_slice(),
                complete.as_slice(),
                Some(ir::Width::W8),
                false,
            ),
            (
                "word",
                consume_word.as_slice(),
                word.as_slice(),
                Some(ir::Width::W16),
                true,
            ),
        ] {
            let mut code = vec![0xcc; 0x40 + callee.len()];
            call_wrapper(&mut code, 0, &[], &[0x40]);
            let after_call = 9;
            code[after_call..after_call + caller.len()].copy_from_slice(caller);
            let end = after_call + caller.len();
            code[end..end + 5].copy_from_slice(&[0x48, 0x83, 0xc4, 0x38, 0xc3]);
            code[0x40..].copy_from_slice(callee);
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 100).unwrap().frame;
            assert_eq!(frame.call_sites[0].projected_result, guaranteed, "{name}");
            assert!(frame.call_sites[0].observed_result.is_none(), "{name}");
            let view = image
                .decompile_c_preview(0, 100, Default::default(), Cancellation::NEVER)
                .unwrap();
            assert_eq!(
                view.decompiled.dialect == Some(Dialect::C),
                emits_c,
                "{name}"
            );
            if emits_c {
                let bits = guaranteed.unwrap().bits();
                assert!(
                    view.decompiled
                        .source
                        .contains(&format!("extern uint{bits}_t aletheia_call_1040("))
                );
            }
        }
    }

    #[test]
    fn a_nested_byte_result_cannot_supply_the_upper_accumulator() {
        use crate::decompile::render::Dialect;

        for (part, closed) in [(0xc0, true), (0xc4, false)] {
            let mut code = vec![0xcc; 0x83];
            call_wrapper(&mut code, 0, &[], &[0x40]);
            call_wrapper(&mut code, 0x40, &[], &[0x80]);
            code[0x49..0x51].copy_from_slice(&[
                0x0f, 0xb6, part, // movzx eax,al or movzx eax,ah
                0x48, 0x83, 0xc4, 0x38, 0xc3,
            ]);
            code[0x80..].copy_from_slice(&[0xb0, 42, 0xc3]); // mov al,42; ret
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 100).unwrap().frame;
            assert_eq!(frame.call_sites[0].closed_integer_summary, closed);
            assert_eq!(
                frame.call_functions[0].call_sites[0].projected_result,
                Some(ir::Width::W8)
            );
            let view = image
                .decompile_c_preview(0, 100, Default::default(), Cancellation::NEVER)
                .unwrap();
            assert_eq!(view.decompiled.dialect == Some(Dialect::C), closed);
        }
    }

    #[test]
    fn local_call_chain_respects_the_global_callee_budget() {
        let stride = 0x18;
        let leaf = (ir::calls::MAX_CALLEES + 1) * stride;
        let mut code = vec![0xcc; leaf + 3];
        for offset in (0..leaf).step_by(stride) {
            call_wrapper(&mut code, offset, &[], &[offset + stride]);
        }
        code[leaf..].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 100).unwrap().frame;
        assert_eq!(frame.call_functions.len(), ir::calls::MAX_CALLEES - 1);
        assert!(frame.call_sites[0].observed_result.is_none());
        assert!(
            frame
                .warnings
                .iter()
                .any(|warning| warning.contains("site or callee limit"))
        );
    }

    fn call_wrapper(code: &mut [u8], start: usize, prefix: &[u8], targets: &[usize]) {
        let mut body = vec![0x48, 0x83, 0xec, 0x38]; // sub rsp,0x38
        body.extend_from_slice(prefix);
        for &target in targets {
            let next = (start + body.len() + 5) as i32;
            body.push(0xe8);
            body.extend_from_slice(&(target as i32 - next).to_le_bytes());
        }
        body.extend_from_slice(&[0x48, 0x83, 0xc4, 0x38, 0xc3]);
        code[start..start + body.len()].copy_from_slice(&body);
    }

    #[test]
    fn resolves_indirect_register_targets_only_with_agreeing_definitions() {
        use ir::evaluate::Machine;
        let mut code = vec![0xcc; 0x56];
        code[..22].copy_from_slice(&[
            0x85, 0xc9, 0x74, 9, // test ecx,ecx; je alternate
            0x48, 0x8d, 0x05, 0x35, 0, 0, 0, // lea rax, [rip+0x35] -> 1040
            0xeb, 7, // jmp to dispatch
            0x48, 0x8d, 0x05, 0x2c, 0, 0, 0, // lea rax -> 1040
            0xff, 0xe0, // jmp rax
        ]);
        code[0x40..0x46].copy_from_slice(&[0xb8, 42, 0, 0, 0, 0xc3]);
        code[0x50..].copy_from_slice(&[0xb8, 13, 0, 0, 0, 0xc3]);
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let view = image.disassemble_function(0, 100).unwrap();
        let [proof] = view.indirect_targets.as_slice() else {
            panic!("one indirect jump");
        };
        let base = image.pe.image_base;
        assert_eq!(
            (proof.source_va, proof.target_va),
            (base + 0x1014, base + 0x1040)
        );
        assert_eq!(
            proof
                .definitions
                .iter()
                .map(|source| source.rva)
                .collect::<Vec<_>>(),
            [Some(0x1004), Some(0x100d)]
        );
        assert_eq!(proof.kind, indirect::Kind::Jump);
        assert!(
            !view
                .instructions
                .iter()
                .find(|i| i.address == proof.source_va)
                .unwrap()
                .is_direct_near_jump
        );
        assert!(
            view.blocks
                .iter()
                .any(|block| block.instructions.contains(&proof.source_va)
                    && block.succs == [proof.target_va])
        );
        assert!(view.references.iter().any(|edge| matches!(&edge.detail,
            Some(references::ReferenceDetail::IndirectTarget { definitions, .. })
                if edge.source == proof.source_va && definitions == &proof.definitions)));
        let analysis = image.analyze_ir(0, 100).unwrap();
        assert!(!analysis.frame.partial);
        assert!(
            !image
                .decompile(0, 100)
                .unwrap()
                .source
                .contains("unresolved_jump")
        );
        for value in [0, 1] {
            let mut model = Machine::default();
            model.set_register(ir::Gpr::Rcx, value);
            model.set_register(ir::Gpr::Rsp, 0x4000);
            model
                .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), true)
                .unwrap();
            assert_eq!(
                model
                    .run(&analysis.ir, 32)
                    .unwrap()
                    .machine
                    .register(ir::Gpr::Rax),
                42
            );
        }

        code[16] = 0x3c; // alternate target is now 0x1050
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        assert!(
            image
                .disassemble_function(0, 100)
                .unwrap()
                .indirect_targets
                .is_empty()
        );
        assert!(
            image
                .decompile(0, 100)
                .unwrap()
                .source
                .contains("unresolved_jump(rax)")
        );

        code[16] = 0x2c;
        code[0x40..0x42].copy_from_slice(&[0xeb, 0xd2]); // new path backs into dispatch
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let view = image.disassemble_function(0, 100).unwrap();
        assert!(view.indirect_targets.is_empty());
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.contains("targets were discarded"))
        );
        assert!(!view.instructions.iter().any(|i| i.address == base + 0x1040));
    }

    #[test]
    fn resolves_read_only_pointer_calls_without_rewriting_the_encoding() {
        let base = 0x1_4000_0000u64;
        let caller = [
            0x48, 0x83, 0xec, 0x28, 0xff, 0x15, 0xf6, 0x1f, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        let slot_data = (base + 0x2000).to_le_bytes();
        let sections = [
            section(0x1000, &caller),
            section(0x2000, &[0x8b, 0xc1, 0xc3]), // mov eax,ecx; ret
            FixtureSection {
                rva: 0x3000,
                virtual_size: 0x200,
                code: &slot_data,
                executable: false,
            },
        ];
        let raw = fixture(0x8664, base, 0x1000, &sections);
        let image = AnalysisSnapshot::from_bytes(raw.clone());
        let scoped = image.disassemble_function(0, 100).unwrap();
        let [proof] = scoped.indirect_targets.as_slice() else {
            panic!("{scoped:?}")
        };
        assert_eq!(proof.kind, indirect::Kind::Call);
        assert_eq!(proof.source_va, base + 0x1004);
        assert_eq!(proof.target_va, base + 0x2000);
        assert_eq!(
            (proof.pointer_slots[0].rva, proof.pointer_slots[0].bytes),
            (0x3000, slot_data)
        );
        assert!(scoped.function_entries.contains(&proof.target_va));
        assert!(
            !scoped
                .instructions
                .iter()
                .any(|i| i.address == proof.target_va)
        );
        assert!(
            image
                .disassemble(0, 100)
                .unwrap()
                .instructions
                .iter()
                .any(|i| i.address == proof.target_va)
        );
        assert_eq!(image.direct_near_call_target_rva(0x1004), None);
        let analysis = image.analyze_ir(0, 100).unwrap();
        assert_eq!(analysis.frame.call_sites[0].target_va, proof.target_va);
        assert_eq!(analysis.frame.call_sites[0].arguments[0].position, 1);
        assert!(
            image
                .decompile(0, 100)
                .unwrap()
                .source
                .contains("indirect via")
        );
        let c = image
            .decompile_with_renderer(
                0,
                100,
                Default::default(),
                crate::decompile::Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(
            c.dialect,
            Some(crate::decompile::render::Dialect::C),
            "{}",
            c.source
        );
        assert!(
            c.source.contains("aletheia_call_2000((uint32_t)arg1)"),
            "{}",
            c.source
        );
        assert_eq!(proof.pointer_slots[0].reads[0].va, proof.source_va);

        const OPTIONAL: usize = 0x98;
        let mut mutable = raw.clone();
        mutable[OPTIONAL + 240 + 2 * 40 + 39] |= 0x80;
        let mut iat = raw.clone();
        let directory = OPTIONAL + 112 + 12 * 8;
        iat[directory..directory + 4].copy_from_slice(&0x3000u32.to_le_bytes());
        iat[directory + 4..directory + 8].copy_from_slice(&8u32.to_le_bytes());
        let mut noncode = raw.clone();
        noncode[0x800..0x808].copy_from_slice(&(base + 0x3000).to_le_bytes());
        for bytes in [mutable, iat, noncode] {
            let image = AnalysisSnapshot::from_bytes(bytes);
            assert!(
                image
                    .disassemble_function(0, 100)
                    .unwrap()
                    .indirect_targets
                    .is_empty()
            );
        }
    }

    #[test]
    fn indexed_indirect_calls_require_proven_registers_and_slots() {
        let base = 0x1_4000_0000u64;
        let caller = [
            0x4c, 0x8d, 0x15, 0xf9, 0x1f, 0, 0, // lea r10, [rip + 0x1ff9] -> 0x3000
            0x4d, 0x8b, 0x12, // mov r10, [r10]
            0xba, 1, 0, 0, 0, // mov edx, 1
            0x41, 0xff, 0x14, 0xd2, // call [r10 + rdx*8]
            0xc3,
        ];
        let root = (base + 0x4000).to_le_bytes();
        let target = (base + 0x2000).to_le_bytes();
        let slots = [0; 8].into_iter().chain(target).collect::<Vec<_>>();
        let raw = |code: &[u8]| {
            fixture(
                0x8664,
                base,
                0x1000,
                &[
                    section(0x1000, code),
                    section(0x2000, &[0x8b, 0xc1, 0xc3]),
                    FixtureSection {
                        rva: 0x3000,
                        virtual_size: 0x200,
                        code: &root,
                        executable: false,
                    },
                    FixtureSection {
                        rva: 0x4000,
                        virtual_size: 0x200,
                        code: &slots,
                        executable: false,
                    },
                ],
            )
        };
        let image = AnalysisSnapshot::from_bytes(raw(&caller));
        let scoped = image.disassemble_function(0, 100).unwrap();
        let [proof] = scoped.indirect_targets.as_slice() else {
            panic!("{scoped:?}")
        };
        assert_eq!(proof.kind, indirect::Kind::Call);
        assert_eq!(proof.source_va, base + 0x100f);
        assert_eq!(proof.target_va, base + 0x2000);
        assert_eq!(
            proof
                .definitions
                .iter()
                .map(|source| source.rva)
                .collect::<Vec<_>>(),
            [Some(0x1000), Some(0x1007), Some(0x100a)]
        );
        assert_eq!(
            proof
                .pointer_slots
                .iter()
                .map(|slot| (slot.rva, slot.bytes))
                .collect::<Vec<_>>(),
            [(0x3000, root), (0x4008, target)]
        );
        assert_eq!(
            image.analyze_ir(0, 100).unwrap().frame.call_sites[0].target_va,
            proof.target_va
        );

        let mut mutable_root = raw(&caller);
        const OPTIONAL: usize = 0x98;
        mutable_root[OPTIONAL + 240 + 2 * 40 + 39] |= 0x80;
        let mut loader_root = raw(&caller);
        let directory = OPTIONAL + 112 + 12 * 8;
        loader_root[directory..directory + 4].copy_from_slice(&0x3000u32.to_le_bytes());
        loader_root[directory + 4..directory + 8].copy_from_slice(&8u32.to_le_bytes());
        let mut partial_index = caller[..10].to_vec();
        partial_index.extend_from_slice(&[0xb2, 1]); // mov dl, 1 leaves upper bits unknown.
        partial_index.extend_from_slice(&caller[15..]);
        for bytes in [mutable_root, loader_root, raw(&partial_index)] {
            let view = AnalysisSnapshot::from_bytes(bytes)
                .disassemble_function(0, 100)
                .unwrap();
            assert!(view.indirect_targets.is_empty(), "{view:?}");
            assert!(
                view.warnings
                    .iter()
                    .any(|warning| warning.contains("remain unresolved"))
            );
        }
    }

    #[test]
    fn modeled_indirect_jump_checks_the_actual_pointer_value() {
        use ir::evaluate::{EvalError, Machine};
        let base = 0x1_4000_0000u64;
        let pointer = (base + 0x2000).to_le_bytes();
        let image = snapshot(
            &[
                section(0x1000, &[0xff, 0x25, 0xfa, 0x1f, 0, 0]), // jmp [0x140003000]
                section(0x2000, &[0x33, 0xc0, 0xc3]),
                FixtureSection {
                    rva: 0x3000,
                    virtual_size: 0x200,
                    code: &pointer,
                    executable: false,
                },
            ],
            0x1000,
        );
        let function = image.lift_ir(0, 64).unwrap();
        assert_eq!(function.indirect_targets.len(), 1);
        let run = |target: u64| {
            let mut model = Machine::default();
            model.set_register(ir::Gpr::Rsp, 0x4000);
            model
                .map_memory(0x4000, 0x8000u64.to_le_bytes().to_vec(), true)
                .unwrap();
            model
                .map_memory(base + 0x3000, target.to_le_bytes().to_vec(), false)
                .unwrap();
            model.run(&function, 16)
        };
        assert!(run(base + 0x2000).is_ok());
        assert!(matches!(
            run(base + 0x2002),
            Err(EvalError::UnverifiedIndirectTarget { .. })
        ));
    }

    struct FixtureSection<'a> {
        rva: u32,
        virtual_size: u32,
        code: &'a [u8],
        executable: bool,
    }

    fn section(rva: u32, code: &[u8]) -> FixtureSection<'_> {
        FixtureSection {
            rva,
            virtual_size: 0x200,
            code,
            executable: true,
        }
    }

    /// A tiny PE with standard-sized headers and file-aligned section storage.
    fn fixture(
        machine: u16,
        image_base: u64,
        entry: u32,
        sections: &[FixtureSection<'_>],
    ) -> Vec<u8> {
        let mut raw = vec![0xCC; 0x400 + sections.len() * 0x200];
        raw[..0x400].fill(0);
        raw[..2].copy_from_slice(b"MZ");
        raw[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        raw[0x80..0x84].copy_from_slice(b"PE\0\0");
        raw[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        raw[0x86..0x88].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        let pe32 = machine == 0x014C;
        let opt_size = if pe32 { 224u16 } else { 240u16 };
        raw[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes());
        raw[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes());
        let opt = 0x98;
        raw[opt..opt + 2]
            .copy_from_slice(&(if pe32 { 0x010Bu16 } else { 0x020Bu16 }).to_le_bytes());
        raw[opt + 16..opt + 20].copy_from_slice(&entry.to_le_bytes());
        if pe32 {
            raw[opt + 28..opt + 32].copy_from_slice(&(image_base as u32).to_le_bytes());
        } else {
            raw[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
        }
        raw[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        let image_size = sections
            .iter()
            .map(|s| s.rva + s.virtual_size.max(0x200))
            .max()
            .unwrap_or(0x1000)
            .next_multiple_of(0x1000);
        raw[opt + 56..opt + 60].copy_from_slice(&image_size.to_le_bytes());
        raw[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        let dd = if pe32 { opt + 92 } else { opt + 108 };
        raw[dd..dd + 4].copy_from_slice(&16u32.to_le_bytes());
        let table = opt + opt_size as usize;
        for (index, section) in sections.iter().enumerate() {
            assert!(section.code.len() <= 0x200);
            let header = table + index * 40;
            let pointer = 0x400 + index * 0x200;
            raw[header..header + 5].copy_from_slice(b".text");
            raw[header + 8..header + 12].copy_from_slice(&section.virtual_size.to_le_bytes());
            raw[header + 12..header + 16].copy_from_slice(&section.rva.to_le_bytes());
            raw[header + 16..header + 20].copy_from_slice(&0x200u32.to_le_bytes());
            raw[header + 20..header + 24].copy_from_slice(&(pointer as u32).to_le_bytes());
            let flags = 0x4000_0000u32
                | if section.executable {
                    0x2000_0020
                } else {
                    0x40
                };
            raw[header + 36..header + 40].copy_from_slice(&flags.to_le_bytes());
            raw[pointer..pointer + section.code.len()].copy_from_slice(section.code);
        }
        raw
    }

    fn snapshot(sections: &[FixtureSection<'_>], entry: u32) -> AnalysisSnapshot {
        let result = AnalysisSnapshot::from_bytes(fixture(0x8664, 0x1_4000_0000, entry, sections));
        assert!(result.pe.ok, "{:?}", result.pe.error);
        result
    }

    #[test]
    fn variable_renames_preserve_source_links_and_support_swaps() {
        use crate::decompile::ast::{
            VarAnchor,
            edits::{RenameOutcome, VariableRename},
        };

        // mov eax, ecx; add eax, edx; ret
        let image = snapshot(&[section(0x1000, &[0x8b, 0xc1, 0x03, 0xc2, 0xc3])], 0x1000);
        let baseline = image
            .decompile_with_renderer(
                0,
                32,
                Default::default(),
                decompile::Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap();
        let requests = [
            VariableRename {
                anchor: VarAnchor::Argument { position: 1 },
                name: "arg2".into(),
            },
            VariableRename {
                anchor: VarAnchor::Argument { position: 2 },
                name: "arg1".into(),
            },
            VariableRename {
                anchor: VarAnchor::Register {
                    gpr: ir::Gpr::Rax,
                    first_def_rva: 0x1000,
                },
                name: "combined_value".into(),
            },
        ];
        let report = image
            .decompile_with_variable_renames(
                0,
                32,
                Default::default(),
                decompile::Renderer::C,
                &requests,
                Cancellation::NEVER,
            )
            .unwrap();
        let edited = &report.decompiled;
        assert_eq!(edited.dialect, Some(decompile::render::Dialect::C));
        assert_eq!(edited.source_locations, baseline.source_locations);
        assert!(edited.source.contains("uint32_t arg2, uint32_t arg1"));
        assert!(edited.source.contains("combined_value"));
        assert_eq!(edited.tokens.len(), baseline.tokens.len());
        for (request, result) in requests.iter().zip(&report.outcomes) {
            let RenameOutcome::Applied {
                variable,
                occurrences,
            } = result
            else {
                panic!("{request:?}: {result:?}");
            };
            assert!(*occurrences > 0, "{request:?}");
            let ast = edited.ast.as_ref().unwrap();
            assert_eq!(ast.variables[variable.0 as usize].name, request.name);
            let matches: Vec<_> = edited
                .tokens
                .iter()
                .filter(|token| token.var == Some(*variable))
                .collect();
            assert_eq!(matches.len(), *occurrences);
            assert!(
                matches.iter().all(
                    |token| edited.source[token.start..token.start + token.len] == request.name
                )
            );
        }
        for (before, after) in baseline.tokens.iter().zip(&edited.tokens) {
            assert_eq!(before.var, after.var);
            assert_eq!(before.stmt, after.stmt);
            assert_eq!(before.expr, after.expr);
            assert_eq!(before.target_va, after.target_va);
            if before.var.is_none() {
                assert_eq!(
                    baseline.source[before.start..before.start + before.len],
                    edited.source[after.start..after.start + after.len],
                );
            }
        }
        let again = image
            .decompile_with_variable_renames(
                0,
                64,
                Default::default(),
                decompile::Renderer::C,
                &requests,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(again.outcomes, report.outcomes);
        assert_eq!(again.decompiled.source, edited.source);
    }

    #[test]
    fn variable_renames_report_collisions_and_missing_anchors() {
        use crate::decompile::ast::{
            VarAnchor,
            edits::{MAX_VARIABLE_RENAMES, RenameOutcome, VariableRename},
        };

        let image = snapshot(&[section(0x1000, &[0x8b, 0xc1, 0x03, 0xc2, 0xc3])], 0x1000);
        let rename = |anchor, name: &str| VariableRename {
            anchor,
            name: name.into(),
        };
        let first = VarAnchor::Argument { position: 1 };
        let second = VarAnchor::Argument { position: 2 };
        let requests = [
            rename(first, "left_value"),
            rename(first, "other_value"),
            rename(second, "uint32_t"),
            rename(second, "return"),
            rename(VarAnchor::Global { rva: 0x2040 }, "unmapped"),
        ];
        let analyze = |renderer, requests: &[VariableRename]| {
            image.decompile_with_variable_renames(
                0,
                32,
                Default::default(),
                renderer,
                requests,
                Cancellation::NEVER,
            )
        };
        let report = analyze(decompile::Renderer::C, &requests).unwrap();
        assert_eq!(
            report.outcomes,
            [
                RenameOutcome::RepeatedTarget,
                RenameOutcome::RepeatedTarget,
                RenameOutcome::IdentifierInUse,
                RenameOutcome::InvalidIdentifier,
                RenameOutcome::MissingAnchor,
            ]
        );
        assert_eq!(
            report.decompiled.source,
            analyze(decompile::Renderer::C, &[])
                .unwrap()
                .decompiled
                .source,
        );
        let chain = [rename(first, "arg2"), rename(second, "uint32_t")];
        assert_eq!(
            analyze(decompile::Renderer::C, &chain).unwrap().outcomes,
            [RenameOutcome::IdentifierInUse; 2]
        );
        let evidence = analyze(decompile::Renderer::Ast, &[rename(first, "left_value")]).unwrap();
        assert_eq!(
            evidence.decompiled.dialect,
            Some(decompile::render::Dialect::Evidence)
        );
        assert!(evidence.decompiled.source.contains("uint32_t left_value"));
        assert_eq!(
            analyze(decompile::Renderer::Legacy, &requests[..1])
                .unwrap()
                .outcomes,
            [RenameOutcome::RenderUnavailable],
        );
        assert!(matches!(
            analyze(
                decompile::Renderer::C,
                &vec![rename(first, "one"); MAX_VARIABLE_RENAMES + 1]
            ),
            Err(AnalysisError::AstRenameLimit { .. }),
        ));
    }

    #[test]
    fn settled_variable_names_round_trip_through_the_journal_into_the_renderer() {
        use crate::decompile::ast::{
            VarAnchor,
            edits::{RenameOutcome, VARIABLE_NAME_KIND, VariableRename},
        };
        use crate::journal::{
            self, ActorId, AnnotationKey, Op, OpId, Origin, Target, Value, kinds,
        };
        use serde_json::json;

        let anchor = VarAnchor::Argument { position: 1 };
        let id = |actor| OpId {
            actor: ActorId([actor; 16]),
            seq: 1,
        };
        let key = AnnotationKey::Ext {
            ext: VARIABLE_NAME_KIND.into(),
            target: Target::Function {
                rva: 0x1000,
                anchor: Some(anchor),
            },
        };
        let first = Op {
            id: id(1),
            lamport: 1,
            parents: Vec::new(),
            key: key.clone(),
            value: Some(Value::Ext(json!({"name": "x".repeat(128)}))),
            origin: Origin::Manual,
            confidence: None,
            wall_time: None,
            signature: None,
        };
        let other = Op {
            id: id(2),
            value: Some(Value::Ext(json!({"name": "second_name"}))),
            ..first.clone()
        };
        let conflicting = journal::merge(
            std::slice::from_ref(&first),
            std::slice::from_ref(&other),
            kinds::KNOWN,
            Cancellation::NEVER,
        )
        .unwrap();
        assert!(conflicting.report.rejected.is_empty());
        assert!(conflicting.conflict(&key).is_some());
        assert!(conflicting.view.ext[0].known && conflicting.view.ext[0].conflicted);
        assert!(VariableRename::from_journal(0x1000, &conflicting.view.ext[0]).is_none());

        let resolved = Op {
            id: id(3),
            lamport: 2,
            parents: vec![first.id, other.id],
            value: Some(Value::Ext(json!({"name": "settled_value"}))),
            origin: Origin::Resolve,
            ..first.clone()
        };
        let wrong_target = Op {
            id: id(4),
            key: AnnotationKey::Ext {
                ext: VARIABLE_NAME_KIND.into(),
                target: Target::Function {
                    rva: 0x1000,
                    anchor: None,
                },
            },
            ..first.clone()
        };
        let extra_field = Op {
            id: id(5),
            value: Some(Value::Ext(json!({"name": "extra", "rva": 0x1000}))),
            ..first
        };
        let settled = journal::merge(
            &conflicting.ops,
            &[resolved, wrong_target, extra_field],
            kinds::KNOWN,
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(settled.report.rejected.len(), 2);
        assert!(settled.report.conflicts.is_empty());
        let parsed = journal::parse_journal(&settled.to_bytes().unwrap()).unwrap();
        let reloaded = journal::load(&parsed, kinds::KNOWN, Cancellation::NEVER).unwrap();
        assert!(VariableRename::from_journal(0x2000, &reloaded.view.ext[0]).is_none());
        let rename = VariableRename::from_journal(0x1000, &reloaded.view.ext[0]).unwrap();
        assert_eq!(rename.anchor, anchor);
        let image = snapshot(&[section(0x1000, &[0x8b, 0xc1, 0xc3])], 0x1000);
        let report = image
            .decompile_with_variable_renames(
                0,
                32,
                Default::default(),
                decompile::Renderer::C,
                &[rename],
                Cancellation::NEVER,
            )
            .unwrap();
        assert!(report.decompiled.source.contains("uint32_t settled_value"));
        assert!(matches!(
            report.outcomes.as_slice(),
            [RenameOutcome::Applied { occurrences, .. }] if *occurrences > 0,
        ));
    }

    #[test]
    fn instruction_comments_keep_instruction_and_token_links() {
        use crate::decompile::ast::{
            Role,
            edits::{CommentOutcome, InstructionAnchor, InstructionComment},
        };

        let image = snapshot(&[section(0x1000, &[0x8b, 0xc1, 0xc3])], 0x1000);
        let comment = |rva, role, text: &str| InstructionComment {
            anchor: InstructionAnchor { rva, role },
            text: text.into(),
        };
        let text = "first */ comment\n";
        let requests = [
            comment(0x1000, Role::Evidence, text),
            comment(0x1002, Role::Controls, "return value"),
            comment(0x1000, Role::Scaffolding, "no visible role"),
            comment(0x1001, Role::Evidence, "inside the instruction"),
            comment(0x1000, Role::Reads, "\t "),
        ];
        for renderer in [decompile::Renderer::C, decompile::Renderer::Ast] {
            let baseline = image
                .decompile_with_renderer(0, 32, Default::default(), renderer, Cancellation::NEVER)
                .unwrap();
            let report = image
                .decompile_with_instruction_comments(
                    0,
                    32,
                    Default::default(),
                    renderer,
                    &requests,
                    Cancellation::NEVER,
                )
                .unwrap();
            let edited = report.decompiled;
            assert_eq!(baseline.ast, edited.ast);
            assert_eq!(baseline.dialect, edited.dialect);
            let applied = &report.outcomes[..2];
            assert!(
                applied
                    .iter()
                    .all(|outcome| matches!(outcome, CommentOutcome::Applied { .. })),
                "{:?}\n{}",
                report.outcomes,
                baseline.source
            );
            assert_eq!(
                report.outcomes[2..],
                [
                    CommentOutcome::UnrenderedAnchor,
                    CommentOutcome::MissingInstruction,
                    CommentOutcome::InvalidText
                ],
            );
            let expected_comments = [r"/* first * / comment\n */", "/* return value */"];
            let lines: Vec<_> = edited.source.lines().collect();
            for (index, outcome) in applied.iter().enumerate() {
                let CommentOutcome::Applied { line } = *outcome else {
                    unreachable!()
                };
                let va = image.pe.image_base + u64::from(requests[index].anchor.rva);
                let comment = expected_comments[index];
                assert_eq!(lines[line - 1].trim_start(), comment);
                assert!(
                    edited
                        .source_locations
                        .iter()
                        .any(|site| site.line == line && site.address == va)
                );
                let token = edited
                    .tokens
                    .iter()
                    .find(|token| {
                        token.kind == decompile::render::TokenKind::Comment
                            && token.target_va == Some(va)
                    })
                    .unwrap();
                assert_eq!(
                    &edited.source[token.start..token.start + token.len],
                    comment
                );
                assert!(token.stmt.is_some() || token.expr.is_some());
            }
            let original_tokens: Vec<_> = edited
                .tokens
                .iter()
                .filter(|token| {
                    !expected_comments
                        .contains(&&edited.source[token.start..token.start + token.len])
                })
                .collect();
            assert_eq!(original_tokens.len(), baseline.tokens.len());
            for (original, updated) in baseline.tokens.iter().zip(original_tokens) {
                assert_eq!(original.stmt, updated.stmt);
                assert_eq!(original.expr, updated.expr);
                assert_eq!(original.target_va, updated.target_va);
                assert_eq!(
                    baseline.source[original.start..original.start + original.len],
                    edited.source[updated.start..updated.start + updated.len],
                );
            }
            for original in &baseline.source_locations {
                let line = baseline.source.lines().nth(original.line - 1).unwrap();
                assert!(edited.source_locations.iter().any(|updated| {
                    updated.address == original.address && lines[updated.line - 1] == line
                }));
            }
        }
        let repeated = image
            .decompile_with_instruction_comments(
                0,
                32,
                Default::default(),
                decompile::Renderer::C,
                &[requests[0].clone(), requests[0].clone()],
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(repeated.outcomes, [CommentOutcome::RepeatedTarget; 2]);
    }

    #[test]
    fn journal_keeps_comments_for_distinct_instruction_roles() {
        use crate::decompile::ast::{
            Role,
            edits::{CommentOutcome, INSTRUCTION_COMMENT_KIND, InstructionComment},
        };
        use crate::journal::{
            self, ActorId, AnnotationKey, Op, OpId, Origin, Target, Value, kinds,
        };
        use serde_json::json;

        let op = |seq, target, value| Op {
            id: OpId {
                actor: ActorId([0x41; 16]),
                seq,
            },
            lamport: u64::from(seq),
            parents: Vec::new(),
            key: AnnotationKey::Ext {
                ext: INSTRUCTION_COMMENT_KIND.into(),
                target,
            },
            value: Some(Value::Ext(value)),
            origin: Origin::Manual,
            confidence: None,
            wall_time: None,
            signature: None,
        };
        let target = |role| Target::Instruction {
            function_rva: 0x1000,
            rva: 0x1000,
            role,
        };
        let left = [op(
            1,
            target(Role::Evidence),
            json!({"text":"input handling"}),
        )];
        let right = [
            op(2, target(Role::Scaffolding), json!({"text":"hidden role"})),
            op(
                3,
                Target::Rva { rva: 0x1000 },
                json!({"text":"wrong target"}),
            ),
            op(
                4,
                target(Role::Evidence),
                json!({"text":"extra", "name":"field"}),
            ),
        ];
        let merged = journal::merge(&left, &right, kinds::KNOWN, Cancellation::NEVER).unwrap();
        assert_eq!(merged.report.rejected.len(), 2);
        assert!(merged.report.conflicts.is_empty());
        let parsed = journal::parse_journal(&merged.to_bytes().unwrap()).unwrap();
        let reloaded = journal::load(&parsed, kinds::KNOWN, Cancellation::NEVER).unwrap();
        assert_eq!(reloaded.view.ext.len(), 2);
        assert!(
            reloaded
                .view
                .ext
                .iter()
                .all(|entry| InstructionComment::from_journal(0x1100, entry).is_none())
        );
        let comments: Vec<_> = reloaded
            .view
            .ext
            .iter()
            .map(|entry| InstructionComment::from_journal(0x1000, entry).unwrap())
            .collect();
        let image = snapshot(&[section(0x1000, &[0x8b, 0xc1, 0xc3])], 0x1000);
        let report = image
            .decompile_with_instruction_comments(
                0,
                32,
                Default::default(),
                decompile::Renderer::C,
                &comments,
                Cancellation::NEVER,
            )
            .unwrap();
        assert!(report.decompiled.source.contains("/* input handling */"));
        assert!(report.outcomes.contains(&CommentOutcome::UnrenderedAnchor));
    }

    #[test]
    fn variable_retypes_use_the_loaded_store_and_keep_recovered_widths() {
        use crate::arch::ArchId;
        use crate::decompile::ast::{
            VarAnchor,
            edits::{RetypeOutcome, VariableRetype},
        };
        use crate::types::{
            LibraryId, LibraryLayer, LibrarySource, LibraryTarget, NamedType, Origin, Sign, TypeId,
            TypeKind, TypeLibrary, TypeRef, TypeStore,
        };

        let id = LibraryId(7);
        let named = |bytes| NamedType {
            name: None,
            kind: TypeKind::Int {
                bytes,
                sign: Sign::Signed,
            },
            origin: Origin::Builtin {},
        };
        let mut store = TypeStore::default();
        store
            .insert(
                LibraryLayer::Project,
                TypeLibrary::new(
                    id,
                    "analyst fixture",
                    "1",
                    LibraryTarget {
                        arch: ArchId::X86_64,
                        pointer_bytes: 8,
                        abi: "win64".into(),
                    },
                    LibrarySource {
                        kind: LibraryLayer::Project,
                        identity: "fixture".into(),
                    },
                    vec![named(4), named(3)],
                ),
            )
            .unwrap();
        let image = snapshot(&[section(0x1000, &[0x8b, 0xc1, 0x03, 0xc2, 0xc3])], 0x1000);
        let retype = |anchor, index| VariableRetype {
            anchor,
            ty: TypeRef {
                library: id,
                id: TypeId(index),
            },
        };
        let first = VarAnchor::Argument { position: 1 };
        let second = VarAnchor::Argument { position: 2 };
        let analyze = |mode, requests: &[VariableRetype]| {
            image
                .decompile_with_variable_types(
                    0,
                    32,
                    Default::default(),
                    mode,
                    (&store, requests),
                    Cancellation::NEVER,
                )
                .unwrap()
        };
        for mode in [decompile::Renderer::C, decompile::Renderer::Ast] {
            let baseline = analyze(mode, &[]).decompiled;
            let result = analyze(
                mode,
                &[
                    retype(first, 0),
                    retype(second, 42),
                    retype(VarAnchor::Global { rva: 0x3000 }, 0),
                ],
            );
            assert_eq!(
                result.outcomes[1..],
                [RetypeOutcome::MissingType, RetypeOutcome::MissingAnchor]
            );
            let RetypeOutcome::Applied {
                variable,
                annotation_line: Some(line),
            } = result.outcomes[0]
            else {
                panic!("{:?}", result.outcomes);
            };
            let original = baseline.ast.as_ref().unwrap();
            let edited = &result.decompiled;
            let tree = edited.ast.as_ref().unwrap();
            let changed = &tree.variables[variable.0 as usize];
            assert_eq!(changed.width, original.variables[variable.0 as usize].width);
            assert_eq!(changed.ty.as_ref().unwrap().library, id.0);
            assert_eq!(changed.ty.as_ref().unwrap().id, 0);
            assert_eq!(
                changed.ty.as_ref().unwrap().display.as_deref(),
                Some("int32_t")
            );
            assert_eq!(tree.exprs, original.exprs);
            assert_eq!(tree.stmts, original.stmts);
            let expected = "/* Analyst type for arg1 is int32_t */";
            assert_eq!(
                edited.source.lines().nth(line - 1).unwrap().trim_start(),
                expected
            );
            assert_eq!(edited.source.lines().next(), baseline.source.lines().next());
            assert!(
                edited
                    .tokens
                    .iter()
                    .any(|token| token.kind == decompile::render::TokenKind::Comment
                        && &edited.source[token.start..token.start + token.len] == expected)
            );
        }
        let invalid = [retype(first, 0), retype(first, 0), retype(second, 1)];
        assert_eq!(
            analyze(decompile::Renderer::C, &invalid).outcomes,
            [
                RetypeOutcome::RepeatedTarget,
                RetypeOutcome::RepeatedTarget,
                RetypeOutcome::UnprintableType,
            ]
        );
    }

    #[test]
    fn constant_formats_follow_decoded_operands_in_both_ast_dialects() {
        use decompile::ast::edits::{
            ConstantFormat, ConstantFormatEdit, ConstantFormatOutcome as Outcome, OperandAnchor,
        };
        use decompile::render::TokenKind;

        let code = [
            0x8b, 0xc1, // mov eax, ecx
            0x83, 0xc0, 0xf4, // add eax, -12
            0x83, 0xf0, 0x41, // xor eax, 0x41
            0xff, 0xc0, // inc eax
            0x83, 0xc0, 0x41, // add eax, 0x41
            0xc3, // ret
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let edit = |rva, operand, format| ConstantFormatEdit {
            anchor: OperandAnchor { rva, operand },
            format,
        };
        let formats = [
            edit(0x1002, 1, ConstantFormat::SignedDecimal),
            edit(0x1005, 1, ConstantFormat::Character),
            edit(0x1008, 1, ConstantFormat::UnsignedDecimal),
            edit(0x100a, 0, ConstantFormat::Hex),
            edit(0x2000, 1, ConstantFormat::Hex),
        ];
        for (renderer, signed, preserved) in [
            (decompile::Renderer::C, "12LL", "0x41ULL"),
            (decompile::Renderer::Ast, "12", "0x41"),
        ] {
            let result = image
                .decompile_with_constant_formats(
                    0,
                    32,
                    Default::default(),
                    renderer,
                    &formats,
                    Cancellation::NEVER,
                )
                .unwrap();
            let ordinary = image
                .decompile_with_constant_formats(
                    0,
                    32,
                    Default::default(),
                    renderer,
                    &[],
                    Cancellation::NEVER,
                )
                .unwrap();
            let view = result.decompiled;
            assert_eq!(
                result.outcomes,
                [
                    Outcome::Applied { occurrences: 1 },
                    Outcome::Applied { occurrences: 1 },
                    Outcome::UnrenderedOperand,
                    Outcome::UnrenderedOperand,
                    Outcome::MissingInstruction,
                ],
                "{}",
                view.source
            );
            assert!(view.source.contains(&format!("-{signed}")));
            assert!(view.source.contains("'A'"));
            assert_eq!(view.source.matches(preserved).count(), 1);
            assert_eq!(view.source_locations, ordinary.decompiled.source_locations);
            assert_eq!(
                serde_json::to_value(view.ast).unwrap(),
                serde_json::to_value(ordinary.decompiled.ast).unwrap()
            );
            let token_text = |token: &decompile::render::Token| {
                &view.source[token.start..token.start + token.len]
            };
            assert!(view.tokens.iter().any(|token| {
                token
                    .operand
                    .is_some_and(|link| link.anchor == formats[0].anchor)
                    && token.kind == TokenKind::Number
                    && token_text(token) == signed
            }));
            assert!(view.tokens.iter().any(|token| {
                token
                    .operand
                    .is_some_and(|link| link.anchor == formats[1].anchor)
                    && token.kind == TokenKind::String
                    && token_text(token) == "'A'"
            }));
            assert!(
                view.tokens
                    .iter()
                    .all(|token| { token.operand.is_none_or(|link| link.anchor.rva != 0x1008) })
            );
        }
        let result = image
            .decompile_with_constant_formats(
                0,
                48,
                Default::default(),
                decompile::Renderer::C,
                &[
                    edit(0x1002, 1, ConstantFormat::Character),
                    formats[1],
                    formats[1],
                ],
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(
            result.outcomes,
            [
                Outcome::CharacterUnavailable,
                Outcome::RepeatedTarget,
                Outcome::RepeatedTarget
            ]
        );
    }

    #[test]
    fn journal_ast_edits_replay_together_and_survive_a_rebuilt_sample() {
        use crate::arch::ArchId;
        use crate::decompile::ast::{Role, VarAnchor, edits::*};
        use crate::journal::{
            self, ActorId, AnnotationKey, Op, OpId, Origin, Target, Value, kinds,
        };
        use crate::types::{
            self, LibraryId, LibraryLayer, LibrarySource, LibraryTarget, NamedType, Sign, TypeId,
            TypeKind, TypeLibrary, TypeRef, TypeStore,
        };
        use serde_json::json;

        let code = [0x8b, 0xc1, 0x83, 0xc0, 0xf4, 0xc3];
        let image = snapshot(&[section(0x1000, &code), section(0x2000, &[0xc3])], 0x1000);
        let saved_hash = image.sha256(Cancellation::NEVER).unwrap();
        let mut types = TypeStore::default();
        types
            .insert(
                LibraryLayer::Project,
                TypeLibrary::new(
                    LibraryId(5),
                    "replay fixture",
                    "1",
                    LibraryTarget {
                        arch: ArchId::X86_64,
                        pointer_bytes: 8,
                        abi: "win64".into(),
                    },
                    LibrarySource {
                        kind: LibraryLayer::Project,
                        identity: "fixture".into(),
                    },
                    vec![NamedType {
                        name: Some("counter".into()),
                        kind: TypeKind::Int {
                            bytes: 4,
                            sign: Sign::Signed,
                        },
                        origin: types::Origin::Builtin {},
                    }],
                ),
            )
            .unwrap();
        let identity = types
            .type_identity(
                TypeRef {
                    library: LibraryId(5),
                    id: TypeId(0),
                },
                Cancellation::NEVER,
            )
            .unwrap();

        let key = |kind: &str, target| AnnotationKey::Ext {
            ext: kind.into(),
            target,
        };
        let variable = |position| Target::Function {
            rva: 0x1000,
            anchor: Some(VarAnchor::Argument { position }),
        };
        let conflict = key(VARIABLE_NAME_KIND, variable(2));
        let op = |actor, seq, key, value: Option<serde_json::Value>| Op {
            id: OpId {
                actor: ActorId([actor; 16]),
                seq,
            },
            lamport: u64::from(seq),
            parents: Vec::new(),
            key,
            value: value.map(Value::Ext),
            origin: Origin::Manual,
            confidence: None,
            wall_time: None,
            signature: None,
        };
        let first = [
            op(
                1,
                1,
                key(VARIABLE_NAME_KIND, variable(1)),
                Some(json!({"name":"item_count"})),
            ),
            op(
                1,
                2,
                key(VARIABLE_TYPE_KIND, variable(1)),
                Some(json!({"type":identity})),
            ),
            op(
                1,
                3,
                key(
                    INSTRUCTION_COMMENT_KIND,
                    Target::Instruction {
                        function_rva: 0x1000,
                        rva: 0x1005,
                        role: Role::Controls,
                    },
                ),
                Some(json!({"text":"return edited count"})),
            ),
            op(
                1,
                4,
                key(
                    CONSTANT_FORMAT_KIND,
                    Target::Operand {
                        function_rva: 0x1000,
                        rva: 0x1002,
                        operand: 1,
                    },
                ),
                Some(json!({"format":"signed_decimal"})),
            ),
            op(
                1,
                5,
                conflict.clone(),
                Some(json!({"name":"conflicted_name"})),
            ),
        ];
        let second = [op(2, 6, conflict.clone(), None)];
        let merged = journal::merge(&first, &second, kinds::KNOWN, Cancellation::NEVER).unwrap();
        assert!(merged.report.rejected.is_empty());
        let bytes = merged.to_bytes().unwrap();
        let project_json = |ops: &[Op]| {
            serde_json::to_vec(&json!({
                "format": crate::project::FORMAT,
                "schema_version": 2,
                "sample_path": "C:/fixtures/replay.exe",
                "sample_sha256": saved_hash,
                "journal": ops,
                "local": {},
            }))
            .unwrap()
        };
        let document =
            crate::project::ProjectDocument::from_bytes(&project_json(&merged.ops)).unwrap();
        let bound = document.bind(&image, Cancellation::NEVER).unwrap();
        assert!(bound.report.rejected.is_empty());
        let envelope = document.to_schema_2(&bound).unwrap();
        let reopened = crate::project::ProjectDocument::from_bytes(&envelope).unwrap();
        let reloaded = reopened.bind(&image, Cancellation::NEVER).unwrap();
        assert_eq!(reloaded.view.ext.len(), 4);
        let journal = || AstJournal {
            sample_sha256: reopened.sample_sha256(),
            function_rva: 0x1000,
            view: &reloaded.view,
            types: &types,
        };
        for (count, dispatchers) in [(16, false), (64, true)] {
            let replayed = image
                .decompile_with_ast_journal(
                    0,
                    count,
                    ir::simplify::Options {
                        dispatchers,
                        ..Default::default()
                    },
                    decompile::Renderer::C,
                    journal(),
                    Cancellation::NEVER,
                )
                .unwrap();
            let source = &replayed.decompiled.source;
            assert!(source.contains("uint32_t item_count"), "{source}");
            assert!(
                source.contains("/* Analyst type for item_count is int32_t */"),
                "{source}"
            );
            assert!(source.contains("/* return edited count */"), "{source}");
            assert!(source.contains("(-12LL)"), "{source}");
            assert_eq!(
                replayed.orphan_edits,
                [OrphanEdit {
                    key: conflict.clone(),
                    reason: OrphanReason::Conflict,
                }]
            );
        }

        let rebuilt = snapshot(
            &[section(0x1100, &[0x90, 0x8b, 0xc1, 0x83, 0xc0, 0xf4, 0xc3])],
            0x1100,
        );
        assert!(matches!(
            reopened.bind(&rebuilt, Cancellation::NEVER),
            Err(crate::project::ProjectDocumentError::SampleMismatch)
        ));
        let mut ops = merged.ops;
        let outside = op(
            1,
            7,
            key(
                INSTRUCTION_COMMENT_KIND,
                Target::Instruction {
                    function_rva: 0x1000,
                    rva: 0x3000,
                    role: Role::Controls,
                },
            ),
            Some(json!({"text":"outside the code"})),
        );
        let outside_id = outside.id;
        ops.push(outside);
        let document = crate::project::ProjectDocument::from_bytes(&project_json(&ops)).unwrap();
        let bound = document.bind(&image, Cancellation::NEVER).unwrap();
        assert_eq!(
            bound.report.rejected,
            [journal::Rejection {
                id: outside_id,
                reason: journal::Reason::NotCode
            }]
        );
        assert_eq!(document.ops().len(), ops.len());
        for (current, addr, reason, count) in [
            (&rebuilt, 0, OrphanReason::SampleMismatch, 32),
            (&image, 0x2000, OrphanReason::FunctionMismatch, 16),
        ] {
            let replayed = current
                .decompile_with_ast_journal(
                    addr,
                    count,
                    Default::default(),
                    decompile::Renderer::C,
                    journal(),
                    Cancellation::NEVER,
                )
                .unwrap();
            let baseline = current
                .decompile_with_renderer(
                    addr,
                    count,
                    Default::default(),
                    decompile::Renderer::C,
                    Cancellation::NEVER,
                )
                .unwrap();
            assert_eq!(replayed.decompiled.source, baseline.source);
            assert_eq!(replayed.decompiled.tokens, baseline.tokens);
            assert_eq!(replayed.orphan_edits.len(), 5);
            assert!(
                replayed
                    .orphan_edits
                    .iter()
                    .all(|entry| entry.reason == reason)
            );
        }
        assert_eq!(reloaded.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn saved_variable_types_rebind_after_a_journal_and_library_reload() {
        use crate::arch::ArchId;
        use crate::decompile::ast::{
            VarAnchor,
            edits::{RetypeOutcome, SavedVariableRetype, VARIABLE_TYPE_KIND, VariableRetype},
        };
        use crate::journal::{
            self, ActorId, AnnotationKey, Op, OpId, Origin, Target, Value, kinds,
        };
        use crate::types::{
            self, LibraryId, LibraryLayer, LibrarySource, LibraryTarget, Lookup, NamedType, Sign,
            TypeId, TypeKind, TypeLibrary, TypeRef, TypeStore,
        };
        use serde_json::json;

        let named = |bytes| NamedType {
            name: Some("counter".into()),
            kind: TypeKind::Int {
                bytes,
                sign: Sign::Signed,
            },
            origin: types::Origin::Builtin {},
        };
        let load_store = |id, types| {
            let mut store = TypeStore::default();
            store
                .insert(
                    LibraryLayer::Project,
                    TypeLibrary::new(
                        LibraryId(id),
                        "analyst fixture",
                        "1",
                        LibraryTarget {
                            arch: ArchId::X86_64,
                            pointer_bytes: 8,
                            abi: "win64".into(),
                        },
                        LibrarySource {
                            kind: LibraryLayer::Project,
                            identity: "fixture".into(),
                        },
                        types,
                    ),
                )
                .unwrap();
            store
        };
        let original = load_store(7, vec![named(4)]);
        let anchor = VarAnchor::Argument { position: 1 };
        let saved = VariableRetype {
            anchor,
            ty: TypeRef {
                library: LibraryId(7),
                id: TypeId(0),
            },
        }
        .identify(&original, Cancellation::NEVER)
        .unwrap();
        let key = AnnotationKey::Ext {
            ext: VARIABLE_TYPE_KIND.into(),
            target: Target::Function {
                rva: 0x1000,
                anchor: Some(anchor),
            },
        };
        let op = |seq, key, value| Op {
            id: OpId {
                actor: ActorId([0x19; 16]),
                seq,
            },
            lamport: u64::from(seq),
            parents: Vec::new(),
            key,
            value: Some(Value::Ext(value)),
            origin: Origin::Manual,
            confidence: None,
            wall_time: None,
            signature: None,
        };
        let first = [op(1, key.clone(), json!({"type": saved.identity}))];
        let invalid = [
            op(2, key, json!({"type":{"library":7,"id":0}})),
            op(
                3,
                AnnotationKey::Ext {
                    ext: VARIABLE_TYPE_KIND.into(),
                    target: Target::Rva { rva: 0x1000 },
                },
                json!({"type": saved.identity}),
            ),
        ];
        let merged = journal::merge(&first, &invalid, kinds::KNOWN, Cancellation::NEVER).unwrap();
        assert_eq!(merged.report.rejected.len(), 2);
        let parsed = journal::parse_journal(&merged.to_bytes().unwrap()).unwrap();
        let reloaded = journal::load(&parsed, kinds::KNOWN, Cancellation::NEVER).unwrap();
        let [entry] = reloaded.view.ext.as_slice() else {
            panic!("{:?}", reloaded.view.ext)
        };
        assert_eq!(
            SavedVariableRetype::from_journal(0x1000, entry),
            Some(saved.clone())
        );
        assert!(SavedVariableRetype::from_journal(0x1100, entry).is_none());

        let store = load_store(11, vec![named(8), named(4)]);
        let Lookup::Found { selected, shadowed } = store
            .resolve_type_identity(&saved.identity, Cancellation::NEVER)
            .unwrap()
        else {
            panic!("saved type identity did not resolve");
        };
        assert!(shadowed.is_empty());
        assert_eq!(
            selected,
            TypeRef {
                library: LibraryId(11),
                id: TypeId(1)
            }
        );
        let image = snapshot(&[section(0x1000, &[0x8b, 0xc1, 0xc3])], 0x1000);
        let result = image
            .decompile_with_variable_types(
                0,
                32,
                Default::default(),
                decompile::Renderer::C,
                (
                    &store,
                    &[VariableRetype {
                        anchor: saved.anchor,
                        ty: selected,
                    }],
                ),
                Cancellation::NEVER,
            )
            .unwrap();
        assert!(
            result
                .decompiled
                .source
                .contains("/* Analyst type for arg1 is int32_t */")
        );
        assert!(matches!(
            result.outcomes.as_slice(),
            [RetypeOutcome::Applied { .. }]
        ));
    }

    #[test]
    fn native_project_binding_uses_snapshot_identity_and_validates_saved_locations() {
        use crate::project::{Bookmark, Project};
        use serde_json::json;

        let image = snapshot(&[section(0x1000, &[0x90, 0xc3])], 0x1000);
        let other = snapshot(&[section(0x1000, &[0x31, 0xc0, 0xc3])], 0x1000);
        let hash = image.sha256(Cancellation::NEVER).unwrap();
        let legacy = json!({
            "format": "aletheia-native-project",
            "schema_version": 1,
            "sample_path": r"Q:\saved\old-path.exe",
            "sample_sha256": hash,
            "function_names": [{"rva": 4096, "name": "fixture"}],
        });
        let parse =
            |value: &serde_json::Value| Project::from_bytes(&serde_json::to_vec(value).unwrap());
        let project = parse(&legacy).unwrap();
        assert!(project.bookmarks.is_empty());
        assert!(std::ptr::eq(
            hash,
            image.sha256(Cancellation::NEVER).unwrap()
        ));
        project.bind(&image, Cancellation::NEVER).unwrap();
        assert!(
            project
                .bind(&other, Cancellation::NEVER)
                .unwrap_err()
                .contains("SHA-256")
        );
        assert!(
            project
                .bind(&image, Cancellation::new(&|| true))
                .unwrap_err()
                .contains("canceled")
        );

        let mut annotated = legacy;
        annotated["bookmarks"] = json!([
            {"kind": "code", "entry_rva": 4096, "instruction_rva": 4096},
            {"kind": "hex", "file_offset": 1024},
        ]);
        let mut project = parse(&annotated).unwrap();
        assert_eq!(
            project.bookmarks[0],
            Bookmark::Code {
                entry_rva: 4096,
                instruction_rva: None
            }
        );
        project.bind(&image, Cancellation::NEVER).unwrap();
        project.function_names[0].rva = 0x2000;
        assert!(
            project
                .bind(&image, Cancellation::NEVER)
                .unwrap_err()
                .contains("annotation RVA 0x2000")
        );
    }

    #[test]
    fn pe_triage_links_findings_to_original_bytes() {
        use crate::triage::{Encoding, ReferenceKind, SignatureKind};

        let mut code = Vec::new();
        for target in [0x2000i32, 0x2011, 0x2044] {
            let next = 0x1000 + i32::try_from(code.len()).unwrap() + 7;
            code.extend([0x48, 0x8d, 0x0d]);
            code.extend((target - next).to_le_bytes());
        }
        let aesenc = [0x66, 0x0f, 0x38, 0xdc, 0xc1];
        code.extend(aesenc);
        let round = [
            0x01, 0xc8, 0x41, 0x31, 0xc0, 0x41, 0xc1, 0xc0, 0x10, 0x44, 0x01, 0xc2, 0x31, 0xd1,
            0xc1, 0xc1, 0x0c, 0x01, 0xc8, 0x41, 0x31, 0xc0, 0x41, 0xc1, 0xc0, 0x08, 0x44, 0x01,
            0xc2, 0x31, 0xd1, 0xc1, 0xc9, 0x19,
        ];
        code.extend(round);
        code.push(0xc3);

        let mut data = [0; 0x80];
        data[..11].copy_from_slice(b"Native text");
        data[0x11..0x19].copy_from_slice(b"W\0i\0d\0e\0");
        data[0x40..0x50].copy_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ]);
        data[0x60..0x65].copy_from_slice(&aesenc);
        let analyze = |code: &[u8]| {
            let data_section = FixtureSection {
                rva: 0x2000,
                virtual_size: 0x200,
                code: &data,
                executable: false,
            };
            let snapshot = snapshot(&[section(0x1000, code), data_section], 0x1000);
            let report = snapshot.pe_triage(Cancellation::NEVER).unwrap();
            (snapshot, report)
        };
        let (snapshot, report) = analyze(&code);
        for (text, encoding, rva, file_offset, instruction_rva, size) in [
            ("Native text", Encoding::Ascii, 0x2000, 0x600, 0x1000, 11),
            ("Wide", Encoding::Utf16Le, 0x2011, 0x611, 0x1007, 8),
        ] {
            let found = report
                .strings
                .iter()
                .find(|found| found.text == text)
                .unwrap();
            assert_eq!(found.encoding, encoding);
            assert_eq!(found.span.rva, Some(rva));
            assert_eq!(found.span.file_offset, file_offset);
            assert_eq!(found.span.size, size);
            assert_eq!(found.evidence.reference_count, 1);
            let reference = found.evidence.references[0];
            assert_eq!(reference.kind, ReferenceKind::Data);
            assert_eq!(reference.instruction.rva, Some(instruction_rva));
            assert_eq!(reference.function_rva, Some(0x1000));
            assert_eq!(reference.target_rva, rva);
            assert_eq!(reference.target_file_offset, file_offset);
        }

        let [aes, structure, sbox] = report.signatures.as_slice() else {
            panic!("expected one AES instruction, one rotation sequence, and one byte pattern")
        };
        assert_eq!(aes.kind, SignatureKind::Instruction);
        assert_eq!(aes.span.rva, Some(0x1015));
        assert_eq!(aes.instructions, [aes.span]);
        assert_eq!(aes.function_rva, Some(0x1000));
        assert_eq!(structure.kind, SignatureKind::Structure);
        assert_eq!(structure.span.rva, Some(0x101a));
        assert_eq!(structure.span.size, round.len());
        assert_eq!(structure.instructions.len(), 12);
        assert_eq!(structure.function_rva, Some(0x1000));
        assert_eq!(sbox.kind, SignatureKind::BytePattern);
        assert_eq!(sbox.span.rva, Some(0x2040));
        assert_eq!(sbox.references.references[0].target_rva, 0x2044);

        assert_eq!(report.entropy.step_bytes * 2, report.entropy.window_bytes);
        for window in &report.entropy.windows {
            let range = window.span.file_offset..window.span.file_offset + window.span.size;
            assert_eq!(
                window.entropy,
                pe::shannon_entropy(snapshot.file_bytes(range).unwrap())
            );
        }
        assert!(report.entropy.windows.iter().any(|window| {
            window.span.file_offset == 0x600 && window.evidence.reference_count == 3
        }));

        let last_rotate = code.len() - 2;
        code[last_rotate] = 24;
        let (_, changed) = analyze(&code);
        assert!(
            !changed
                .signatures
                .iter()
                .any(|hit| hit.kind == SignatureKind::Structure)
        );
    }

    #[test]
    fn pe_triage_keeps_signatures_across_chunks_and_entropy_through_eof() {
        let split = 64 * 1024;
        let pattern = [
            0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91, 0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5,
            0xdb, 0xa5,
        ];
        let mut raw = vec![0; 1024 * 1024 + 3];
        raw[split - 4..split + 12].copy_from_slice(&pattern);
        raw[split + 12..split + 28].copy_from_slice(&pattern);
        let len = raw.len();
        let report = AnalysisSnapshot::from_bytes(raw)
            .pe_triage(Cancellation::NEVER)
            .unwrap();
        assert_eq!(report.signatures.len(), 2);
        assert_eq!(report.signatures[0].span.file_offset, split - 4);
        assert_eq!(report.signatures[1].span.file_offset, split + 12);
        assert_eq!(report.signatures[0].span.rva, None);
        assert_eq!(report.reference_scan.decoded_instructions, 0);
        assert_eq!(report.entropy.step_bytes, 256);
        assert!(report.entropy.windows.len() <= 8192);
        let end = report.entropy.windows.last().unwrap().span;
        assert_eq!(end.file_offset + end.size, len);
    }

    #[test]
    fn snapshot_reuses_bytes_metadata_and_verdict() {
        let image = snapshot(&[section(0x1000, &[0xC3])], 0x1000);
        assert_eq!(image.byte_len(), 0x600);
        assert_eq!(image.pe.machine, 0x8664);
        assert_eq!(
            image.verdict.summary(),
            detect::analyze(&image.pe, Some(&image.raw)).summary()
        );
        assert_eq!(image.disassemble(0, 20).unwrap().instructions.len(), 1);
    }

    fn switch_fixture(signed_offsets: bool) -> Vec<u8> {
        let mut code = [0xcc; 0x50];
        code[..0xe].copy_from_slice(&[
            0x83, 0xf9, 2, // cmp ecx, 2
            0x77, 0x3b, // ja default at RVA 1040
            0x8b, 0xc1, // mov eax, ecx (zero-extend the bounded selector)
            0x48, 0x8d, 0x15, 0xf2, 0x0f, 0, 0, // lea rdx, [RVA 2000]
        ]);
        if signed_offsets {
            code[0xe..0x17].copy_from_slice(&[
                0x48, 0x63, 0x04, 0x82, // movsxd rax, [rdx+rax*4]
                0x48, 0x03, 0xc2, // add rax, rdx
                0xff, 0xe0, // jmp rax
            ]);
        } else {
            code[0xe..0x11].copy_from_slice(&[0xff, 0x24, 0xc2]); // jmp [rdx+rax*8]
        }
        for (offset, value) in [(0x18, 1), (0x20, 2), (0x28, 3), (0x40, 4)] {
            code[offset..offset + 6].copy_from_slice(&[0xb8, value, 0, 0, 0, 0xc3]);
        }
        let base = 0x1_4000_0000_u64;
        let mut table = [0_u8; 24];
        for (index, target) in [0x1018_u32, 0x1020, 0x1028].into_iter().enumerate() {
            if signed_offsets {
                table[index * 4..index * 4 + 4]
                    .copy_from_slice(&(target as i32 - 0x2000).to_le_bytes());
            } else {
                table[index * 8..index * 8 + 8]
                    .copy_from_slice(&(base + u64::from(target)).to_le_bytes());
            }
        }
        fixture(
            0x8664,
            base,
            0x1000,
            &[
                section(0x1000, &code),
                FixtureSection {
                    rva: 0x2000,
                    virtual_size: 0x200,
                    code: &table,
                    executable: false,
                },
            ],
        )
    }

    #[test]
    fn vex_scalar_compare_requires_the_documented_vector_length() {
        for (instruction, supported) in [
            (&[0xc5, 0xf8, 0x2f, 0xc1][..], true),
            (&[0xc5, 0xfc, 0x2f, 0xc1][..], false),
            (&[0xc4, 0xe1, 0x79, 0x2e, 0xc1][..], true),
            (&[0xc4, 0xe1, 0x7d, 0x2e, 0xc1][..], false),
            (&[0x62, 0xf1, 0x7c, 0x08, 0x2f, 0xc1][..], false),
        ] {
            let mut code = instruction.to_vec();
            code.push(0xc3);
            let function = snapshot(&[section(0x1000, &code)], 0x1000)
                .lift_ir(0, 8)
                .unwrap();
            let comparison = &function.instructions[0];
            assert_eq!(comparison.source.byte_len as usize, instruction.len());
            if supported {
                assert!(matches!(
                    comparison.operation,
                    ir::Operation::ScalarCompare { .. }
                ));
            } else {
                assert!(matches!(
                    comparison.operation,
                    ir::Operation::Unknown { .. }
                ));
            }
        }
    }

    #[test]
    fn carry_arithmetic_lifts_and_preserves_memory_and_flag_dependencies() {
        use ir::evaluate::Machine;
        use ir::{CarryOp, Gpr, Location, Operation, Value, Width};

        let code = [
            0xf7, 0xd9, // neg ecx produces CF
            0xb8, 0, 0, 0, 0, // mov eax, 0 preserves CF
            0x12, 0x02, // adc al, [rdx]
            0x83, 0x5a, 4, 0xff, // sbb dword ptr [rdx+4], -1
            0x45, 0x1b, 0xc0, // sbb r8d, r8d consumes only CF
            0x49, 0x8b, 0xc0, // mov rax, r8
            0xc3,
        ];
        let snapshot = snapshot(&[section(0x1000, &code)], 0x1000);
        let function = snapshot.lift_ir(0, 32).unwrap();
        assert!(matches!(
            function.instructions[3].operation,
            Operation::CarryArithmetic {
                destination: Location::Memory {
                    width: Width::W32,
                    ..
                },
                operator: CarryOp::Subtract,
                source: Value::Immediate {
                    width: Width::W32,
                    bits: 0xffff_ffff
                },
            }
        ));
        let view = snapshot
            .decompile_with_renderer(
                0,
                32,
                Default::default(),
                decompile::Renderer::Ast,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(view.control_flow.unwrap().unresolved_transfers, 0);
        let ast = view.ast.unwrap();

        for (input, expected) in [(0, 0x1235), (1, 0x1234)] {
            let state = || {
                let mut machine = Machine::strict();
                machine
                    .map_memory(0x2000, vec![0xff, 1, 2, 3, 0x34, 0x12, 0, 0], true)
                    .unwrap();
                machine.map_memory(0x8000, vec![0; 8], false).unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, input);
                machine.set_register(Gpr::Rdx, 0x2000);
                machine
            };
            let lifted = state().run(&function, 32).unwrap();
            let rendered = decompile::eval::run(&ast, state(), 128, Cancellation::NEVER).unwrap();
            assert_eq!(lifted.machine.flags, rendered.machine.flags);
            for machine in [&lifted.machine, &rendered.machine] {
                assert_eq!(machine.register(Gpr::Rax), 0xffff_ffff);
                assert_eq!(machine.read_memory(0x2000, Width::W32), Ok(0x0302_01ff));
                assert_eq!(machine.read_memory(0x2004, Width::W32), Ok(expected));
                assert_eq!(machine.flags.carry, Some(true));
                assert_eq!(machine.flags.overflow, Some(false));
            }
        }
    }

    #[test]
    fn conditional_move_reads_memory_and_zero_extends_even_when_false() {
        use ir::evaluate::{EvalError, Machine};

        let code = [0x39, 0xc9, 0x0f, 0x45, 0x02, 0xc3]; // cmp ecx, ecx; cmovne eax, [rdx]; ret
        let ir = snapshot(&[section(0x1000, &code)], 0x1000)
            .lift_ir(0, 8)
            .unwrap();
        let run = |map_source| {
            let mut machine = Machine::default();
            machine.map_memory(0x8000, vec![0; 8], true).unwrap();
            if map_source {
                machine.map_memory(0x9000, vec![0; 4], false).unwrap();
            }
            machine.set_register(ir::Gpr::Rsp, 0x8000);
            machine.set_register(ir::Gpr::Rdx, 0x9000);
            machine.set_register(ir::Gpr::Rax, 0xaabb_ccdd_1122_3344);
            machine.run(&ir, 8)
        };
        let result = run(true).unwrap();
        assert_eq!(result.machine.register(ir::Gpr::Rax), 0x1122_3344);
        assert_eq!(result.machine.flags.zero, Some(true));
        assert!(matches!(
            run(false),
            Err(EvalError::Memory {
                address: 0x9000,
                ..
            })
        ));
    }

    #[test]
    fn stack_switch_proves_sparse_cases_and_rejects_incomplete_evidence() {
        use ir::evaluate::Machine;

        const BASE: u64 = 0x1_4000_0000;
        const TEXT: u32 = 0x1000;
        const TABLE: u32 = 0x2000;
        let mut code = vec![
            0x48, 0x83, 0xec, 0x20, // sub rsp, 32
            0xb8, 0, 0, 0, 0, // mov eax, 0
            0x41, 0xb8, 2, 0, 0, 0, // mov r8d, 2
            0x39, 0xd1, // cmp ecx, edx
            0x41, 0x0f, 0x42, 0xc0, // cmovb eax, r8d
            0x89, 0x44, 0x24, 0x10, // mov [rsp+16], eax
        ];
        let load_rva = TEXT + code.len() as u32;
        code.extend([
            0x8b, 0x44, 0x24, 0x10, // mov eax, [rsp+16]
            0x48, 0x89, 0x04, 0x24, // mov [rsp], rax
            0x48, 0x8b, 0x04, 0x24, // mov rax, [rsp]
            0x48, 0x8d, 0x0d, // lea rcx, [rip+table]
        ]);
        let capture_rva = TEXT + code.len() as u32 + 4;
        code.extend((TABLE - capture_rva).to_le_bytes());
        code.extend([
            0x48, 0x63, 0x04, 0x81, // movsxd rax, [rcx+rax*4]
            0x48, 0x01, 0xc8, // add rax, rcx
            0xff, 0xe0, // jmp rax
        ]);
        let mut data = [0u8; 0x34];
        // The unused middle slot is deliberately not a code target.
        for (index, result) in [(0, 11), (2, 22)] {
            let rva = TEXT as i32 + code.len() as i32;
            data[index * 4..index * 4 + 4].copy_from_slice(&(rva - TABLE as i32).to_le_bytes());
            code.extend([0xb8, result, 0, 0, 0, 0x48, 0x83, 0xc4, 0x20, 0xc3]);
        }
        data[0x20..0x24].copy_from_slice(&TEXT.to_le_bytes());
        data[0x24..0x28].copy_from_slice(&(TEXT + code.len() as u32).to_le_bytes());
        data[0x28..0x2c].copy_from_slice(&(TABLE + 0x2c).to_le_bytes());
        data[0x2c..].copy_from_slice(&[1, 4, 1, 0, 4, 0x32, 0, 0]);
        let mut raw = fixture(
            0x8664,
            BASE,
            TEXT,
            &[
                section(TEXT, &code),
                FixtureSection {
                    rva: TABLE,
                    virtual_size: 0x200,
                    code: &data,
                    executable: false,
                },
            ],
        );
        let exception_directory = 0x98 + 112 + 3 * 8;
        raw[exception_directory..exception_directory + 4]
            .copy_from_slice(&(TABLE + 0x20).to_le_bytes());
        raw[exception_directory + 4..exception_directory + 8].copy_from_slice(&12u32.to_le_bytes());

        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        let ir = snapshot.lift_ir(0, 64).unwrap();
        let [table] = ir.jump_tables.as_slice() else {
            panic!("{:?}", ir.warnings)
        };
        assert_eq!(
            table.stack_state,
            Some(switches::StackSelector {
                load_va: BASE + u64::from(load_rva),
                capture_va: BASE + u64::from(capture_rva),
                rsp_displacement: 16,
            }),
        );
        assert_eq!(
            (table.compare_va, table.guard_va, table.default_va),
            (None, None, None)
        );
        assert_eq!(
            table
                .cases
                .iter()
                .map(|case| case.index)
                .collect::<Vec<_>>(),
            [0, 2]
        );
        let view = snapshot.disassemble_function(0, 64).unwrap();
        assert_eq!(
            view.references
                .iter()
                .filter(|reference| {
                    matches!(reference.detail, Some(references::ReferenceDetail::SwitchCase {
                stack_state, ..
            }) if stack_state == table.stack_state)
                })
                .count(),
            2
        );
        for (left, right, index, expected) in [(3, 2, 0, 11), (2, 2, 0, 11), (1, 2, 2, 22)] {
            let mut machine = Machine::default();
            machine.map_memory(0x8000, vec![0; 0x40], true).unwrap();
            machine
                .map_memory(table.table_va, data[..12].to_vec(), false)
                .unwrap();
            machine.set_register(ir::Gpr::Rsp, 0x8020);
            machine.set_register(ir::Gpr::Rcx, left);
            machine.set_register(ir::Gpr::Rdx, right);
            let result = machine.run(&ir, 64).unwrap();
            assert_eq!(result.machine.register(ir::Gpr::Rax), expected);
            assert_eq!(result.switches[0].case_index, index);
        }

        let mut unknown_selector = raw.clone();
        unknown_selector[0x404..0x409].copy_from_slice(&[0x89, 0xc8, 0x90, 0x90, 0x90]); // mov eax, ecx
        let mut unaligned_target = raw.clone();
        unaligned_target[0x600] = unaligned_target[0x600].wrapping_add(1);
        let mut writable_table = raw.clone();
        writable_table[0x98 + 240 + 40 + 39] |= 0x80;
        let mut skipped_setup = raw.clone();
        skipped_setup[0x600..0x604]
            .copy_from_slice(&(capture_rva as i32 - TABLE as i32).to_le_bytes());
        for rejected in [
            unknown_selector,
            unaligned_target,
            writable_table,
            skipped_setup,
        ] {
            let view = AnalysisSnapshot::from_bytes(rejected)
                .disassemble_function(0, 64)
                .unwrap();
            assert!(view.jump_tables.is_empty());
            assert!(view.references.iter().all(|reference| {
                !matches!(
                    reference.detail,
                    Some(references::ReferenceDetail::SwitchCase { .. })
                )
            }));
        }
        let limited = snapshot.disassemble_function(0, 13).unwrap();
        assert!(limited.jump_tables.is_empty());
    }

    #[test]
    fn guarded_stack_switch_requires_the_same_dword_on_the_in_range_edge() {
        use ir::evaluate::Machine;

        let mut raw = switch_fixture(true);
        let start = 0x400;
        raw[start..start + 0x40].fill(0xcc);
        raw[start..start + 0x20].copy_from_slice(&[
            0x89, 0x4c, 0x24, 8, // mov [rsp+8], ecx
            0x83, 0x7c, 0x24, 8, 2, // cmp dword [rsp+8], 2
            0x77, 0x35, // ja default at RVA 1040
            0x48, 0x63, 0x44, 0x24, 8, // movsxd rax, dword [rsp+8]
            0x48, 0x8d, 0x15, 0xe9, 0x0f, 0, 0, // lea rdx, [RVA 2000]
            0x48, 0x63, 0x04, 0x82, // movsxd rax, [rdx+rax*4]
            0x48, 0x03, 0xc2, // add rax, rdx
            0xff, 0xe0, // jmp rax
        ]);
        for (index, offset) in [0x20, 0x28, 0x30].into_iter().enumerate() {
            raw[start + offset..start + offset + 6].copy_from_slice(&[
                0xb8,
                index as u8 + 1,
                0,
                0,
                0,
                0xc3,
            ]);
            let entry = 0x600 + index * 4;
            raw[entry..entry + 4].copy_from_slice(&(offset as i32 - 0x1000).to_le_bytes());
        }

        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        let base = snapshot.pe.image_base + 0x1000;
        let ir = snapshot.lift_ir(0, 40).unwrap();
        let [table] = ir.jump_tables.as_slice() else {
            panic!("{:?}", ir.jump_tables);
        };
        assert_eq!(table.compare_va, Some(base + 4));
        assert_eq!(table.guard_va, Some(base + 9));
        assert_eq!(table.default_va, Some(base + 0x40));
        assert_eq!(
            table.stack_state,
            Some(switches::StackSelector {
                load_va: base + 0xb,
                rsp_displacement: 8,
                capture_va: base + 0x10,
            })
        );
        assert_eq!(table.cases.len(), 3);
        for (input, expected) in [(0, 1), (1, 2), (2, 3), (3, 4), (0xffff_ffff, 4)] {
            let mut machine = Machine::default();
            machine.map_memory(0x8000, vec![0; 0x40], true).unwrap();
            machine
                .map_memory(table.table_va, raw[0x600..0x60c].to_vec(), false)
                .unwrap();
            machine.set_register(ir::Gpr::Rsp, 0x8000);
            machine.set_register(ir::Gpr::Rcx, input);
            let result = machine.run(&ir, 40).unwrap();
            assert_eq!(result.machine.register(ir::Gpr::Rax), expected);
            assert_eq!(result.switches.len(), usize::from(input < 3));
        }
        let preview = snapshot
            .decompile_c_preview(0, 40, Default::default(), Cancellation::NEVER)
            .unwrap();
        assert_eq!(
            preview.decompiled.dialect,
            Some(decompile::render::Dialect::C),
            "{}",
            preview.decompiled.source
        );
        assert!(preview.decompiled.source.contains("switch (local_home_8)"));

        for (offset, byte) in [
            (7, 0x10),   // a different stack dword
            (4, 0x80),   // cmp byte
            (9, 0x7f),   // signed guard
            (0xd, 0x64), // reload into rsp
        ] {
            let mut rejected = raw.clone();
            rejected[start + offset] = byte;
            assert!(
                AnalysisSnapshot::from_bytes(rejected)
                    .disassemble_function(0, 40)
                    .unwrap()
                    .jump_tables
                    .is_empty(),
                "accepted changed byte at offset {offset:#x}"
            );
        }
        raw[0x600..0x604].copy_from_slice(&(-0xff5_i32).to_le_bytes()); // case enters at reload
        assert!(
            AnalysisSnapshot::from_bytes(raw)
                .disassemble_function(0, 40)
                .unwrap()
                .jump_tables
                .is_empty()
        );
    }

    #[test]
    fn guarded_switch_proves_absolute_and_signed_relative_cases() {
        for relative in [false, true] {
            let raw = switch_fixture(relative);
            let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
            let view = snapshot.disassemble_function(0, 30).unwrap();
            let [table] = view.jump_tables.as_slice() else {
                panic!("{:?}", view.warnings)
            };
            assert_eq!(table.table_va, snapshot.pe.image_base + 0x2000);
            assert_eq!(table.default_va, Some(snapshot.pe.image_base + 0x1040));
            assert!(matches!(table.encoding, switches::Encoding::RelativeI32 { .. }) == relative);
            assert_eq!(view.function_entries, [snapshot.pe.image_base + 0x1000]);
            let dispatch = view
                .blocks
                .iter()
                .find(|block| block.instructions.last() == Some(&table.dispatch_va))
                .unwrap();
            assert_eq!(
                dispatch.succs,
                table
                    .cases
                    .iter()
                    .map(|case| case.target_va)
                    .collect::<Vec<_>>()
            );
            for (index, case) in table.cases.iter().enumerate() {
                assert_eq!(case.index as usize, index);
                assert_eq!(
                    case.target_va,
                    snapshot.pe.image_base + 0x1018 + (index as u64) * 8
                );
                assert_eq!(
                    raw[case.file_offset..case.file_offset + case.bytes.len()],
                    case.bytes
                );
                assert!(view.references.iter().any(|reference| reference.target == case.target_va
                    && matches!(&reference.detail, Some(references::ReferenceDetail::SwitchCase { index, entry_rva, .. }) if *index == case.index && *entry_rva == case.entry_rva)));
            }
            let function = snapshot.decompile(0, 30).unwrap();
            assert!(function.source.contains("switch (index_"));
            assert!(function.source.contains("case 2: {"), "{}", function.source);
            let flow = function.control_flow.unwrap();
            assert_eq!(flow.gotos, 0, "{}", function.source);
            assert_eq!(flow.unresolved_transfers, 0, "{}", function.source);
            assert_eq!(function.source.matches("default:").count(), 1);
            assert!(!function.source.contains("unresolved_switch_index();"));
            assert!(
                function
                    .source_locations
                    .iter()
                    .any(|location| location.address == table.dispatch_va)
            );
        }
    }

    #[test]
    fn guarded_sign_extension_proves_the_full_table_index() {
        use ir::{Gpr, evaluate::Machine};

        let mut raw = switch_fixture(false);
        let base = 0x1_4000_0000_u64;
        let code = [
            0x48, 0x8d, 0x15, 0xf9, 0x0f, 0, 0, // lea rdx, [RVA 2000]
            0x41, 0xff, 0xc0, // inc r8d
            0x48, 0x0f, 0xbe, 0xc1, // movsx rax, cl
            0x83, 0xf8, 2, // cmp eax, 2
            0x77, 0x2d, // ja default at RVA 1040
            0xff, 0x24, 0xc2, // jmp [rdx+rax*8]
        ];
        raw[0x400..0x400 + code.len()].copy_from_slice(&code);
        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        let ir = snapshot.lift_ir(0, 40).unwrap();
        let [table] = ir.jump_tables.as_slice() else {
            panic!("{:?}", ir.warnings)
        };
        assert_eq!(table.dispatch_va, base + 0x1013);
        assert_eq!(table.default_va, Some(base + 0x1040));
        assert_eq!(table.cases.len(), 3);
        let preview = snapshot.decompile(0, 40).unwrap();
        assert_eq!(preview.control_flow.unwrap().unresolved_transfers, 0);
        assert!(!preview.source.contains("unresolved_switch_index();"));
        for (input, expected) in [(0, 1), (1, 2), (2, 3), (3, 4), (0x80, 4), (0xff, 4)] {
            let mut machine = Machine::default();
            machine
                .map_memory(base + 0x2000, raw[0x600..0x618].to_vec(), false)
                .unwrap();
            machine.map_memory(0x8000, vec![0; 8], true).unwrap();
            machine.set_register(Gpr::Rsp, 0x8000);
            machine.set_register(Gpr::Rcx, 0xfedc_ba98_7654_3200 | input);
            let result = machine.run(&ir, 40).unwrap();
            assert_eq!(result.machine.register(Gpr::Rax), expected);
            assert_eq!(result.switches.len(), usize::from(input < 3));
        }

        // A recovered case loops back through the sign extension. Every
        // incoming path still has the same base from the preheader.
        let mut looping = raw.clone();
        looping[0x418..0x41c].copy_from_slice(&[0xfe, 0xc9, 0xeb, 0xee]); // dec cl; jmp 100a
        let loop_snapshot = AnalysisSnapshot::from_bytes(looping.clone());
        let loop_ir = loop_snapshot.lift_ir(0, 40).unwrap();
        assert_eq!(loop_ir.jump_tables.len(), 1, "{:?}", loop_ir.warnings);
        assert_eq!(
            loop_snapshot
                .decompile(0, 40)
                .unwrap()
                .control_flow
                .unwrap()
                .unresolved_transfers,
            0
        );

        // A partial write on the back-edge invalidates the fixed base.
        looping[0x418..0x41a].copy_from_slice(&[0xfe, 0xc2]); // inc dl
        let loop_snapshot = AnalysisSnapshot::from_bytes(looping);
        let loop_ir = loop_snapshot.lift_ir(0, 40).unwrap();
        assert!(loop_ir.jump_tables.is_empty());
        assert!(
            loop_ir
                .warnings
                .iter()
                .any(|warning| warning.contains("discarded"))
        );

        // The base can be preserved across an unrelated write only.
        let mut clobbered_base = raw.clone();
        clobbered_base[0x407..0x40a].copy_from_slice(&[0xff, 0xc2, 0x90]); // inc edx; nop
        // A copy can leave arbitrary high bits when the low dword passes.
        let mut broad_index = raw.clone();
        broad_index[0x40a..0x40e].copy_from_slice(&[0x48, 0x8b, 0xc1, 0x90]); // mov rax, rcx; nop
        // A signed guard could admit negative values.
        raw[0x411] = 0x7f; // jg default
        for rejected in [clobbered_base, broad_index, raw] {
            let snapshot = AnalysisSnapshot::from_bytes(rejected);
            assert!(snapshot.lift_ir(0, 40).unwrap().jump_tables.is_empty());
        }
    }

    #[test]
    fn shared_epilogue_reorders_only_a_single_entry_restore() {
        use crate::decompile::{Renderer, eval};
        use ir::{Gpr, evaluate::Machine};

        // Both functions have result stubs after their return. The second
        // also restores RSP on a separate path and jumps directly to the pop.
        let early = [
            0x53, 0x48, 0x83, 0xec, 0x20, 0x8b, 0xd9, 0x85, 0xdb, 0x78, 0x0e, 0x83, 0xfb, 3, 0x77,
            0x10, 0x8d, 0x04, 0x9b, 0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3, 0xb8, 0xff, 0xff, 0xff,
            0xff, 0xeb, 0xf3, 0xb8, 0xfe, 0xff, 0xff, 0xff, 0xeb, 0xec,
        ];
        let split = [
            0x53, 0x48, 0x83, 0xec, 0x20, 0x8b, 0xd9, 0x83, 0xfb, 7, 0x74, 0x20, 0x85, 0xdb, 0x78,
            0x0e, 0x83, 0xfb, 3, 0x77, 0x10, 0x8d, 0x04, 0x9b, 0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3,
            0xb8, 0xff, 0xff, 0xff, 0xff, 0xeb, 0xf3, 0xb8, 0xfe, 0xff, 0xff, 0xff, 0xeb, 0xec,
            0xb8, 0xfd, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x20, 0xeb, 0xe5,
        ];
        for (code, single_entry) in [(&early[..], true), (&split[..], false)] {
            let sample = snapshot(&[section(0x1000, code)], 0x1000);
            let ir = sample.lift_ir(0, 100).unwrap();
            let preview = sample
                .decompile_with_renderer(
                    0,
                    100,
                    Default::default(),
                    Renderer::Ast,
                    Cancellation::NEVER,
                )
                .unwrap();
            if single_entry {
                assert_eq!(preview.control_flow.unwrap().gotos, 0, "{}", preview.source);
            }
            assert_eq!(preview.source.contains("break epilogue_"), single_entry);
            let ast = preview.ast.unwrap();
            if !single_entry {
                use decompile::ast::StmtKind;

                // The later stub has already restored RSP. It must still
                // jump directly to the original pop, past the shared add.
                assert!(ast.stmts.iter().any(|statement| {
                    matches!(statement.kind, StmtKind::Goto { label, .. }
                        if ast.labels[label.0 as usize].va == Some(ir.entry_va + 0x1c))
                        && statement
                            .origins
                            .iter()
                            .any(|origin| origin.va == ir.entry_va + 0x35)
                }));
                for offset in [0x23, 0x2a] {
                    assert!(ast.stmts.iter().any(|statement| {
                        matches!(statement.kind, StmtKind::Break { label: Some(label) }
                            if ast.labels[label.0 as usize].va == Some(ir.entry_va + 0x18))
                            && statement
                                .origins
                                .iter()
                                .any(|origin| origin.va == ir.entry_va + offset)
                    }));
                }
            }
            assert_eq!(ast.metrics.unresolved_transfers, 0);
            assert!(decompile::ast::check::validate(&ast, Some(&ir)).is_empty());
            for x in [i32::MIN, -1, 0, 1, 3, 4, 7, i32::MAX] {
                let init = || {
                    let mut machine = Machine::default().with_memory_write_trace();
                    machine.map_memory(0x7000, vec![0; 0x2000], true).unwrap();
                    machine.set_register(Gpr::Rsp, 0x8008);
                    machine.set_register(Gpr::Rbx, 0xfedc_ba98_7654_3210);
                    machine.set_register(Gpr::Rcx, u64::from(x as u32));
                    machine
                };
                let lifted = init().run(&ir, 100).unwrap();
                let rendered = eval::run(&ast, init(), 200, Cancellation::NEVER).unwrap();
                let expected = match x {
                    7 if !single_entry => -3,
                    ..0 => -1,
                    0..=3 => 5 * x,
                    _ => -2,
                };
                for result in [&lifted.machine, &rendered.machine] {
                    assert_eq!(result.register(Gpr::Rax) as i32, expected);
                    assert_eq!(result.register(Gpr::Rsp), 0x8010);
                    assert_eq!(result.register(Gpr::Rbx), 0xfedc_ba98_7654_3210);
                }
                assert_eq!(lifted.branches, rendered.branches);
                assert_eq!(
                    lifted.machine.memory_writes(),
                    rendered.machine.memory_writes()
                );
            }
        }
    }

    #[test]
    fn narrow_switch_guard_requires_a_zero_extended_index_on_every_path() {
        use ir::{Gpr, RegisterPart, evaluate::Machine};

        let base = 0x1_4000_0000_u64;
        for (part, movzx, cmp, limit) in [
            (RegisterPart::Low8, 0xb6, &[0x3c, 2][..], 0xff),
            (
                RegisterPart::Low16,
                0xb7,
                &[0x66, 0x83, 0xf8, 2][..],
                0xffff,
            ),
        ] {
            let mut raw = switch_fixture(false);
            let mut code = vec![
                0x48, 0x8d, 0x15, 0xf9, 0x0f, 0, 0, // lea rdx, [RVA 2000]
                0x0f, movzx, 0xc1, // movzx eax, cl/cx
                0x41, 0xff, 0xc0, // inc r8d
            ];
            let compare = code.len();
            code.extend_from_slice(cmp);
            let guard = code.len();
            let dispatch = guard + 2;
            code.extend_from_slice(&[0x77, (0x40 - dispatch) as u8]); // ja default
            code.extend_from_slice(&[0xff, 0x24, 0xc2]); // jmp [rdx+rax*8]
            raw[0x400..0x400 + code.len()].copy_from_slice(&code);

            let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
            let ir = snapshot.lift_ir(0, 40).unwrap();
            let [table] = ir.jump_tables.as_slice() else {
                panic!("{part:?}: {:?}", ir.warnings);
            };
            assert_eq!(
                table.selector,
                ir::Register {
                    parent: Gpr::Rax,
                    part
                }
            );
            assert_eq!(table.dispatch_va, base + 0x1000 + dispatch as u64);
            assert_eq!(table.cases.len(), 3);
            let preview = snapshot.decompile(0, 40).unwrap();
            assert_eq!(preview.control_flow.unwrap().unresolved_transfers, 0);

            for (input, expected) in [(0, 1), (1, 2), (2, 3), (3, 4), (limit, 4)] {
                let mut machine = Machine::default();
                machine
                    .map_memory(base + 0x2000, raw[0x600..0x618].to_vec(), false)
                    .unwrap();
                machine.map_memory(0x8000, vec![0; 8], true).unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rax, u64::MAX);
                machine.set_register(Gpr::Rcx, !limit | input);
                let run = machine.run(&ir, 40).unwrap();
                assert_eq!(run.machine.register(Gpr::Rax), expected);
                assert_eq!(run.switches.len(), usize::from(input < 3));
            }

            let mut wide_copy = raw.clone();
            wide_copy[0x407..0x40a].copy_from_slice(&[0x89, 0xc8, 0x90]); // mov eax, ecx; nop
            let mut overwritten = raw.clone();
            overwritten[0x40a..0x40d].copy_from_slice(&[0xff, 0xc0, 0x90]); // inc eax; nop
            let mut bypass = raw.clone();
            // The first case reaches the compare with a new full value.
            bypass[0x418..0x41c].copy_from_slice(&[
                0xff,
                0xc0,
                0xeb,
                (compare as i8 - 0x1c) as u8, // inc eax; jmp compare
            ]);
            let mut signed_guard = raw.clone();
            signed_guard[0x400 + guard] = 0x7f; // jg instead of ja
            for rejected in [wide_copy, overwritten, bypass, signed_guard] {
                let snapshot = AnalysisSnapshot::from_bytes(rejected);
                assert!(
                    snapshot.lift_ir(0, 40).unwrap().jump_tables.is_empty(),
                    "{part:?}"
                );
            }
            if part == RegisterPart::Low8 {
                raw[0x408] = 0xb7; // movzx eax, cx does not constrain AH.
                let snapshot = AnalysisSnapshot::from_bytes(raw);
                assert!(snapshot.lift_ir(0, 40).unwrap().jump_tables.is_empty());
            }
        }
    }

    #[test]
    fn cdqe_switch_index_needs_an_unsigned_guard() {
        for (guard, table_expected) in [(0x77_u8, true), (0x7f, false)] {
            let mut raw = switch_fixture(false);
            // cmp eax, 2; ja/jg default; cdqe. The rest of the fixture is unchanged.
            let code = 0x400;
            raw[code..code + 7].copy_from_slice(&[0x83, 0xf8, 2, guard, 0x3b, 0x48, 0x98]);
            let snapshot = AnalysisSnapshot::from_bytes(raw);
            let view = snapshot.disassemble_function(0, 30).unwrap();
            assert_eq!(
                view.jump_tables.len(),
                usize::from(table_expected),
                "{guard:#x}: {:?}",
                view.warnings
            );
            if let [table] = view.jump_tables.as_slice() {
                assert_eq!(table.cases.len(), 3);
                assert_eq!(table.default_va, Some(snapshot.pe.image_base + 0x1040));
            }
            // A jump table still has no C projection.
            let preview = snapshot
                .decompile_c_preview(0, 30, Default::default(), Cancellation::NEVER)
                .unwrap();
            assert_ne!(
                preview.decompiled.dialect,
                Some(decompile::render::Dialect::C),
                "{}",
                preview.decompiled.source
            );
        }
    }

    #[test]
    fn terminal_switch_groups_aliases_and_shares_the_default_continuation() {
        let base = 0x1_4000_0000_u64;
        let mut aliases = switch_fixture(false);
        aliases[0x608..0x610].copy_from_slice(&(base + 0x1018).to_le_bytes());
        let code = AnalysisSnapshot::from_bytes(aliases)
            .decompile(0, 30)
            .unwrap();
        assert!(
            code.source.contains("case 0:\n        case 1: {"),
            "{}",
            code.source
        );
        assert_eq!(code.control_flow.unwrap().gotos, 0);
        assert_eq!(code.source.matches("eax = 0x1;").count(), 1);

        let mut shared_default = switch_fixture(false);
        shared_default[0x608..0x610].copy_from_slice(&(base + 0x1040).to_le_bytes());
        let code = AnalysisSnapshot::from_bytes(shared_default)
            .decompile(0, 30)
            .unwrap();
        assert!(
            code.source.contains("case 1: {\n            break;"),
            "{}",
            code.source
        );
        assert!(code.source.contains("default:\n            break;"));
        assert_eq!(code.source.matches("eax = 0x4;").count(), 1);
        assert_eq!(code.control_flow.unwrap().gotos, 0);
    }

    #[test]
    fn unsigned_bounds_can_branch_to_dispatch_and_fall_through_to_default() {
        use ir::{Gpr, evaluate::Machine};

        for (jump, upper) in [(0x76, 2), (0x72, 3)] {
            // jbe 2 or jb 3
            let mut raw = switch_fixture(false);
            raw[0x402..0x405].copy_from_slice(&[upper, jump, 0x4b]);
            raw[0x405..0x40b].copy_from_slice(&[0xb8, 4, 0, 0, 0, 0xc3]);
            raw[0x450..0x45c].copy_from_slice(&[
                0x8b, 0xc1, // mov eax, ecx
                0x48, 0x8d, 0x15, 0xa7, 0x0f, 0, 0, // lea rdx, [RVA 2000]
                0xff, 0x24, 0xc2, // jmp [rdx+rax*8]
            ]);
            let entries = raw[0x600..0x618].to_vec();
            let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
            let function = snapshot.lift_ir(0x1000, 30).unwrap();
            let [table] = function.jump_tables.as_slice() else {
                panic!("{:?}", function.warnings)
            };
            assert_eq!(table.default_va, Some(0x1_4000_1005));
            assert_eq!(table.cases.len(), 3);
            assert_eq!(table.dispatch_va, 0x1_4000_1059);
            for selector in [0, 1, 2, 3, u32::MAX] {
                let mut model = Machine::default();
                model
                    .map_memory(0x1000, 0x2000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                model
                    .map_memory(table.table_va, entries.clone(), false)
                    .unwrap();
                model.set_register(Gpr::Rsp, 0x1000);
                model.set_register(Gpr::Rcx, u64::from(selector));
                let result = model.run(&function, 30).unwrap();
                assert_eq!(
                    result.machine.register(Gpr::Rax),
                    u64::from(selector.min(3) + 1)
                );
                assert_eq!(result.branches[0].taken, selector < 3);
                assert_eq!(result.switches.len(), usize::from(selector < 3));
            }

            // The default path supplies a second entry that bypasses the guard.
            raw[0x405..0x407].copy_from_slice(&[0xeb, 0x49]);
            let conflicted = AnalysisSnapshot::from_bytes(raw);
            assert!(
                conflicted
                    .lift_ir(0x1000, 30)
                    .unwrap()
                    .jump_tables
                    .is_empty()
            );
        }
    }

    #[test]
    fn switch_evidence_respects_budgets_and_rejects_invalid_tables() {
        let raw = switch_fixture(false);
        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        let limited = snapshot.disassemble_function(0, 8).unwrap();
        assert_eq!(limited.instructions.len(), 8);
        assert!(!limited.diagnostics.complete);
        assert_eq!(limited.jump_tables[0].cases.len(), 3);
        assert!(
            snapshot
                .decompile(0, 8)
                .unwrap()
                .source
                .contains("unresolved_target(0x140001028)")
        );

        let mut writable = raw.clone();
        let second_section_flags = 0x98 + 240 + 40 + 36;
        writable[second_section_flags..second_section_flags + 4]
            .copy_from_slice(&0xc000_0040u32.to_le_bytes());
        let mut damaged = raw.clone();
        damaged[0x608..0x610].copy_from_slice(&0x1_4000_2000_u64.to_le_bytes()); // non-executable RVA
        let mut unchecked_index = raw.clone();
        unchecked_index[0x405..0x407].fill(0x90); // skips required zero extension
        for rejected in [writable, damaged, unchecked_index] {
            let snapshot = AnalysisSnapshot::from_bytes(rejected);
            let view = snapshot.disassemble_function(0, 30).unwrap();
            assert!(view.jump_tables.is_empty());
            assert!(
                snapshot
                    .decompile(0, 30)
                    .unwrap()
                    .source
                    .contains("unresolved_jump(")
            );
        }

        let mut reentry = raw;
        reentry[0x418..0x41a].copy_from_slice(&[0xeb, 0xf4]); // case reenters dispatch RVA 100e
        let view = AnalysisSnapshot::from_bytes(reentry)
            .disassemble_function(0, 30)
            .unwrap();
        assert!(view.jump_tables.is_empty());
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.contains("discarded"))
        );
        assert!(
            !view
                .instructions
                .iter()
                .any(|instruction| instruction.address == 0x1_4000_1018)
        );
    }

    #[test]
    fn shared_table_rechecks_the_guard_exposed_by_a_case() {
        use ir::{Gpr, evaluate::Machine};

        let base = 0x1_4000_0000_u64;
        let mut raw = switch_fixture(false);
        raw[0x418..0x41f].copy_from_slice(&[
            0xb9, 1, 0, 0, 0, // case 0 changes the selector to 1
            0xeb, 0x11, // jmp to the alternate guard at RVA 1030
        ]);
        raw[0x430..0x43d].copy_from_slice(&[
            0x83, 0xf9, 2, // cmp ecx, 2
            0x77, 0x0b, // ja to its default at RVA 1040
            0x41, 0xbb, 0x37, 0, 0, 0, // mov r11d, 55
            0xeb, 0xc8, // jmp to the shared setup at RVA 1005
        ]);
        let entries = raw[0x600..0x618].to_vec();
        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        let function = snapshot.lift_ir(0, 64).unwrap();
        let [table] = function.jump_tables.as_slice() else {
            panic!("{:?}", function.warnings)
        };
        assert_eq!(table.setup_capture_va, Some(base + 0x1005));
        assert_eq!(table.compare_va, Some(base + 0x1000));
        let view = snapshot
            .decompile_with_renderer(
                0,
                64,
                Default::default(),
                decompile::Renderer::Ast,
                Cancellation::NEVER,
            )
            .unwrap();
        assert_eq!(view.control_flow.unwrap().unresolved_transfers, 0);
        let ast = view
            .ast
            .expect("explicit AST request for the switch fixture");

        for (selector, expected, cases, effect) in [
            (0, 2, &[0, 1][..], 55),
            (1, 2, &[1][..], 0),
            (2, 3, &[2][..], 0),
            (3, 4, &[][..], 0),
            (u32::MAX, 4, &[][..], 0),
        ] {
            let initial_state = || {
                let mut machine = Machine::default();
                if selector < 3 {
                    machine
                        .map_memory(table.table_va, entries.clone(), false)
                        .unwrap();
                }
                machine.map_memory(0x8000, vec![0; 8], false).unwrap();
                machine.set_register(Gpr::Rsp, 0x8000);
                machine.set_register(Gpr::Rcx, 0xffff_ffff_0000_0000 | u64::from(selector));
                machine
            };
            let ir = initial_state().run(&function, 64).unwrap();
            let ast =
                decompile::eval::run(&ast, initial_state(), 256, Cancellation::NEVER).unwrap();
            assert_eq!(ir.machine.register(Gpr::Rax), expected);
            assert_eq!(ast.machine.register(Gpr::Rax), expected);
            assert_eq!(ast.machine.register(Gpr::R11), effect);
            assert_eq!(ast.switches, ir.switches);
            assert_eq!(
                ast.switches
                    .iter()
                    .map(|s| s.case_index)
                    .collect::<Vec<_>>(),
                cases
            );
        }

        for (at, change) in [
            (0x432, &[3][..]),                      // wider bound
            (0x433, &[0x7f][..]),                   // signed condition
            (0x431, &[0xfa][..]),                   // compares EDX instead
            (0x435, &[0xb9, 3, 0, 0, 0, 0x90][..]), // clobbers the selector
            (0x41e, &[0x14][..]),                   // bypasses the alternate compare
            (0x43c, &[0xca][..]),                   // lands inside the setup
        ] {
            let mut changed = raw.clone();
            changed[at..at + change.len()].copy_from_slice(change);
            assert!(
                AnalysisSnapshot::from_bytes(changed)
                    .lift_ir(0, 64)
                    .unwrap()
                    .jump_tables
                    .is_empty(),
                "{at:#x}"
            );
        }
    }

    #[test]
    fn switch_guard_entering_a_chained_range_still_needs_a_unique_entry() {
        let mut raw = switch_fixture(false);
        let directory = 0x120;
        raw[directory..directory + 4].copy_from_slice(&0x2040u32.to_le_bytes());
        raw[directory + 4..directory + 8].copy_from_slice(&24u32.to_le_bytes());
        for (word, value) in [0x1000u32, 0x1005, 0x2058, 0x1005, 0x1050, 0x205c]
            .into_iter()
            .enumerate()
        {
            let at = 0x640 + word * 4;
            raw[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        raw[0x658..0x66c].fill(0);
        raw[0x658] = 1;
        raw[0x65c] = 0x21;
        raw.copy_within(0x640..0x64c, 0x660);

        let view = |raw| {
            AnalysisSnapshot::from_bytes(raw)
                .disassemble_function(0x1000, 40)
                .unwrap()
        };
        assert_eq!(view(raw.clone()).jump_tables.len(), 1);

        let mut separate = raw.clone();
        separate[0x65c] = 1;
        assert!(view(separate).jump_tables.is_empty());

        let mut invalid_chain = raw.clone();
        invalid_chain[0x664] = 4; // The recorded parent ends at RVA 0x1005.
        assert!(view(invalid_chain).jump_tables.is_empty());

        let mut image_entry = raw.clone();
        image_entry[0xa8..0xac].copy_from_slice(&0x1005u32.to_le_bytes());
        assert!(view(image_entry).jump_tables.is_empty());

        // The guard's default reaches a direct call to the setup.
        raw[0x440..0x446].copy_from_slice(&[0xe8, 0xc0, 0xff, 0xff, 0xff, 0xc3]);
        assert!(view(raw).jump_tables.is_empty());
    }

    #[test]
    fn remapped_switches_prove_both_tables_and_detect_same_target_mutations() {
        use ir::{
            Gpr,
            evaluate::{EvalError, Machine},
        };

        let base = 0x1_4000_0000_u64;
        for (width, reversed_sib) in [(1, false), (1, true), (2, false)] {
            let mut raw = switch_fixture(false);
            let (opcode, sib) = match (width, reversed_sib) {
                (1, false) => (0xb6, 0x02), // byte [rdx + rax + 0x30]
                (1, true) => (0xb6, 0x10),  // byte [rax + rdx + 0x30]
                _ => (0xb7, 0x42),          // word [rdx + rax*2 + 0x30]
            };
            raw[0x402] = 3;
            raw[0x40e..0x416].copy_from_slice(&[
                0x0f, opcode, 0x44, sib, 0x30, // movzx eax, [rdx+rax * width+0x30]
                0xff, 0x24, 0xc2, // jmp [rdx+rax*8]
            ]);
            raw[0x608..0x610].copy_from_slice(&(base + 0x1018).to_le_bytes());
            for (index, slot) in [2_u16, 0, 1, 2].into_iter().enumerate() {
                let offset = 0x630 + index * width;
                raw[offset..offset + width].copy_from_slice(&slot.to_le_bytes()[..width]);
            }
            let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
            let view = snapshot.disassemble_function(0, 40).unwrap();
            let [table] = view.jump_tables.as_slice() else {
                panic!("{:?}", view.warnings)
            };
            assert_eq!(table.cases.len(), 4);
            assert_eq!(table.cases[1].target_va, table.cases[2].target_va);
            assert_ne!(table.cases[1].entry_rva, table.cases[2].entry_rva);
            for case in &table.cases {
                let selector = case.remap.as_ref().unwrap();
                assert_eq!(selector.entry_rva, 0x2030 + case.index * width as u32);
                assert_eq!(
                    raw[selector.file_offset..selector.file_offset + width],
                    selector.bytes
                );
                assert_eq!(case.entry_rva, 0x2000 + selector.slot * 8);
                assert!(view.references.iter().any(|reference| matches!(&reference.detail,
                    Some(references::ReferenceDetail::SwitchCase { index, remap: Some(evidence), .. })
                    if *index == case.index && evidence == selector)));
            }
            assert_eq!(
                view.blocks
                    .iter()
                    .find(|block| block.instructions.last() == Some(&table.dispatch_va))
                    .unwrap()
                    .succs,
                [base + 0x1018, base + 0x1028]
            );
            let function = snapshot.lift_ir(0, 40).unwrap();
            let execute = |tables: Vec<u8>| {
                let mut model = Machine::default();
                model.map_memory(base + 0x2000, tables, false).unwrap();
                model
                    .map_memory(0x1000, 0x2000u64.to_le_bytes().to_vec(), false)
                    .unwrap();
                model.set_register(Gpr::Rcx, 0xffff_ffff_0000_0001);
                model.set_register(Gpr::Rsp, 0x1000);
                model.run(&function, 40)
            };
            let mut tables = raw[0x600..0x800].to_vec();
            assert_eq!(
                execute(tables.clone()).unwrap().switches[0].remapped_slot,
                Some(0)
            );
            tables[0x30 + width] = 1;
            assert!(matches!(
                execute(tables),
                Err(EvalError::UnverifiedSwitchRemap {
                    expected: 0,
                    actual: 1,
                    ..
                })
            ));

            let mut outside = raw.clone();
            outside[0x630] = 255;
            if width == 2 {
                outside[0x631] = 2; // 767 is outside the per-table limit.
            }
            let mut nonoverlapping = raw.clone();
            nonoverlapping[0x618..0x620].copy_from_slice(&(base + 0x1028).to_le_bytes());
            for (index, slot) in [0_u16, 3, 0, 3].into_iter().enumerate() {
                let offset = 0x630 + index * width;
                nonoverlapping[offset..offset + width]
                    .copy_from_slice(&slot.to_le_bytes()[..width]);
            }
            assert_eq!(
                AnalysisSnapshot::from_bytes(nonoverlapping.clone())
                    .lift_ir(0, 40)
                    .unwrap()
                    .jump_tables
                    .len(),
                1
            );
            let mut overlapping = nonoverlapping;
            // Put the selector data in unused target slot 2, while leaving
            // the reached slots (0 and 3) and their code targets intact.
            overlapping.copy_within(0x630..0x630 + 4 * width, 0x610);
            overlapping[0x412] = 0x10;
            let mut signed = raw.clone();
            signed[0x40f] += 8; // movsx instead of movzx cannot prove a zero-extended index.
            for invalid in [outside, overlapping, signed] {
                assert!(
                    AnalysisSnapshot::from_bytes(invalid)
                        .lift_ir(0, 40)
                        .unwrap()
                        .jump_tables
                        .is_empty()
                );
            }
        }
    }

    fn linked_switch_fixture(depth: usize) -> Vec<u8> {
        let base = 0x1_4000_0000_u64;
        let mut code = [0xcc; 0x200];
        let mut tables = vec![0_u8; depth * 16];
        let default = 0x1e0;
        let leaf = 0x1f0;
        for index in 0..depth {
            let offset = index * 0x20;
            code[offset..offset + 5].copy_from_slice(&[0x83, 0xf9, 1, 0x0f, 0x87]);
            code[offset + 5..offset + 9]
                .copy_from_slice(&(default as i32 - (offset as i32 + 9)).to_le_bytes());
            code[offset + 9..offset + 14].copy_from_slice(&[0x8b, 0xc1, 0x48, 0x8d, 0x15]);
            code[offset + 14..offset + 18].copy_from_slice(
                &(0x1000 + (index * 16) as i32 - (offset as i32 + 18)).to_le_bytes(),
            );
            code[offset + 18..offset + 21].copy_from_slice(&[0xff, 0x24, 0xc2]);
            let next = if index + 1 < depth {
                offset + 0x20
            } else {
                leaf
            };
            for (case, destination) in [next, leaf].into_iter().enumerate() {
                let slot = index * 16 + case * 8;
                tables[slot..slot + 8]
                    .copy_from_slice(&(base + 0x1000 + destination as u64).to_le_bytes());
            }
        }
        code[default] = 0xc3;
        code[leaf] = 0xc3;
        fixture(
            0x8664,
            base,
            0x1000,
            &[
                section(0x1000, &code),
                FixtureSection {
                    rva: 0x2000,
                    virtual_size: 0x200,
                    code: &tables,
                    executable: false,
                },
            ],
        )
    }

    #[test]
    fn recovers_switches_reached_through_other_cases_with_shared_limits() {
        let snapshot = AnalysisSnapshot::from_bytes(linked_switch_fixture(2));
        let view = snapshot.disassemble_function(0, 50).unwrap();
        let [outer, inner] = view.jump_tables.as_slice() else {
            panic!("{:?}", view.warnings)
        };
        assert_eq!(Some(outer.cases[0].target_va), inner.compare_va);
        assert_eq!(inner.cases[0].target_va, inner.cases[1].target_va);
        assert_eq!(view.function_entries, [outer.compare_va.unwrap()]);
        assert!(view.diagnostics.complete);
        for table in [outer, inner] {
            let block = view
                .blocks
                .iter()
                .find(|block| block.instructions.last() == Some(&table.dispatch_va))
                .unwrap();
            assert!(
                table
                    .cases
                    .iter()
                    .all(|case| block.succs.contains(&case.target_va))
            );
        }
        let function = snapshot.decompile(0, 50).unwrap();
        assert_eq!(function.source.matches("switch (index_").count(), 2);
        let limited = snapshot.disassemble_function(0, 8).unwrap();
        assert_eq!(limited.jump_tables.as_slice(), std::slice::from_ref(outer));
        assert_eq!(limited.instructions.len(), 8);
        assert!(!limited.diagnostics.complete);

        let chain = AnalysisSnapshot::from_bytes(linked_switch_fixture(9));
        let limited = chain.disassemble_function(0, 100).unwrap();
        assert_eq!(limited.jump_tables.len(), 8);
        assert!(
            limited
                .warnings
                .iter()
                .any(|warning| warning.contains("8-round limit"))
        );
        assert!(
            chain
                .decompile(0, 100)
                .unwrap()
                .source
                .contains("unresolved_jump(")
        );
    }

    #[test]
    fn nested_case_conflict_rolls_back_earlier_table_and_its_seeds() {
        let mut raw = linked_switch_fixture(2);
        // The inner case opens a path into the outer guard without its compare.
        raw[0x610..0x618].copy_from_slice(&0x1_4000_1050_u64.to_le_bytes());
        raw[0x450..0x455].copy_from_slice(&[0xe9, 0xae, 0xff, 0xff, 0xff]);
        let snapshot = AnalysisSnapshot::from_bytes(raw);
        let view = snapshot.disassemble_function(0, 50).unwrap();
        assert!(view.jump_tables.is_empty());
        assert_eq!(view.instructions.len(), 6);
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.contains("discarded"))
        );
    }

    #[test]
    fn nested_switch_inherits_table_base_only_on_admitted_single_entry_path() {
        use pe::function_catalog::{FunctionCandidate, FunctionSource};

        let mut raw = linked_switch_fixture(2);
        // Both outer cases reach the same inner compare. The inner dispatch
        // uses the original table base plus 16, with no local definition.
        raw[0x608..0x610].copy_from_slice(&0x1_4000_1020_u64.to_le_bytes());
        raw[0x42b..0x432].copy_from_slice(&[0x0f, 0x1f, 0x80, 0, 0, 0, 0]);
        raw[0x432..0x436].copy_from_slice(&[0xff, 0x64, 0xc2, 0x10]);
        let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
        assert_eq!(
            snapshot
                .disassemble_function(0, 50)
                .unwrap()
                .jump_tables
                .len(),
            2
        );

        let mut alternate_entry = snapshot;
        alternate_entry
            .function_catalog
            .candidates
            .push(FunctionCandidate {
                rva: 0x1020,
                sources: vec![FunctionSource::Export],
            });
        assert_eq!(
            alternate_entry
                .disassemble_function(0, 50)
                .unwrap()
                .jump_tables
                .len(),
            1
        );

        // The outer default can reach the inner compare without setting RDX.
        raw[0x5e0..0x5e5].copy_from_slice(&[0xe9, 0x3b, 0xfe, 0xff, 0xff]);
        let alternate_path = AnalysisSnapshot::from_bytes(raw);
        assert_eq!(
            alternate_path
                .disassemble_function(0, 50)
                .unwrap()
                .jump_tables
                .len(),
            1
        );
        assert!(
            alternate_path
                .decompile(0, 50)
                .unwrap()
                .source
                .contains("unresolved_jump(")
        );
    }

    #[test]
    fn frame_analysis_checks_saved_registers_and_uses_entry_relative_slots() {
        use ir::frame::{AccessKind, StackRegion, UnwindReport};
        use ir::{Gpr, Width};

        let code = [
            0x55, // push rbp
            0x48, 0x83, 0xec, 0x30, // sub rsp, 48
            0x48, 0x8d, 0x6c, 0x24, 0x20, // lea rbp, [rsp+32]
            0x48, 0x89, 0x5d, 0xf0, // mov [rbp-16], rbx
            0x89, 0x4d, 0xf8, // mov [rbp-8], ecx
            0x89, 0x4d, 0x20, // mov [rbp+32], ecx
            0x8b, 0x45, 0xf8, // mov eax, [rbp-8]
            0x03, 0x45, 0x40, // add eax, [rbp+64]
            0x48, 0x8b, 0x5d, 0xf0, // mov rbx, [rbp-16]
            0x48, 0x83, 0xc4, 0x30, // add rsp, 48
            0x5d, // pop rbp
            0xc3, // ret
        ];
        let image_base = 0x1_4000_0000;
        let mut data = [0; 0x200];
        for (offset, rva) in [
            (0, 0x1000_u32),
            (4, 0x1000 + code.len() as u32),
            (8, 0x3040),
        ] {
            data[offset..offset + 4].copy_from_slice(&rva.to_le_bytes());
        }
        data[0x40..0x50].copy_from_slice(&[
            1, 14, 5, 0x25, // v1, prologue length, slots, rbp+32
            14, 0x34, 2, 0, // save rbx, fixed RSP+16
            10, 0x03, // set frame register
            5, 0x52, // allocate 48
            1, 0x50, // push rbp
            0, 0, // alignment slot
        ]);
        let mut raw = fixture(
            0x8664,
            image_base,
            0x1000,
            &[
                section(0x1000, &code),
                FixtureSection {
                    rva: 0x3000,
                    virtual_size: 0x200,
                    code: &data,
                    executable: false,
                },
            ],
        );
        let directory = 0x98 + 112 + 3 * 8;
        raw[directory..directory + 4].copy_from_slice(&0x3000_u32.to_le_bytes());
        raw[directory + 4..directory + 8].copy_from_slice(&12_u32.to_le_bytes());
        let frame = AnalysisSnapshot::from_bytes(raw.clone())
            .analyze_ir(0, 50)
            .unwrap()
            .frame;
        assert!(!frame.partial);
        let UnwindReport::Matched { info } = &frame.unwind else {
            panic!("{:?}", frame.unwind)
        };
        assert_eq!(info.frame.unwrap().offset_from_rsp, 32);
        assert_eq!(info.actions.len(), 4);
        assert_eq!(
            frame
                .arguments
                .iter()
                .map(|arg| arg.register)
                .collect::<Vec<_>>(),
            [Gpr::Rcx]
        );

        for (offset, width, region) in [
            (
                -40,
                Width::W64,
                StackRegion::SavedRegister { register: Gpr::Rbx },
            ),
            (-32, Width::W32, StackRegion::Local),
            (
                -8,
                Width::W64,
                StackRegion::SavedRegister { register: Gpr::Rbp },
            ),
            (0, Width::W64, StackRegion::ReturnAddress),
            (8, Width::W32, StackRegion::RegisterHome { position: 1 }),
            (
                40,
                Width::W32,
                StackRegion::IncomingArgument { position: 5 },
            ),
        ] {
            let slot = frame
                .stack_slots
                .iter()
                .find(|slot| slot.entry_offset == offset && slot.width == Some(width))
                .unwrap();
            assert_eq!(slot.region, region);
            assert!(
                slot.accesses
                    .iter()
                    .all(|access| access.source.va >= image_base + 0x1000)
            );
            if offset == 40 {
                assert_eq!(slot.accesses[0].kind, AccessKind::Read);
            }
        }

        let incomplete = AnalysisSnapshot::from_bytes(raw.clone())
            .analyze_ir(0, 2)
            .unwrap()
            .frame;
        assert!(incomplete.partial);
        assert!(matches!(incomplete.unwind, UnwindReport::Incomplete { .. }));

        let xdata = 0x600 + 0x40;
        raw[xdata + 11] = 0x42; // falsely claim a 40-byte allocation
        let conflicting = AnalysisSnapshot::from_bytes(raw.clone());
        let bad = conflicting.analyze_ir(0, 50).unwrap().frame;
        assert!(matches!(bad.unwind, UnwindReport::Conflict { .. }));
        assert!(
            conflicting
                .decompile(0, 50)
                .unwrap()
                .warnings
                .iter()
                .any(|warning| warning.contains("disagree"))
        );
        assert!(
            bad.stack_slots
                .iter()
                .all(|slot| !matches!(slot.region, StackRegion::SavedRegister { .. }))
        );

        raw[0x608..0x60c].copy_from_slice(&0x31fc_u32.to_le_bytes());
        raw[0x7fc..0x800].copy_from_slice(&[1, 14, 5, 0x25]);
        // Adjacent overlay bytes cannot extend the section's unwind mapping.
        raw.extend_from_slice(&data[0x44..0x50]);
        let bad = AnalysisSnapshot::from_bytes(raw)
            .analyze_ir(0, 50)
            .unwrap()
            .frame;
        assert!(
            matches!(bad.unwind, UnwindReport::Unavailable { reason } if reason.contains("truncated"))
        );
    }

    #[test]
    fn compound_evidence_keeps_gaps_and_conflicts_and_maps_only_unambiguous_fields() {
        use ir::frame::RegionEvidence;

        let code = [
            0x48, 0x8b, 0xc1, // mov rax, rcx
            0x48, 0x8d, 0x50, 0x08, // lea rdx, [rax+8]
            0x44, 0x8b, 0x02, // mov r8d, [rdx] (bytes 8..12)
            0x44, 0x0f, 0xb7, 0x49, 0x0a, // movzx r9d, word [rcx+0xa] (overlaps)
            0x0f, 0xb7, 0x01, // movzx eax, word [rcx]
            0x4c, 0x8b, 0x51, 0x10, // mov r10, [rcx+0x10]
            0xc3,
        ];
        let snapshot = snapshot(&[section(0x1000, &code)], 0x1000);
        let analysis = snapshot.analyze_ir(0, 30).unwrap();
        let [argument] = analysis.frame.argument_layouts.as_slice() else {
            panic!("expected a layout")
        };
        assert_eq!((argument.position, argument.minimum_size), (1, 24));
        assert_eq!(
            argument
                .regions
                .iter()
                .map(|region| (region.offset, region.size))
                .collect::<Vec<_>>(),
            [(0, 2), (2, 6), (8, 4), (12, 4), (16, 8)]
        );
        assert!(matches!(
            argument.regions[1].evidence,
            RegionEvidence::Unobserved
        ));
        assert!(matches!(
            argument.regions[3].evidence,
            RegionEvidence::Unobserved
        ));
        let RegionEvidence::Overlap { accesses } = &argument.regions[2].evidence else {
            panic!("expected conflicting access ranges")
        };
        assert_eq!(
            accesses
                .iter()
                .map(|access| (access.source.rva, access.offset))
                .collect::<Vec<_>>(),
            [(Some(0x1007), 8), (Some(0x100a), 10)]
        );
        let rendered = snapshot.decompile(0, 30).unwrap();
        let source_at = |rva: u64| {
            let line = rendered
                .source_locations
                .iter()
                .find(|entry| entry.address == snapshot.pe.image_base + rva)
                .unwrap()
                .line;
            rendered.source.lines().nth(line - 1).unwrap()
        };
        assert!(rendered.source.contains("uint8_t overlap_08[4];"));
        assert!(source_at(0x1007).contains("mem32(rdx)"));
        assert!(source_at(0x100a).contains("mem16(rcx + 0xa)"));
        assert!(source_at(0x100f).contains("arg1_view->field_00"));
        assert!(source_at(0x1012).contains("arg1_view->field_10"));
        assert!(
            snapshot
                .analyze_ir(0, 4)
                .unwrap()
                .frame
                .argument_layouts
                .is_empty()
        );
    }

    #[test]
    fn compound_type_evidence_rejects_changed_pointer_origins_and_overwritten_spills() {
        let divergent = [
            0x85, 0xd2, // test edx,edx
            0x74, 0x05, // jz alternate
            0x48, 0x8b, 0xc1, // mov rax,rcx
            0xeb, 0x04, // jmp join
            0x48, 0x8d, 0x41, 0x08, // alternate: lea rax,[rcx+8]
            0x8b, 0x50, 0x20, // join: mov edx,[rax+0x20] (origin disagrees)
            0x44, 0x8b, 0x01, // mov r8d,[rcx]
            0x8b, 0x41, 0x08, // mov eax,[rcx+8]
            0xc3,
        ];
        let spill = [
            0x48, 0x89, 0x4c, 0x24, 0x08, // mov [rsp+8],rcx
            0x4c, 0x8b, 0x54, 0x24, 0x08, // mov r10,[rsp+8]
            0x45, 0x8b, 0x1a, // mov r11d,[r10]
            0x89, 0x44, 0x24, 0x0c, // mov [rsp+0xc],eax (overwrites half the spill)
            0x48, 0x8b, 0x44, 0x24, 0x08, // mov rax,[rsp+8]
            0x8b, 0x50, 0x20, // mov edx,[rax+0x20] (spilled origin lost)
            0x8b, 0x41, 0x08, // mov eax,[rcx+8]
            0xc3,
        ];
        for code in [divergent.as_slice(), spill.as_slice()] {
            let snapshot = snapshot(&[section(0x1000, code)], 0x1000);
            let frame = snapshot.analyze_ir(0, 40).unwrap().frame;
            assert_eq!(frame.argument_layouts.len(), 1);
            assert_eq!(frame.argument_layouts[0].minimum_size, 12);
            let rendered = snapshot.decompile(0, 40).unwrap();
            assert!(
                rendered.source.contains("mem32(rax + 0x20)"),
                "{}",
                rendered.source
            );
            assert!(rendered.source.contains("arg1_view->field_00"));
            assert!(rendered.source.contains("arg1_view->field_08"));
        }
    }

    #[test]
    fn indexed_accesses_preserve_the_indexing_instruction_after_the_index_is_overwritten() {
        use ir::{Gpr, Width};

        let code = [
            0x0f, 0xb7, 0x44, 0x51, 0x08, // movzx eax, word [rcx+rdx*2+8]
            0x48, 0x8d, 0x44, 0x51, 0x08, // lea rax, [rcx+rdx*2+8]
            0x31, 0xd2, // xor edx, edx (the original index no longer lives here)
            0x0f, 0xb7, 0x00, // movzx eax, word [rax]
            0xc3,
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 30).unwrap().frame;
        let [indexed] = frame.indexed_arguments.as_slice() else {
            panic!("expected one indexed group")
        };
        assert_eq!(
            (
                indexed.position,
                indexed.offset,
                indexed.stride,
                indexed.element_width
            ),
            (1, 8, 2, Some(Width::W16))
        );
        let [direct, computed] = indexed.accesses.as_slice() else {
            panic!("expected two indexed accesses")
        };
        assert_eq!(direct.access.source, direct.index.source);
        assert_eq!(computed.access.source.rva, Some(0x100c));
        assert_eq!(computed.index.source.rva, Some(0x1005));
        assert_eq!(computed.index.register, Gpr::Rdx);
        assert!(frame.argument_layouts.is_empty());
        let rendered = image.decompile(0, 30).unwrap();
        assert!(rendered.source.contains("((uint16_t *)(rcx + 0x8))[rdx]"));
        assert!(rendered.source.contains("*(uint16_t *)(rax)"));
        assert!(
            image
                .analyze_ir(0, 4)
                .unwrap()
                .frame
                .indexed_arguments
                .is_empty()
        );
    }

    #[test]
    fn incompatible_index_widths_strides_and_exact_fields_remain_raw_operands() {
        let word = [0x0f, 0xb7, 0x44, 0x51, 0x08]; // movzx eax, word [rcx+rdx*2+8]
        let conflicts = [
            &[0x8b, 0x44, 0x51, 0x08][..], // mov eax, [rcx+rdx*2+8]: different width
            &[0x8b, 0x44, 0x91, 0x08][..], // mov eax, [rcx+rdx*4+8]: different stride
            &[0x0f, 0xb6, 0x41, 0x09][..], // movzx eax, byte [rcx+9]: overlaps first element
        ];
        for conflict in conflicts {
            let code = [word.as_slice(), conflict, &[0xc3]].concat();
            let image = snapshot(&[section(0x1000, &code)], 0x1000);
            let frame = image.analyze_ir(0, 30).unwrap().frame;
            assert!(!frame.indexed_arguments.is_empty());
            assert!(
                frame
                    .indexed_arguments
                    .iter()
                    .all(|group| group.element_width.is_none())
            );
            let rendered = image.decompile(0, 30).unwrap();
            assert!(
                rendered.source.contains("mem16(rcx + rdx*2 + 0x8)"),
                "{}",
                rendered.source
            );
        }
    }

    #[test]
    fn reloading_a_pointer_after_replacement_keeps_distinct_field_evidence() {
        let code = [
            0x48, 0x8b, 0x41, 0x08, // mov rax,[rcx+8]
            0x48, 0x89, 0x51, 0x08, // mov [rcx+8],rdx
            0x4c, 0x8b, 0x51, 0x08, // mov r10,[rcx+8]
            0x48, 0x83, 0xc0, 0x04, // add rax,4 (bias the old pointer)
            0x8b, 0x00, // mov eax,[rax]
            0x41, 0x8b, 0x52, 0x10, // mov edx,[r10+0x10]
            0xc3,
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 40).unwrap().frame;
        let [old, replacement] = frame.pointer_layouts.as_slice() else {
            panic!("expected distinct pointer snapshots")
        };
        assert_eq!(
            (old.path[0].offset, old.path[0].source.rva, old.minimum_size),
            (8, Some(0x1000), 8)
        );
        assert_eq!(
            (
                replacement.path[0].offset,
                replacement.path[0].source.rva,
                replacement.minimum_size
            ),
            (8, Some(0x1008), 20)
        );
        let rendered = image.decompile(0, 40).unwrap();
        assert!(
            rendered
                .source
                .contains("((struct ptr_140001000_layout *)(rax - 0x4))->field_04")
        );
        assert!(
            rendered
                .source
                .contains("((struct ptr_140001008_layout *)(r10))->field_10")
        );
    }

    #[test]
    fn pointed_layouts_stop_at_disagreeing_loads_and_the_depth_limit() {
        let joined = [
            0x85, 0xd2, // test edx,edx
            0x74, 0x06, 0x48, 0x8b, 0x41, 0x08, // mov rax,[rcx+8]
            0xeb, 0x04, 0x48, 0x8b, 0x41,
            0x08, // same field loaded at a different instruction
            0x8b, 0x00, // merged mov eax,[rax]
            0xc3,
        ];
        let merged = snapshot(&[section(0x1000, &joined)], 0x1000);
        assert!(
            merged
                .analyze_ir(0, 40)
                .unwrap()
                .frame
                .pointer_layouts
                .is_empty()
        );
        assert!(
            merged
                .decompile(0, 40)
                .unwrap()
                .source
                .contains("mem32(rax)")
        );

        let chained = [
            0x48, 0x8b, 0x41, 0x08, // mov rax,[rcx+8]
            0x48, 0x8b, 0x40, 0x08, // mov rax,[rax+8]
            0x48, 0x8b, 0x40, 0x08, 0x48, 0x8b, 0x40,
            0x08, // a fourth pointer load is outside the path limit
            0x8b, 0x00, 0xc3,
        ];
        let deep = snapshot(&[section(0x1000, &chained)], 0x1000);
        let frame = deep.analyze_ir(0, 40).unwrap().frame;
        assert_eq!(
            frame
                .pointer_layouts
                .iter()
                .map(|layout| layout.path.len())
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert!(
            deep.decompile(0, 40)
                .unwrap()
                .source
                .contains("eax = mem32(rax);")
        );
    }

    #[test]
    fn stack_layout_uses_an_explicit_base_and_keeps_neighboring_slots_separate() {
        use ir::frame::RegionEvidence;

        let code = [
            0x53, // push rbx
            0x48, 0x83, 0xec, 0x30, // sub rsp,0x30
            0x48, 0x8d, 0x54, 0x24, 0x10, // lea rdx,[rsp+0x10]
            0x66, 0x89, 0x0a, // mov [rdx],cx
            0x4c, 0x89, 0x42, 0x08, // mov [rdx+8],r8
            0x44, 0x89, 0x4c, 0x24, 0x28, // mov [rsp+0x28],r9d (separate slot)
            0x48, 0x8b, 0x42, 0x08, // mov rax,[rdx+8]
            0x48, 0x83, 0xc4, 0x30, 0x5b, 0xc3,
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let analysis = image.analyze_ir(0, 40).unwrap();
        let [layout] = analysis.frame.stack_layouts.as_slice() else {
            panic!("one local layout")
        };
        assert_eq!(
            (layout.base.rva, layout.entry_offset, layout.minimum_size),
            (Some(0x1005), -0x28, 16)
        );
        assert!(matches!(
            layout.regions[1].evidence,
            RegionEvidence::Unobserved
        ));
        assert_eq!(
            layout
                .regions
                .iter()
                .map(|region| (region.offset, region.size))
                .collect::<Vec<_>>(),
            [(0, 2), (2, 6), (8, 8)]
        );
        let rendered = image.decompile(0, 40).unwrap();
        assert!(rendered.source.contains("struct local_140001005_layout"));
        assert!(rendered.source.contains("->field_08"));
        assert!(rendered.source.contains("stack32(-0x10) = r9d;"));
        assert!(!rendered.source.contains("field_18"));
    }

    #[test]
    fn stack_layouts_exclude_saves_outgoing_homes_and_expired_objects() {
        let saved = [
            0x53, 0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x54, 0x24,
            0x20, // lea rdx,[rsp+0x20] => -0x10
            0x66, 0x89, 0x0a, // field at -0x10
            0x8b, 0x42, 0x08, // overlaps the pushed value at -8
            0x48, 0x83, 0xc4, 0x28, 0x5b, 0xc3,
        ];
        let outgoing = [
            0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x54, 0x24, 0x08, // lea rdx,[rsp+8] => -0x20
            0x66, 0x89, 0x0a, 0x8b, 0x42, 0x08, 0xe8, 5, 0, 0,
            0, // call the helper after the first ret
            0x48, 0x83, 0xc4, 0x28, 0xc3, 0xc3,
        ];
        let expired = [
            0x48, 0x83, 0xec, 0x20, 0x48, 0x8d, 0x44, 0x24,
            0x08, // definite base in first allocation
            0x89, 0x08, 0x48, 0x83, 0xc4, 0x20, // deallocate
            0x48, 0x83, 0xec, 0x20, // storage reused without a new observed base
            0x48, 0x89, 0x50, 0x08, 0x48, 0x83, 0xc4, 0x20, 0xc3,
        ];
        for code in [saved.as_slice(), outgoing.as_slice(), expired.as_slice()] {
            let image = snapshot(&[section(0x1000, code)], 0x1000);
            assert!(
                image
                    .analyze_ir(0, 40)
                    .unwrap()
                    .frame
                    .stack_layouts
                    .is_empty()
            );
            assert!(
                !image
                    .decompile(0, 40)
                    .unwrap()
                    .source
                    .contains("struct local_")
            );
        }
    }

    #[test]
    fn frame_joins_preserve_argument_and_stack_uncertainty() {
        use ir::Gpr;
        use ir::frame::IncomingBits;

        let code = [
            0x85, 0xd2, // test edx, edx
            0x74, 0x06, // jz join
            0x31, 0xc9, // xor ecx, ecx
            0x48, 0x83, 0xec, 0x20, // sub rsp, 32
            0x8b, 0xc1, // join: mov eax, ecx
            0x03, 0x44, 0x24, 0x08, // add eax, [rsp+8]
            0xc3,
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let frame = image.analyze_ir(0, 20).unwrap().frame;
        assert!(frame.partial);
        assert!(
            frame
                .warnings
                .iter()
                .any(|warning| warning.contains("could not be normalized"))
        );
        assert!(frame.stack_slots.is_empty());
        let rcx = frame
            .arguments
            .iter()
            .find(|argument| argument.register == Gpr::Rcx)
            .unwrap();
        assert_eq!(rcx.uses.len(), 1);
        assert_eq!(rcx.uses[0].source.rva, Some(0x100a));
        assert_eq!(rcx.uses[0].incoming, IncomingBits::Possible);
        let rdx = frame
            .arguments
            .iter()
            .find(|argument| argument.register == Gpr::Rdx)
            .unwrap();
        assert_eq!(rdx.uses[0].incoming, IncomingBits::All);

        let alias_code = [
            0x85, 0xd2, // test edx, edx
            0x74, 5, // jz join
            0x48, 0x8d, 0x5c, 0x24, 8, // lea rbx, [rsp+8]
            0x8b, 0x03, // join: mov eax, [rbx]
            0xc3,
        ];
        let image = snapshot(&[section(0x1000, &alias_code)], 0x1000);
        let frame = image.analyze_ir(0, 20).unwrap().frame;
        assert!(frame.partial);
        assert!(
            frame
                .stack_slots
                .iter()
                .flat_map(|slot| &slot.accesses)
                .all(|access| access.source.rva != Some(0x1009))
        );
    }

    #[test]
    fn win64_ir_preserves_source_widths_signed_and_unsigned_branches() {
        use ir::{
            Condition, Extend, Gpr, Location, Operation, Register, RegisterPart, Value, Width,
        };

        let code = [
            0xb4, 0x12, // mov ah, 0x12
            0xb8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
            0x48, 0x83, 0xf8, 0xff, // cmp rax, -1
            0x7c, 4, // jl return
            0x72, 2, // jb return
            0x0f, 0xa2, // cpuid (unknown effects)
            0xc3, // ret
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let function = image.lift_ir(0, 20).unwrap();
        let entry = 0x1_4000_1000;
        assert_eq!(function.schema_version, ir::SCHEMA_VERSION);
        assert_eq!(function.entry_va, entry);
        let view = image.disassemble_function(0, 20).unwrap();
        assert_eq!(function.instructions.len(), view.instructions.len());
        for (lifted, decoded) in function.instructions.iter().zip(view.instructions) {
            assert_eq!(lifted.source.va, decoded.address);
            assert_eq!(
                lifted.source.rva,
                Some((decoded.address - image.pe.image_base) as u32)
            );
            assert_eq!(lifted.source.byte_len, decoded.size);
        }
        for (index, part, width, bits) in [
            (0, RegisterPart::High8, Width::W8, 0x12),
            (1, RegisterPart::Low32, Width::W32, 0x1234_5678),
        ] {
            assert_eq!(
                function.instructions[index].operation,
                Operation::Move {
                    destination: Location::Register {
                        register: Register {
                            parent: Gpr::Rax,
                            part
                        }
                    },
                    source: Value::Immediate { width, bits },
                    extend: Extend::None,
                }
            );
        }
        assert!(matches!(
            function.instructions[2].operation,
            Operation::Compare {
                right: Value::Immediate {
                    width: Width::W64,
                    bits: u64::MAX
                },
                ..
            }
        ));
        for (index, condition, offset) in [(3, Condition::Less, 13), (4, Condition::Below, 15)] {
            assert_eq!(
                function.instructions[index].operation,
                Operation::Branch {
                    condition,
                    target_va: entry + 17,
                    fallthrough_va: entry + offset,
                }
            );
        }
        assert!(
            matches!(&function.instructions[5].operation, Operation::Unknown { mnemonic, .. } if mnemonic == "cpuid")
        );
        assert_eq!(
            function.instructions[6].operation,
            Operation::Return { stack_adjust: 0 }
        );
        assert!(
            function
                .warnings
                .iter()
                .any(|warning| warning.contains("1 instruction(s)"))
        );
        let json = serde_json::to_string(&function).unwrap();
        assert_eq!(
            serde_json::from_str::<ir::Function>(&json).unwrap(),
            function
        );
    }

    #[test]
    fn win64_ir_preserves_address_size_and_marks_unmodeled_memory() {
        use ir::{Address, AddressWidth, Gpr, Location, Operation, Value, Width};

        let code = [
            0x48, 0x8d, 0x44, 0x8b, 0xf0, // lea rax, [rbx+rcx*4-16]
            0x67, 0x8b, 0x44, 0x8b, 0xf0, // mov eax, [ebx+ecx*4-16]
            0x64, 0x8b, 0x00, // mov eax, fs:[rax]
            0xf0, 0xff, 0x00, // lock inc dword ptr [rax]
            0xff, 0x15, 0x20, 0, 0, 0, // call qword ptr [rip+0x20]
            0xc3,
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1000);
        let function = image.lift_ir(0x1000, 20).unwrap();
        let layout = Address {
            width: AddressWidth::W64,
            base: Some(Gpr::Rbx),
            index: Some(Gpr::Rcx),
            scale: 4,
            displacement: (-16_i64) as u64,
        };
        assert!(
            matches!(function.instructions[0].operation, Operation::Address { address, .. } if address == layout)
        );
        assert!(
            matches!(function.instructions[1].operation, Operation::Move {
            source: Value::Read { location: Location::Memory { address, width: Width::W32 } }, ..
        } if address == Address { width: AddressWidth::W32, displacement: u64::from((-16_i32) as u32), ..layout })
        );
        assert!(matches!(
            function.instructions[2].operation,
            Operation::Unknown { .. }
        ));
        assert!(matches!(
            function.instructions[3].operation,
            Operation::Unknown { .. }
        ));
        let return_va = function.entry_va + 22;
        assert_eq!(
            function.instructions[4].operation,
            Operation::Call {
                target: ir::Target::Indirect {
                    location: Location::Memory {
                        address: Address {
                            width: AddressWidth::W64,
                            base: None,
                            index: None,
                            scale: 1,
                            displacement: return_va + 0x20
                        },
                        width: Width::W64,
                    }
                },
                return_va,
            }
        );
        let canceled = Cancellation::new(&|| true);
        assert!(matches!(
            image.lift_ir_cancellable(0, 20, canceled),
            Err(AnalysisError::Cancelled(_))
        ));
    }

    #[test]
    fn pe_references_resolve_code_imports_and_file_backed_strings() {
        use references::{ReferenceDetail, ReferenceKind};
        let mut code = [0xc3; 0x50];
        code[..0x14].copy_from_slice(&[
            0xe8, 0x3b, 0, 0, 0, // call 0x1040
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0, 0, // lea rcx, [0x2000]
            0xff, 0x15, 0x8e, 0x10, 0, 0, // call [0x20a0]
            0xeb, 0x0c, // jump 0x1020
        ]);
        code[0x20..0x2f].copy_from_slice(&[
            0x48, 0x8d, 0x15, 0xe9, 0x0f, 0, 0, // lea rdx, [0x2010]
            0xff, 0x15, 0x7b, 0x10, 0, 0, // call [0x20a8]
            0x8b, 0x03, // mov eax, [rbx]
        ]);
        let mut data = [0; 0x200];
        data[..6].copy_from_slice(b"hello\0");
        data[0x10..0x1a].copy_from_slice(&[b'w', 0, b'i', 0, b'd', 0, b'e', 0, 0, 0]);
        for (offset, rva) in [(0x40, 0x2080u32), (0x4c, 0x20c0), (0x50, 0x20a0)] {
            data[offset..offset + 4].copy_from_slice(&rva.to_le_bytes());
        }
        data[0x80..0x88].copy_from_slice(&0x20d0u64.to_le_bytes());
        data[0x88..0x90].copy_from_slice(&(1u64 << 63 | 12).to_le_bytes());
        data[0xc0..0xc9].copy_from_slice(b"demo.dll\0");
        data[0xd2..0xd7].copy_from_slice(b"Read\0");
        let base = 0x1_4000_0000;
        let mut raw = fixture(
            0x8664,
            base,
            0x1000,
            &[
                section(0x1000, &code),
                FixtureSection {
                    rva: 0x2000,
                    virtual_size: 0x200,
                    code: &data,
                    executable: false,
                },
            ],
        );
        let import_dir = 0x98 + 112 + 8;
        raw[import_dir..import_dir + 4].copy_from_slice(&0x2040u32.to_le_bytes());
        raw[import_dir + 4..import_dir + 8].copy_from_slice(&40u32.to_le_bytes());
        let image = AnalysisSnapshot::from_bytes(raw);
        let view = image.disassemble_function(0, 100).unwrap();
        let refs = &view.references;
        assert_eq!(
            refs.iter()
                .map(|reference| (
                    reference.source - base,
                    reference.target - base,
                    reference.kind,
                    reference.code_target
                ))
                .collect::<Vec<_>>(),
            [
                (0x1000, 0x1040, ReferenceKind::Call, true),
                (0x1005, 0x2000, ReferenceKind::Data, false),
                (0x100c, 0x20a0, ReferenceKind::Data, false),
                (0x1012, 0x1020, ReferenceKind::Jump, true),
                (0x1020, 0x2010, ReferenceKind::Data, false),
                (0x1027, 0x20a8, ReferenceKind::Data, false),
            ]
        );
        assert_eq!(
            refs[1].detail,
            Some(ReferenceDetail::String {
                encoding: "ASCII".into(),
                text: "hello".into()
            })
        );
        assert_eq!(
            refs[2].detail,
            Some(ReferenceDetail::Import {
                library: "demo.dll".into(),
                symbol: "Read".into(),
                prototype: None,
                demangled: None,
            })
        );
        assert_eq!(
            refs[4].detail,
            Some(ReferenceDetail::String {
                encoding: "UTF-16LE".into(),
                text: "wide".into()
            })
        );
        assert_eq!(
            refs[5].detail,
            Some(ReferenceDetail::Import {
                library: "demo.dll".into(),
                symbol: "#12".into(),
                prototype: None,
                demangled: None,
            })
        );
    }

    #[test]
    fn function_catalog_preserves_pe_sources_and_reports_truncated_metadata() {
        use pe::function_catalog::FunctionSource::{
            Entry, ExceptionRange, Export, GuardCf, TlsCallback,
        };
        const BASE: u64 = 0x1_4000_0000;
        fn put32(bytes: &mut [u8], offset: usize, value: u32) {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put64(bytes: &mut [u8], offset: usize, value: u64) {
            bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }

        let mut metadata = [0; 0x200];
        put32(&mut metadata, 20, 5);
        put32(&mut metadata, 28, 0x2040);
        for (index, target) in [0x1010, 0x1040, 0x2070, 0x20c0, 0].into_iter().enumerate() {
            put32(&mut metadata, 0x40 + index * 4, target);
        }
        // 0x2070 is an export forwarder inside the export directory.
        metadata[0x70..0x78].copy_from_slice(b"foo.bar\0");
        put64(&mut metadata, 0x90 + 24, BASE + 0x20c0);
        put64(&mut metadata, 0xc0, BASE + 0x1010);
        put64(&mut metadata, 0xc8, BASE + 0x1020);
        put32(&mut metadata, 0x100, 148);
        put64(&mut metadata, 0x100 + 128, BASE + 0x21a0);
        put64(&mut metadata, 0x100 + 136, 3);
        put32(&mut metadata, 0x100 + 144, 0x1000_0400);
        for (index, target) in [0x1010, 0x1030, 0x1040].into_iter().enumerate() {
            put32(&mut metadata, 0x1a0 + index * 5, target);
        }
        metadata[0x1ae] = 1; // Suppressed Guard CF record. The export remains.
        put32(&mut metadata, 0x1e0, 0x1010);
        put32(&mut metadata, 0x1e4, 0x1011);
        put32(&mut metadata, 0x1e8, 0x2058);
        let mut raw = fixture(
            0x8664,
            BASE,
            0x1000,
            &[
                section(0x1000, &[0xc3; 0x80]),
                FixtureSection {
                    rva: 0x2000,
                    virtual_size: 0x400,
                    code: &metadata,
                    executable: false,
                },
            ],
        );
        const DIRECTORIES: usize = 0x98 + 112;
        for (index, rva, size) in [
            (0, 0x2000, 0x90),
            (3, 0x21e0, 12),
            (9, 0x2090, 40),
            (10, 0x2100, 148),
        ] {
            put32(&mut raw, DIRECTORIES + 8 * index, rva);
            put32(&mut raw, DIRECTORIES + 8 * index + 4, size);
        }
        let image = AnalysisSnapshot::from_bytes(raw.clone());
        let catalog = image.function_catalog;
        let actual: Vec<_> = catalog
            .candidates
            .into_iter()
            .map(|item| (item.rva, item.sources))
            .collect();
        assert_eq!(
            actual,
            [
                (0x1000, vec![Entry]),
                (0x1010, vec![Export, TlsCallback, GuardCf, ExceptionRange]),
                (0x1020, vec![TlsCallback]),
                (0x1030, vec![GuardCf]),
                (0x1040, vec![Export]),
            ]
        );
        assert!(catalog.warnings.is_empty());

        // Preserve the backed part of a counted table. Handle malformed TLS
        // and Guard CF independently from the other evidence.
        put32(&mut raw, 0x600 + 28, 0x21fc);
        put32(&mut raw, 0x600 + 0x1fc, 0x1060);
        put32(&mut raw, DIRECTORIES + 9 * 8 + 4, 16);
        put64(&mut raw, 0x600 + 0x100 + 128, BASE + 0x2200);
        let catalog = AnalysisSnapshot::from_bytes(raw).function_catalog;
        assert!(
            catalog
                .candidates
                .iter()
                .any(|entry| entry.rva == 0x1060 && entry.sources == [Export])
        );
        for fragment in [
            "Export address table is truncated",
            "TLS directory header",
            "Guard CF function table is truncated",
        ] {
            assert!(
                catalog
                    .warnings
                    .iter()
                    .any(|warning| warning.contains(fragment)),
                "{fragment}: {:?}",
                catalog.warnings
            );
        }
    }

    #[test]
    fn pe32_function_catalog_uses_32_bit_callback_and_guard_fields() {
        use pe::function_catalog::FunctionSource::{Entry, GuardCf, TlsCallback};
        let mut metadata = [0; 0x200];
        for (offset, value) in [
            (12, 0x402040u32),
            (0x40, 0x401010),
            (0x80, 92),
            (0x80 + 80, 0x402100),
            (0x80 + 84, 1),
            (0x80 + 88, 0x400),
            (0x100, 0x1010),
        ] {
            metadata[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        let mut raw = fixture(
            0x14c,
            0x400000,
            0x1000,
            &[
                section(0x1000, &[0xc3; 0x20]),
                FixtureSection {
                    rva: 0x2000,
                    virtual_size: 0x200,
                    code: &metadata,
                    executable: false,
                },
            ],
        );
        for (index, address, size) in [(9, 0x2000u32, 24u32), (10, 0x2080, 92)] {
            let offset = 0x98 + 96 + 8 * index;
            raw[offset..offset + 4].copy_from_slice(&address.to_le_bytes());
            raw[offset + 4..offset + 8].copy_from_slice(&size.to_le_bytes());
        }
        let catalog = AnalysisSnapshot::from_bytes(raw).function_catalog;
        let actual: Vec<_> = catalog
            .candidates
            .into_iter()
            .map(|entry| (entry.rva, entry.sources))
            .collect();
        assert_eq!(
            actual,
            [(0x1000, vec![Entry]), (0x1010, vec![TlsCallback, GuardCf])]
        );
        assert!(catalog.warnings.is_empty());
    }

    #[test]
    fn x64_exception_directory_reports_only_file_backed_executable_ranges() {
        let mut records = Vec::new();
        for record in [
            [0x1004u32, 0x1006, 0x2050],
            [0x1000, 0x1002, 0x2050],
            [0x1000, 0x1002, 0x2050], // Duplicate record.
            [0x11ff, 0x1201, 0x2050], // Crosses the section's raw end.
            [0x2000, 0x2004, 0x2050], // Non-executable.
            [0x1009, 0x1008, 0x2050], // Reversed range.
            [0x100a, 0x100b, 0x3000], // Unmapped unwind data.
        ] {
            records.extend(record.into_iter().flat_map(u32::to_le_bytes));
        }
        let metadata = FixtureSection {
            rva: 0x2000,
            virtual_size: 0x400,
            code: &records,
            executable: false,
        };
        let mut bytes = fixture(
            0x8664,
            0x1_4000_0000,
            0x1000,
            &[section(0x1000, &[0x90, 0xc3]), metadata],
        );
        let directory = 0x98 + 112 + 3 * 8;
        bytes[directory..directory + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[directory + 4..directory + 8].copy_from_slice(&(records.len() as u32).to_le_bytes());

        let image = AnalysisSnapshot::from_bytes(bytes.clone());
        let table = &image.x64_function_table;
        assert_eq!(
            table.ranges,
            [
                pe::X64FunctionRange {
                    start_rva: 0x1000,
                    end_rva: 0x1002
                },
                pe::X64FunctionRange {
                    start_rva: 0x1004,
                    end_rva: 0x1006
                },
            ]
        );
        assert!(table.warnings[0].contains("Skipped 4"));

        bytes[directory..directory + 4].copy_from_slice(&0x2200u32.to_le_bytes());
        let image = AnalysisSnapshot::from_bytes(bytes);
        assert!(image.pe.ok);
        assert!(image.x64_function_table.ranges.is_empty());
        assert_eq!(image.x64_function_table.warnings.len(), 1);
    }

    #[test]
    fn entry_rva_and_mapped_va_select_identical_code() {
        let image = snapshot(&[section(0x1000, &[0x90, 0xC3])], 0x1000);
        for address in [0, 0x1000, image.pe.image_base + 0x1000] {
            let view = image.disassemble(address, 20).unwrap();
            assert_eq!(view.base_rva, 0x1000);
            assert_eq!(view.instructions[0].address, image.pe.image_base + 0x1000);
            assert!(view.diagnostics.complete);
        }
    }

    #[test]
    fn selection_supports_backward_branches_in_the_same_section() {
        let code = [
            0x90, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xE9, 0xF3, 0xFF, 0xFF, 0xFF,
        ];
        let image = snapshot(&[section(0x1000, &code)], 0x1008);
        let view = image.disassemble(0, 20).unwrap();
        assert_eq!(
            view.instructions
                .iter()
                .map(|i| i.address - image.pe.image_base)
                .collect::<Vec<_>>(),
            vec![0x1000, 0x1001, 0x1008]
        );
        assert!(view.diagnostics.complete);
    }

    #[test]
    fn cross_section_calls_are_discovered_but_not_emitted_in_caller_decompile() {
        let caller = [0xE8, 0xFB, 0xDF, 0xFF, 0xFF, 0xC3]; // 0x3000 -> 0x1000
        let image = snapshot(
            &[
                section(0x1000, &[0x48, 0x31, 0xC0, 0xC3]),
                section(0x3000, &caller),
            ],
            0x3000,
        );
        let view = image.disassemble(0, 20).unwrap();
        assert_eq!(
            view.function_entries,
            vec![image.pe.image_base + 0x1000, image.pe.image_base + 0x3000]
        );
        assert_eq!(view.instructions.len(), 4);
        let scoped = image.disassemble_function(0, 20).unwrap();
        assert_eq!(scoped.instructions.len(), 2);
        assert_eq!(scoped.function_entries, view.function_entries);
        assert!(scoped.instructions[0].is_direct_near_call);
        assert_eq!(image.direct_near_call_target_rva(0x3000), Some(0x1000));
        assert_eq!(image.direct_near_call_target_rva(0x3005), None);
        assert_eq!(image.direct_near_call_target_rva(0x2000), None);
        let function = image.decompile(0, 20).unwrap();
        assert_eq!(function.name, "func_3000");
        assert_eq!(function.source.matches("return rax;").count(), 1);
        assert!(!function.source.contains("rax ="));
        assert!(
            function
                .source
                .contains("observed 64-bit accumulator result")
        );
    }

    #[test]
    fn count_clamps_and_limits_decoding_not_only_display() {
        let image = snapshot(&[section(0x1000, &[0x90; 10])], 0x1000);
        for (count, expected) in [(0, 1), (2, 2)] {
            let view = image.disassemble(0, count).unwrap();
            assert_eq!(view.instructions.len(), expected);
            assert_eq!(view.diagnostics.decode_attempts, expected);
            assert_eq!(
                view.diagnostics.stop_reason,
                Some(disasm::DisassemblyStopReason::InstructionLimit)
            );
            assert!(
                view.warnings
                    .iter()
                    .any(|warning| warning.contains("partial"))
            );
        }
        let image = snapshot(&[section(0x1000, &[0xC3])], 0x1000);
        assert!(image.disassemble(0, u32::MAX).unwrap().diagnostics.complete);
    }

    #[test]
    fn dispatch_decodes_x86_and_rejects_other_machine_types() {
        let x86 = AnalysisSnapshot::from_bytes(fixture(
            0x014C,
            0x400000,
            0x1000,
            &[section(0x1000, &[0x40, 0xC3])],
        ));
        let view = x86.disassemble(0, 20).unwrap();
        assert_eq!(view.instructions.len(), 2);
        assert_eq!(view.instructions[0].mnemonic, "inc");
        let x86_source = x86.decompile(0, 20).unwrap();
        assert!(x86_source.dialect.is_none() && x86_source.ast.is_none());
        assert!(matches!(
            x86.decompile_with_renderer(
                0,
                20,
                Default::default(),
                decompile::Renderer::Ast,
                Cancellation::NEVER
            ),
            Err(AnalysisError::UnsupportedIrMachine(0x014c))
        ));
        assert!(matches!(
            x86.lift_ir(0, 20),
            Err(AnalysisError::UnsupportedIrMachine(0x014c))
        ));
        for machine in [0xAA64, 0x0200, 0x01C4, 0xFFFF] {
            let image = AnalysisSnapshot::from_bytes(fixture(
                machine,
                0x1_4000_0000,
                0x1000,
                &[section(0x1000, &[0xC3])],
            ));
            assert!(
                matches!(image.disassemble(0, 20), Err(AnalysisError::UnsupportedMachine(m)) if m == machine)
            );
            assert!(
                matches!(image.decompile(0, 20), Err(AnalysisError::UnsupportedMachine(m)) if m == machine)
            );
        }
    }

    #[test]
    fn unmapped_holes_headers_data_and_zero_fill_are_distinct() {
        let mut code = section(0x1000, &[0xC3]);
        code.virtual_size = 0x400;
        let mut data = section(0x3000, &[0x90, 0xC3]);
        data.executable = false;
        let image = snapshot(&[code, data], 0x1000);
        for addr in [0x2000, image.pe.image_base + 0x2000, u64::MAX] {
            assert!(matches!(
                image.disassemble(addr, 20),
                Err(AnalysisError::UnmappedAddress(_))
            ));
        }
        assert!(matches!(
            image.disassemble(0x100, 20),
            Err(AnalysisError::NonExecutableAddress(0x100))
        ));
        assert!(matches!(
            image.disassemble(0x3000, 20),
            Err(AnalysisError::NonExecutableAddress(0x3000))
        ));
        assert!(matches!(
            image.disassemble(0x1250, 20),
            Err(AnalysisError::NotFileBacked(0x1250))
        ));
    }

    #[test]
    fn invalid_image_and_address_overflow_return_typed_errors() {
        let invalid = AnalysisSnapshot::from_bytes(vec![0; 4]);
        assert_eq!(invalid.byte_len(), 4);
        assert!(matches!(
            invalid.disassemble(0, 20),
            Err(AnalysisError::InvalidPe(_))
        ));
        let image = AnalysisSnapshot::from_bytes(fixture(
            0x8664,
            u64::MAX - 0x800,
            0x1000,
            &[section(0x1000, &[0xC3])],
        ));
        assert!(image.pe.ok);
        assert!(matches!(
            image.disassemble(0, 20),
            Err(AnalysisError::AddressOverflow)
        ));
    }

    #[test]
    fn high_u64_virtual_addresses_remain_exact_in_core_analysis() {
        let base = 0x20_0000_0000_0000;
        let image = AnalysisSnapshot::from_bytes(fixture(
            0x8664,
            base,
            0x1000,
            &[section(0x1000, &[0x90, 0xC3])],
        ));
        let view = image.disassemble(base + 0x1001, 20).unwrap();
        assert_eq!(view.base_rva, 0x1001);
        assert_eq!(view.instructions[0].address, base + 0x1001);
    }

    #[test]
    fn map_budget_prioritizes_whole_selected_section_and_reports_omissions() {
        let image = snapshot(
            &[section(0x1000, &[0xC3]), section(0x3000, &[0xC3])],
            0x3000,
        );
        // Exercise the production mapping algorithm with a tiny budget instead
        // of allocating a multi-megabyte fixture solely to cross its ceiling.
        let (regions, warnings) = image.mapped_regions(1, 0x200).unwrap();
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].base, image.pe.image_base + 0x3000);
        assert_eq!(regions[0].bytes.len(), 0x200);
        assert_eq!(warnings.len(), 1);
        assert!(matches!(
            image.mapped_regions(1, 0x1FF),
            Err(AnalysisError::SectionTooLarge {
                size: 0x200,
                limit: 0x1FF
            })
        ));
    }

    #[test]
    fn invalid_and_unmapped_targets_produce_explicit_warning_notes() {
        let invalid = snapshot(&[section(0x1000, &[0xF0, 0x90])], 0x1000);
        let view = invalid.disassemble(0, 20).unwrap();
        assert_eq!(view.diagnostics.invalid_instructions, 1);
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.contains("invalid instruction"))
        );
        let external = snapshot(&[section(0x1000, &[0xE9, 0xFB, 0x0F, 0, 0])], 0x1000);
        let view = external.disassemble(0, 20).unwrap();
        assert_eq!(view.diagnostics.out_of_range_targets, 1);
        assert!(
            view.warnings
                .iter()
                .any(|warning| warning.contains("outside the mapped"))
        );
        let indirect = snapshot(&[section(0x1000, &[0xFF, 0xE0])], 0x1000);
        assert!(
            indirect
                .disassemble(0, 20)
                .unwrap()
                .warnings
                .iter()
                .any(|warning| warning.contains("remain unresolved"))
        );
    }

    #[test]
    fn overlapping_executable_regions_are_rejected() {
        let image = snapshot(
            &[section(0x1000, &[0xC3]), section(0x1100, &[0xC3])],
            0x1000,
        );
        assert!(matches!(
            image.disassemble(0, 20),
            Err(AnalysisError::InvalidMapping)
        ));
    }
}
