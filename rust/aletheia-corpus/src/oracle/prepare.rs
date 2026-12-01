//! Turns a frozen plan, the program's signatures, the truth's declared
//! objects, and the DLL image into the child's job spec (corpus WP6).
//!
//! Everything the child needs is computed here, so the child only executes:
//! the arena image of each case (blocks at [`Case::layout`] offsets, guard
//! fill elsewhere), relocation sites and targets as arena offsets, argument
//! words, callback shapes, the return kind, and, per image, export RVAs,
//! code ranges, declared objects with their pointer offsets, the undeclared
//! writable ranges, and each import's disposition. A case the oracle cannot
//! run is kept, in plan order, with the reason (`callback_shape`,
//! `arena_layout`, `scratch`, `return_kind`, `xmm`); it counts as
//! unvalidated.
//!
//! The expected module baseline is also computed here, from the frozen DLL
//! bytes: each writable section's raw data (zero past its raw size), every
//! pointer field classified from its preferred-base value.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::build::pe::{ExportedSymbol, ImportedModule, ImportedSymbol};
use crate::identity::image::{ImageLayout, Relocation};
use crate::inputs::{ARENA_BYTES, Arg, CallbackKind, Case, ExportPlan, InputPlan, POINTER_BYTES};
use crate::manifest::{Program, ValueKind};
use crate::truth::{DataOrigin, Truth};

use super::record::{DataState, Disposition, PointerClass, PointerField};
use super::runner::{ArenaLayout, OracleError};
use super::sites::{callback_shape, import_disposition};

/// Largest total size of the undeclared writable ranges of one image.
const MAX_GAP_BYTES: u64 = 4 * 1024 * 1024;
/// Most declared objects of one image.
const MAX_OBJECTS: usize = 65_536;

/// One declared object as the child reads it.
#[derive(Debug, Clone)]
pub(crate) struct ObjectSpec {
    pub name: String,
    pub origin: Option<DataOrigin>,
    pub rva: u64,
    pub size: u64,
    pub pointers: Vec<u64>,
}

/// One undeclared writable range.
#[derive(Debug, Clone)]
pub(crate) struct GapSpec {
    pub rva: u64,
    pub size: u64,
    pub pointers: Vec<u64>,
}

/// What the child needs about one image, and the module baseline the frozen
/// bytes give.
#[derive(Debug, Clone)]
pub(crate) struct ImageSpec {
    pub image_size: u64,
    pub preferred_base: u64,
    pub exports: BTreeMap<String, u64>,
    pub code: Vec<(u64, u64)>,
    pub objects: Vec<ObjectSpec>,
    pub gaps: Vec<GapSpec>,
    pub imports: Vec<(String, String, Disposition)>,
}

impl ImageSpec {
    /// Reads the image facts and checks every import against the
    /// disposition table (default refusal).
    pub(crate) fn new(
        bytes: &[u8],
        exports: &[ExportedSymbol],
        imports: &[ImportedModule],
        truth: Option<&Truth>,
    ) -> Result<Self, OracleError> {
        let layout = ImageLayout::parse(bytes).map_err(|error| OracleError::Image {
            reason: format!("{error}"),
        })?;
        let mut import_list = Vec::new();
        for module in imports {
            for symbol in &module.symbols {
                let ImportedSymbol::Name(name) = symbol else {
                    return Err(OracleError::ImportNotAllowed {
                        dll: module.dll.clone(),
                        symbol: format!("{symbol:?}"),
                    });
                };
                let Some(disposition) = import_disposition(&module.dll, name) else {
                    return Err(OracleError::ImportNotAllowed {
                        dll: module.dll.clone(),
                        symbol: name.clone(),
                    });
                };
                import_list.push((module.dll.clone(), name.clone(), disposition));
            }
        }
        import_list.sort();
        let code = layout
            .sections
            .iter()
            .filter(|section| section.is_executable())
            .map(|section| {
                let start = u64::from(section.virtual_address);
                (start, start + u64::from(section.virtual_size))
            })
            .collect();
        let exports = exports
            .iter()
            .map(|export| (export.name.clone(), u64::from(export.rva)))
            .collect();
        let (objects, gaps) = match truth {
            Some(truth) => module_data(&layout, bytes, truth)?,
            None => (Vec::new(), Vec::new()),
        };
        Ok(Self {
            image_size: u64::from(layout.size_of_image),
            preferred_base: layout.image_base,
            exports,
            code,
            objects,
            gaps,
            imports: import_list,
        })
    }

    /// The child's view of this image.
    pub(crate) fn to_json(&self, path: &str, sha256: &str) -> Value {
        json!({
            "path": path,
            "sha256": sha256,
            "image_size": self.image_size,
            "preferred_base": self.preferred_base,
            "exports": self.exports,
            "code": self.code.iter().map(|(start, end)| json!([start, end])).collect::<Vec<_>>(),
            "objects": self.objects.iter().map(|object| json!({
                "name": object.name,
                "rva": object.rva,
                "size": object.size,
                "pointers": object.pointers,
            })).collect::<Vec<_>>(),
            "gaps": self.gaps.iter().map(|gap| json!({
                "rva": gap.rva,
                "size": gap.size,
                "pointers": gap.pointers,
            })).collect::<Vec<_>>(),
            "imports": self.imports.iter().map(|(dll, symbol, disposition)| json!({
                "dll": dll,
                "symbol": symbol,
                "disposition": disposition,
            })).collect::<Vec<_>>(),
        })
    }

    /// The pointer class of the image address `rva`, as the native child
    /// classifies it.
    fn classify_rva(&self, rva: u64) -> PointerClass {
        if let Some((name, _)) = self.exports.iter().find(|(_, at)| **at == rva) {
            return PointerClass::Code {
                export: name.clone(),
            };
        }
        if self
            .code
            .iter()
            .any(|(start, end)| (*start..*end).contains(&rva))
        {
            return PointerClass::CodeInternal {};
        }
        let located = self
            .objects
            .iter()
            .find(|object| (object.rva..object.rva + object.size).contains(&rva));
        PointerClass::Module {
            rva,
            object: located.map(|object| object.name.clone()),
            object_offset: located.map(|object| rva - object.rva),
        }
    }

    /// The module baseline the frozen bytes give: `(objects, gaps)`.
    pub(crate) fn expected_baseline(
        &self,
        bytes: &[u8],
    ) -> Result<(Vec<DataState>, Vec<DataState>), OracleError> {
        let layout = ImageLayout::parse(bytes).map_err(|error| OracleError::Image {
            reason: format!("{error}"),
        })?;
        let state = |name: Option<String>,
                     origin: Option<DataOrigin>,
                     rva: u64,
                     size: u64,
                     pointers: &[u64]|
         -> Result<DataState, OracleError> {
            let mut raw = image_bytes(&layout, bytes, rva, size)?;
            let mut fields = Vec::with_capacity(pointers.len());
            for &at in pointers {
                let start = usize::try_from(at).unwrap_or(usize::MAX);
                let Some(slot) = raw.get_mut(start..start.saturating_add(8)) else {
                    return Err(OracleError::Image {
                        reason: format!("pointer field {at} outside the range at {rva:#x}"),
                    });
                };
                let mut word = [0u8; 8];
                word.copy_from_slice(slot);
                slot.fill(0);
                let value = u64::from_le_bytes(word);
                let class = if value == 0 {
                    PointerClass::Null {}
                } else if value >= layout.image_base
                    && value - layout.image_base < u64::from(layout.size_of_image)
                {
                    self.classify_rva(value - layout.image_base)
                } else {
                    PointerClass::Unmatched {}
                };
                fields.push(PointerField { at, value: class });
            }
            Ok(DataState {
                name,
                origin,
                rva,
                hex: crate::build::hex(&raw),
                pointers: fields,
            })
        };
        let objects = self
            .objects
            .iter()
            .map(|object| {
                state(
                    Some(object.name.clone()),
                    object.origin,
                    object.rva,
                    object.size,
                    &object.pointers,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let gaps = self
            .gaps
            .iter()
            .map(|gap| state(None, None, gap.rva, gap.size, &gap.pointers))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((objects, gaps))
    }
}

/// `size` bytes of the mapped image at `rva`: the section's raw data, zero
/// past its raw size.
fn image_bytes(
    layout: &ImageLayout,
    bytes: &[u8],
    rva: u64,
    size: u64,
) -> Result<Vec<u8>, OracleError> {
    let section = layout
        .section_at(rva)
        .filter(|section| section.contains(rva, size))
        .ok_or_else(|| OracleError::Image {
            reason: format!("range {rva:#x}+{size} is not inside one section"),
        })?;
    let size_usize = usize::try_from(size).map_err(|_| OracleError::Image {
        reason: "range too large".to_owned(),
    })?;
    let mut out = vec![0u8; size_usize];
    let delta = rva - u64::from(section.virtual_address);
    let raw = u64::from(section.raw_size.min(section.virtual_size));
    for (index, byte) in out.iter_mut().enumerate() {
        let at = delta + index as u64;
        if at < raw {
            let offset = u64::from(section.raw_offset) + at;
            *byte = usize::try_from(offset)
                .ok()
                .and_then(|offset| bytes.get(offset).copied())
                .unwrap_or(0);
        }
    }
    Ok(out)
}

/// The declared objects of the truth and the rest of each writable
/// section, with the offsets of every pointer field and relocated slot.
fn module_data(
    layout: &ImageLayout,
    bytes: &[u8],
    truth: &Truth,
) -> Result<(Vec<ObjectSpec>, Vec<GapSpec>), OracleError> {
    if truth.globals.len() > MAX_OBJECTS {
        return Err(OracleError::Truth {
            reason: "too many declared objects".to_owned(),
        });
    }
    let relocations: Vec<Relocation> =
        layout
            .relocations(bytes)
            .map_err(|error| OracleError::Image {
                reason: format!("{error}"),
            })?;
    let slots: Vec<u64> = relocations.iter().map(|slot| slot.rva).collect();
    let mut objects = Vec::with_capacity(truth.globals.len());
    for global in &truth.globals {
        let size = global.size.ok_or_else(|| OracleError::Truth {
            reason: format!("object {} has no size", global.name),
        })?;
        let mut pointers = global.pointer_fields.clone();
        pointers.extend(
            slots
                .iter()
                .filter(|slot| **slot >= global.rva && **slot < global.rva + size)
                .map(|slot| slot - global.rva),
        );
        pointers.sort_unstable();
        pointers.dedup();
        if pointers
            .iter()
            .any(|at| at.checked_add(POINTER_BYTES).is_none_or(|end| end > size))
        {
            return Err(OracleError::Truth {
                reason: format!("object {}: a pointer field crosses its end", global.name),
            });
        }
        objects.push(ObjectSpec {
            name: global.name.clone(),
            origin: global.origin,
            rva: global.rva,
            size,
            pointers,
        });
    }
    objects.sort_by_key(|object| object.rva);
    let mut gaps = Vec::new();
    let mut total = 0u64;
    for section in layout
        .sections
        .iter()
        .filter(|section| section.is_writable_data())
    {
        let start = u64::from(section.virtual_address);
        let end = start + u64::from(section.virtual_size);
        let mut cursor = start;
        let mut push = |from: u64, to: u64, gaps: &mut Vec<GapSpec>| -> Result<(), OracleError> {
            if to <= from {
                return Ok(());
            }
            total += to - from;
            if total > MAX_GAP_BYTES {
                return Err(OracleError::Image {
                    reason: "undeclared writable data too large".to_owned(),
                });
            }
            let mut pointers: Vec<u64> = slots
                .iter()
                .filter(|slot| **slot >= from && slot.saturating_add(POINTER_BYTES) <= to)
                .map(|slot| slot - from)
                .collect();
            pointers.sort_unstable();
            gaps.push(GapSpec {
                rva: from,
                size: to - from,
                pointers,
            });
            Ok(())
        };
        for object in objects
            .iter()
            .filter(|object| object.rva >= start && object.rva < end)
        {
            push(cursor, object.rva.min(end), &mut gaps)?;
            cursor = cursor.max(object.rva + object.size);
        }
        push(cursor, end, &mut gaps)?;
    }
    Ok((objects, gaps))
}

/// One planned case for the child, or the reason it cannot run.
#[derive(Debug, Clone)]
pub(crate) struct PreparedCase {
    pub export: String,
    pub case: String,
    pub spec: Result<Value, &'static str>,
}

/// Every case of `plan`, in plan order, for the image `target` (`module`
/// or `candidate`) whose exports are `exports`. `select` filters cases
/// (`None` keeps all); a filtered-out case is not listed.
pub(crate) fn prepare_cases(
    program: &Program,
    plan: &InputPlan,
    arena: &ArenaLayout,
    target: &str,
    exports: &BTreeMap<String, u64>,
    select: &dyn Fn(&str, &str) -> bool,
) -> Vec<PreparedCase> {
    let mut out = Vec::new();
    for export_plan in &plan.exports {
        for case in &export_plan.cases {
            if !select(&export_plan.name, &case.id) {
                continue;
            }
            let spec = exports
                .get(&export_plan.name)
                .ok_or("not_exported")
                .and_then(|rva| prepare_case(program, export_plan, case, arena, target, *rva));
            out.push(PreparedCase {
                export: export_plan.name.clone(),
                case: case.id.clone(),
                spec,
            });
        }
    }
    out
}

fn prepare_case(
    program: &Program,
    export_plan: &ExportPlan,
    case: &Case,
    arena: &ArenaLayout,
    target: &str,
    rva: u64,
) -> Result<Value, &'static str> {
    let export = program
        .exports
        .iter()
        .find(|export| export.name == export_plan.name)
        .ok_or("not_in_program")?;
    let signature = &export.signature;
    if case.args.len() != signature.params.len() {
        return Err("arg_count");
    }
    let (offsets, used) = case.layout();
    if used > ARENA_BYTES.min(arena.plan_bytes) {
        return Err("arena_layout");
    }
    let block_offset = |name: &str| -> Option<u64> {
        case.blocks
            .entries()
            .iter()
            .position(|(block, _)| block == name)
            .and_then(|index| offsets.get(index).copied())
    };
    let mut image = Vec::with_capacity(case.blocks.len());
    for ((_, block), offset) in case.blocks.entries().iter().zip(&offsets) {
        let bytes = block.bytes().ok_or("block")?;
        image.push(json!({"off": offset, "hex": crate::build::hex(&bytes)}));
    }
    let mut relocs = Vec::with_capacity(case.relocs.len());
    for reloc in &case.relocs {
        let site = block_offset(&reloc.block).ok_or("reloc")? + u64::from(reloc.at);
        let target = block_offset(&reloc.target).ok_or("reloc")? + u64::from(reloc.offset);
        relocs.push(json!({"at": site, "target": target}));
    }
    let mut args = Vec::with_capacity(case.args.len());
    let mut callbacks = serde_json::Map::new();
    let mut scratch = 0u64;
    for (index, (arg, param)) in case.args.iter().zip(&signature.params).enumerate() {
        if matches!(param, ValueKind::Xmm { .. }) {
            return Err("xmm");
        }
        let value = match arg {
            Arg::Int { value } => {
                let word = (*value).rem_euclid(1i128 << 64);
                json!({"t": "int", "v": u64::try_from(word).map_err(|_| "int")?})
            }
            Arg::Pointer { block, offset } => {
                let at = block_offset(block).ok_or("pointer")? + u64::from(*offset);
                json!({"t": "ptr", "off": at})
            }
            Arg::Null => json!({"t": "null"}),
            Arg::Callback { id } => {
                let callback = case.callbacks.get(id).ok_or("callback")?;
                let shape = callback_shape(&program.id, &export.name, index, callback.kind)
                    .ok_or("callback_shape")?;
                let mut spec = serde_json::Map::new();
                spec.insert(
                    "kind".to_owned(),
                    serde_json::to_value(callback.kind).map_err(|_| "callback")?,
                );
                spec.insert("shape".to_owned(), json!(shape.name()));
                if let Some(width) = callback.width {
                    spec.insert("width".to_owned(), json!(width));
                }
                if let Some(returns) = callback.returns {
                    spec.insert("returns".to_owned(), json!(returns));
                }
                if callback.kind == CallbackKind::CompareBytes && callback.width.is_none() {
                    return Err("callback");
                }
                if callback.kind == CallbackKind::Reader {
                    let name = callback.block.as_deref().ok_or("callback")?;
                    let offset = block_offset(name).ok_or("callback")?;
                    let len = case.blocks.get(name).map_or(0, |block| block.len());
                    spec.insert("block".to_owned(), json!({"offset": offset, "len": len}));
                }
                callbacks.insert(id.clone(), Value::Object(spec));
                json!({"t": "callback", "id": id})
            }
            Arg::Record { hex, relocs } => {
                let len = (hex.len() / 2) as u64;
                if !matches!(len, 1 | 2 | 4 | 8) {
                    scratch = scratch.div_ceil(16) * 16 + len;
                }
                let mut sites = Vec::with_capacity(relocs.len());
                for reloc in relocs {
                    let target =
                        block_offset(&reloc.target).ok_or("record")? + u64::from(reloc.offset);
                    sites.push(json!({"at": reloc.at, "target": target}));
                }
                json!({"t": "record", "hex": hex, "relocs": sites})
            }
        };
        args.push(value);
    }
    let ret = match signature.returns {
        ValueKind::Void => json!({"kind": "void"}),
        ValueKind::Int { bits, signed } if (1..=64).contains(&bits) => {
            json!({"kind": "int", "bits": bits, "signed": signed})
        }
        ValueKind::Pointer {} => json!({"kind": "pointer"}),
        ValueKind::Record { bytes } if bytes > 0 => {
            if !matches!(bytes, 1 | 2 | 4 | 8) {
                scratch = scratch.div_ceil(16) * 16 + u64::from(bytes);
            }
            json!({"kind": "record", "bytes": bytes})
        }
        ValueKind::Xmm { .. } => return Err("xmm"),
        _ => return Err("return_kind"),
    };
    if scratch > arena.scratch_bytes {
        return Err("scratch");
    }
    Ok(json!({
        "export": export.name,
        "case": case.id,
        "target": target,
        "rva": rva,
        "args": args,
        "image": image,
        "relocs": relocs,
        "callbacks": callbacks,
        "ret": ret,
    }))
}
