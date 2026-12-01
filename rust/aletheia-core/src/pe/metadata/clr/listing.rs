use super::{
    Cancellation, Cancelled, ClrAssembly, ClrAssemblyReference, ClrManifestResource, ClrMetadata,
    ClrMethod, ClrMethodKind, ClrModule, ClrName, ClrPInvokeImport, ClrPInvokeTarget,
    ClrResourceStorage, ClrType, IlBody, Image, MAX_LABEL, Region, Span, exceptions, label,
    tables::Tables,
};
use crate::pe::{u16_le, u32_le};
use std::collections::HashSet;

const MAX_LIST_ROWS: usize = 8192;
const MAX_ASSEMBLY_REFERENCES: usize = 4096;
const ASSEMBLY_REF_TABLE: usize = 0x23;
const IMPL_MAP_TABLE: usize = 0x1c;
const MAX_PINVOKE_IMPORTS: usize = 4096;
const MAX_RELATION_ROWS: usize = 65_536;
const MAX_NESTING: usize = 32;
const MAX_QUALIFIED_NAME: usize = 512;

pub(super) fn read(
    image: &Image<'_>,
    region: Region<'_>,
    resources: Option<Region<'_>>,
    metadata: &mut ClrMetadata,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let stream = |name: &str| {
        let span = metadata
            .streams
            .iter()
            .find(|stream| stream.name == name)?
            .source?;
        region.part(
            span.file_offset.checked_sub(region.span.file_offset)?,
            span.size,
        )
    };
    let (optimized, input) = match (stream("#~"), stream("#-")) {
        (Some(input), None) => (true, input),
        (None, Some(input)) => (false, input),
        _ => {
            warnings.push("CLR metadata needs one unambiguous, nonempty tables stream.".into());
            return Ok(());
        }
    };
    if metadata.streams.iter().any(|stream| stream.name == "#JTD") {
        warnings.push("CLR Edit-and-Continue delta metadata requires its base module.".into());
        return Ok(());
    }
    let tables = match Tables::read(input, optimized) {
        Ok(tables) => tables,
        Err(reason) => {
            warnings.push(format!("CLR metadata tables are invalid: {reason}."));
            return Ok(());
        }
    };
    let strings = stream("#Strings");
    let blobs = stream("#Blob");
    let guids = stream("#GUID");
    metadata.tables = tables.list();
    let name = |value| read_name(strings, value);
    metadata.module = tables.row(0, 1).map(|row| {
        let mvid = index(row.data, 2 + tables.strings, tables.guids);
        let mvid = guids.and_then(|heap| heap.part(mvid.checked_sub(1)?.checked_mul(16)?, 16));
        ClrModule {
            source: row.span,
            name: name(index(row.data, 2, tables.strings)),
            mvid: mvid.map(|value| guid(value.data)),
            mvid_source: mvid.map(|value| value.span),
        }
    });
    metadata.assembly = tables.row(32, 1).map(|row| {
        let name_offset = 16 + tables.blobs;
        ClrAssembly {
            source: row.span,
            version: [4, 6, 8, 10].map(|offset| u16_le(row.data, offset)),
            flags: u32_le(row.data, 12),
            name: name(index(row.data, name_offset, tables.strings)),
            culture: name(index(
                row.data,
                name_offset + tables.strings,
                tables.strings,
            )),
        }
    });
    metadata.assembly_references = assembly_references(&tables, strings, blobs, warnings, cancel)?;
    metadata.pinvoke_imports = pinvoke_imports(&tables, strings, warnings, cancel)?;
    metadata.manifest_resources =
        manifest_resources(&tables, strings, resources, warnings, cancel)?;
    let type_count = tables.count(2).min(MAX_LIST_ROWS);
    let method_count = tables.count(6).min(MAX_LIST_ROWS);
    if type_count != tables.count(2) || method_count != tables.count(6) {
        warnings.push(format!("CLR listings retain at most {MAX_LIST_ROWS} types and {MAX_LIST_ROWS} methods. Table totals include all rows."));
    }
    let mut bad_names = 0;
    for rid in 1..=type_count {
        cancel.check()?;
        let row = tables.row(2, rid).expect("validated TypeDef row");
        let type_name = name(index(row.data, 4, tables.strings));
        let namespace_index = index(row.data, 4 + tables.strings, tables.strings);
        let namespace = name(namespace_index);
        bad_names +=
            usize::from(type_name.is_none() || (namespace_index != 0 && namespace.is_none()));
        metadata.types.push(ClrType {
            token: token(2, rid),
            source: row.span,
            flags: u32_le(row.data, 0),
            name: type_name,
            namespace,
            qualified_name: None,
            enclosing_type: None,
        });
    }
    qualify_types(&tables, &mut metadata.types, warnings, cancel)?;
    let owners = method_owners(&tables, method_count, warnings, cancel)?;
    let mut bad_signatures = 0;
    let mut bad_bodies = 0;
    let mut incomplete_exceptions = 0;
    let mut exception_budget = exceptions::MAX_CLAUSES;
    for (row_index, owner) in owners.into_iter().enumerate() {
        cancel.check()?;
        let rid = row_index + 1;
        let row = tables.row(6, rid).expect("validated MethodDef row");
        let rva = u32_le(row.data, 0);
        let implementation_flags = u16_le(row.data, 4);
        let kind = match implementation_flags & 3 {
            0 => ClrMethodKind::Il,
            1 => ClrMethodKind::Native,
            2 => ClrMethodKind::OptimizedIl,
            _ => ClrMethodKind::Runtime,
        };
        let method_name = name(index(row.data, 8, tables.strings));
        bad_names += usize::from(method_name.is_none());
        let signature = blobs
            .and_then(|heap| blob(heap, index(row.data, 8 + tables.strings, tables.blobs)))
            .map(|(span, _)| span);
        bad_signatures += usize::from(signature.is_none());
        let il = if rva != 0 && kind == ClrMethodKind::Il && implementation_flags & 4 == 0 {
            let mut body = il_body(image, rva);
            bad_bodies += usize::from(body.is_none());
            if let Some(il) = body.as_mut().filter(|il| il.more_sections) {
                let complete = exceptions::read(image, &tables, il, &mut exception_budget, cancel)?;
                il.exception_sections_complete = Some(complete);
                incomplete_exceptions += usize::from(!complete);
            }
            body
        } else {
            None
        };
        metadata.methods.push(ClrMethod {
            token: token(6, rid),
            source: row.span,
            rva,
            flags: u16_le(row.data, 6),
            implementation_flags,
            kind,
            name: method_name,
            declaring_type: owner,
            signature,
            il,
        });
    }
    if bad_names != 0 || bad_signatures != 0 || bad_bodies != 0 {
        warnings.push(format!("CLR listing has {bad_names} unavailable names or namespaces, {bad_signatures} unbacked signatures, and {bad_bodies} invalid or unbacked IL bodies."));
    }
    if incomplete_exceptions != 0 {
        warnings.push(format!("CLR exception sections are incomplete for {incomplete_exceptions} methods due to invalid or unsupported data or a listing limit."));
    }
    Ok(())
}

fn assembly_references(
    tables: &Tables<'_>,
    strings: Option<Region<'_>>,
    blobs: Option<Region<'_>>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<ClrAssemblyReference>, Cancelled> {
    const PUBLIC_KEY_FLAG: u32 = 1;
    let total = tables.count(ASSEMBLY_REF_TABLE);
    let count = total.min(MAX_ASSEMBLY_REFERENCES);
    if count < total {
        warnings.push(format!("CLR AssemblyRef lists {count} of {total} rows."));
    }
    let mut references = Vec::with_capacity(count);
    let mut incomplete = 0;
    let name_offset = 12 + tables.blobs;
    let culture_offset = name_offset + tables.strings;
    let hash_offset = culture_offset + tables.strings;
    for rid in 1..=count {
        cancel.check()?;
        let row = tables
            .row(ASSEMBLY_REF_TABLE, rid)
            .expect("validated AssemblyRef row");
        let flags = u32_le(row.data, 8);
        let name = read_name(strings, index(row.data, name_offset, tables.strings));
        let culture_index = index(row.data, culture_offset, tables.strings);
        let culture = read_name(strings, culture_index);
        let key_index = index(row.data, 12, tables.blobs);
        let key = blobs.and_then(|heap| blob(heap, key_index));
        let is_token = flags & PUBLIC_KEY_FLAG == 0;
        let public_key_token = key
            .filter(|_| is_token)
            .and_then(|(_, bytes)| <[u8; 8]>::try_from(bytes).ok())
            .map(|bytes| format!("{:016x}", u64::from_be_bytes(bytes)));
        let hash_index = index(row.data, hash_offset, tables.blobs);
        let hash_value = blobs
            .and_then(|heap| blob(heap, hash_index))
            .map(|(span, _)| span);
        incomplete += usize::from(
            name.is_none()
                || (culture_index != 0 && culture.is_none())
                || (key_index != 0 && (key.is_none() || (is_token && public_key_token.is_none())))
                || (hash_index != 0 && hash_value.is_none()),
        );
        references.push(ClrAssemblyReference {
            token: token(ASSEMBLY_REF_TABLE as u32, rid),
            source: row.span,
            version: [0, 2, 4, 6].map(|offset| u16_le(row.data, offset)),
            flags,
            name,
            culture,
            public_key_or_token: key.map(|(span, _)| span),
            public_key_token,
            hash_value,
        });
    }
    if incomplete != 0 {
        warnings.push(format!("CLR AssemblyRef found unavailable names or blobs or invalid public key token lengths in {incomplete} of {count} listed rows."));
    }
    Ok(references)
}

fn manifest_resources(
    tables: &Tables<'_>,
    strings: Option<Region<'_>>,
    resources: Option<Region<'_>>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<ClrManifestResource>, Cancelled> {
    const MANIFEST_RESOURCE: usize = 0x28;
    const MAX_RESOURCES: usize = 4096;
    let total = tables.count(MANIFEST_RESOURCE);
    let count = total.min(MAX_RESOURCES);
    if count < total {
        warnings.push(format!(
            "CLR ManifestResource lists {count} of {total} rows."
        ));
    }
    let mut incomplete = 0;
    let mut result = Vec::with_capacity(count);
    for rid in 1..=count {
        cancel.check()?;
        let row = tables
            .row(MANIFEST_RESOURCE, rid)
            .expect("validated ManifestResource row");
        let offset = u32_le(row.data, 0);
        let name = read_name(strings, index(row.data, 8, tables.strings));
        let implementation = index(row.data, 8 + tables.strings, tables.implementation_width());
        let storage = if implementation == 0 {
            let at = offset as usize;
            let prefix = resources.and_then(|region| region.part(at, 4));
            let declared_bytes = prefix.map(|part| u32_le(part.data, 0));
            let payload = declared_bytes
                .and_then(|size| resources?.part(at.checked_add(4)?, size as usize))
                .map(|part| part.span);
            ClrResourceStorage::Embedded {
                length_prefix: prefix.map(|part| part.span),
                declared_bytes,
                payload,
            }
        } else {
            let target = match implementation & 3 {
                0 => Some((0x26, 4)), // File
                1 => Some((ASSEMBLY_REF_TABLE, 12 + tables.blobs)),
                _ => None,
            };
            let target_rid = implementation >> 2;
            target
                .and_then(|(table, name_offset)| {
                    let row = tables.row(table, target_rid)?;
                    Some(ClrResourceStorage::External {
                        token: token(table as u32, target_rid),
                        source: row.span,
                        name: read_name(strings, index(row.data, name_offset, tables.strings)),
                    })
                })
                .unwrap_or(ClrResourceStorage::Invalid {
                    coded_index: implementation as u32,
                })
        };
        let backed = match &storage {
            ClrResourceStorage::Embedded {
                declared_bytes,
                payload,
                ..
            } => *declared_bytes == Some(0) || payload.is_some(),
            ClrResourceStorage::External { name, .. } => name.is_some(),
            ClrResourceStorage::Invalid { .. } => false,
        };
        incomplete += usize::from(name.is_none() || !backed);
        result.push(ClrManifestResource {
            token: token(MANIFEST_RESOURCE as u32, rid),
            source: row.span,
            offset,
            flags: u32_le(row.data, 4),
            name,
            storage,
        });
    }
    if incomplete != 0 {
        warnings.push(format!(
            "CLR ManifestResource found unavailable names, invalid references, or unbacked data in {incomplete} of {count} listed rows."
        ));
    }
    Ok(result)
}

fn token(table: u32, rid: usize) -> u32 {
    (table << 24) | rid as u32
}

fn pinvoke_imports(
    tables: &Tables<'_>,
    strings: Option<Region<'_>>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<ClrPInvokeImport>, Cancelled> {
    const METHOD_DEF: usize = 6;
    const MODULE_REF: usize = 26;
    const PINVOKE_IMPL: u16 = 0x2000;
    let total = tables.count(IMPL_MAP_TABLE);
    let count = total.min(MAX_PINVOKE_IMPORTS);
    if count < total {
        warnings.push(format!("CLR ImplMap lists {count} of {total} rows."));
    }
    let member_width = tables.member_forwarded_width();
    let name_offset = 2 + member_width;
    let scope_offset = name_offset + tables.strings;
    let target = |table, rid, row: Region<'_>, offset| ClrPInvokeTarget {
        token: token(table as u32, rid),
        source: row.span,
        name: read_name(strings, index(row.data, offset, tables.strings)),
    };
    let mut imports = Vec::with_capacity(count);
    let mut seen_methods = HashSet::with_capacity(count);
    let mut incomplete = 0;
    let mut duplicates = 0;
    for rid in 1..=count {
        cancel.check()?;
        let row = tables
            .row(IMPL_MAP_TABLE, rid)
            .expect("validated ImplMap row");
        let member = index(row.data, 2, member_width);
        let method_row = (member & 1 == 1)
            .then(|| tables.row(METHOD_DEF, member >> 1))
            .flatten();
        let method = method_row.map(|row| target(METHOD_DEF, member >> 1, row, 8));
        if let Some(method) = &method {
            duplicates += usize::from(!seen_methods.insert(method.token));
        }
        let scope = index(row.data, scope_offset, tables.index_width(MODULE_REF));
        let module = tables
            .row(MODULE_REF, scope)
            .map(|row| target(MODULE_REF, scope, row, 0));
        let import_name = read_name(strings, index(row.data, name_offset, tables.strings));
        incomplete += usize::from(
            !method_row.is_some_and(|row| u16_le(row.data, 6) & PINVOKE_IMPL != 0)
                || method.as_ref().is_none_or(|method| method.name.is_none())
                || module.as_ref().is_none_or(|module| module.name.is_none())
                || import_name.is_none(),
        );
        imports.push(ClrPInvokeImport {
            token: token(IMPL_MAP_TABLE as u32, rid),
            source: row.span,
            flags: u16_le(row.data, 0),
            method,
            module,
            import_name,
        });
    }
    if incomplete != 0 {
        warnings.push(format!(
            "CLR ImplMap found invalid or incomplete declarations in {incomplete} of {count} listed rows."
        ));
    }
    if duplicates != 0 {
        warnings.push(format!(
            "CLR ImplMap found {duplicates} repeated managed method mappings in the listed rows."
        ));
    }
    Ok(imports)
}

fn index(data: &[u8], offset: usize, width: usize) -> usize {
    if width == 4 {
        u32_le(data, offset) as usize
    } else {
        usize::from(u16_le(data, offset))
    }
}

fn read_name(heap: Option<Region<'_>>, offset: usize) -> Option<ClrName> {
    if offset == 0 {
        return None;
    }
    let heap = heap?;
    let bytes = heap
        .data
        .get(offset..heap.data.len().min(offset.checked_add(MAX_LABEL + 1)?))?;
    let text = label(bytes)?;
    if text.is_empty() {
        return None;
    }
    Some(ClrName {
        text: text.into(),
        source: heap.part(offset, text.len() + 1)?.span,
    })
}

fn guid(data: &[u8]) -> String {
    let tail = u64::from_be_bytes(data[8..16].try_into().expect("GUID tail"));
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        u32_le(data, 0),
        u16_le(data, 4),
        u16_le(data, 6),
        tail >> 48,
        tail & 0xffff_ffff_ffff
    )
}

fn blob(heap: Region<'_>, offset: usize) -> Option<(Span, &[u8])> {
    if offset == 0 {
        return None;
    }
    let bytes = heap.data.get(offset..)?;
    let first = *bytes.first()?;
    let (prefix, size) = match first {
        0..=0x7f => (1, usize::from(first)),
        0x80..=0xbf => (
            2,
            usize::from(u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?) & 0x3fff),
        ),
        0xc0..=0xdf => (
            4,
            (u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) & 0x1fff_ffff) as usize,
        ),
        _ => return None,
    };
    if size == 0 {
        return None;
    }
    let item = heap.part(offset, prefix + size)?;
    Some((item.span, &item.data[prefix..]))
}

fn qualify_types(
    tables: &Tables<'_>,
    types: &mut [ClrType],
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let count = tables.count(41);
    if count > MAX_RELATION_ROWS {
        warnings.push("CLR nested type relationships exceeded the 65,536-row budget.".into());
        return Ok(());
    }
    let mut parents: Vec<Option<usize>> = vec![None; types.len()];
    let mut malformed = false;
    let width = tables.index_width(2);
    for rid in 1..=count {
        cancel.check()?;
        let row = tables.row(41, rid).expect("validated NestedClass row");
        let nested = index(row.data, 0, width);
        let outer = index(row.data, width, width);
        if !(1..=tables.count(2)).contains(&nested) || !(1..=tables.count(2)).contains(&outer) {
            malformed = true;
        } else if let Some(parent) = parents.get_mut(nested - 1) {
            if nested == outer || parent.is_some() {
                // Zero is an invalid marker, so neither competing row becomes authoritative.
                *parent = Some(0);
                malformed = true;
            } else {
                *parent = Some(outer);
            }
        }
    }
    for current in 0..types.len() {
        cancel.check()?;
        let qualified = qualified_name(current, types, &parents);
        if let Some(parent) = parents[current].filter(|&parent| parent != 0) {
            if qualified.is_some() || parent > types.len() {
                types[current].enclosing_type = Some(token(2, parent));
            } else {
                malformed = true;
            }
        } else if types[current].flags & 7 >= 2 {
            malformed = true;
        }
        types[current].qualified_name = qualified;
    }
    if malformed {
        warnings.push("CLR contains malformed, ambiguous, or unresolved nested type names.".into());
    }
    Ok(())
}

fn qualified_name(start: usize, types: &[ClrType], parents: &[Option<usize>]) -> Option<String> {
    let mut chain = Vec::new();
    let mut current = start;
    loop {
        if chain.len() == MAX_NESTING || chain.contains(&current) {
            return None;
        }
        chain.push(current);
        let ty = types.get(current)?;
        let flags = ty.flags & 7;
        match parents[current] {
            None if flags < 2 => break,
            Some(parent) if flags >= 2 => current = parent.checked_sub(1)?,
            _ => return None,
        }
    }
    let mut chain = chain.into_iter().rev();
    let outer = &types[chain.next()?];
    let mut full = String::new();
    if let Some(namespace) = &outer.namespace {
        full.push_str(&namespace.text);
        full.push('.');
    }
    full.push_str(&outer.name.as_ref()?.text);
    for nested in chain {
        full.push('+');
        full.push_str(&types[nested].name.as_ref()?.text);
        if full.len() > MAX_QUALIFIED_NAME {
            return None;
        }
    }
    (full.len() <= MAX_QUALIFIED_NAME).then_some(full)
}

fn method_owners(
    tables: &Tables<'_>,
    output_count: usize,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<Option<u32>>, Cancelled> {
    let mut owners = vec![None; output_count];
    if output_count == 0 {
        return Ok(owners);
    }
    let list_table = tables.list_table(5, 6);
    let last = tables.count(list_table) + 1;
    let type_count = tables.count(2);
    if type_count > MAX_RELATION_ROWS || (list_table == 5 && last > MAX_RELATION_ROWS + 1) {
        warnings.push("CLR method ownership exceeded the 65,536-row relationship budget.".into());
        return Ok(owners);
    }
    let mut claims = Vec::with_capacity(type_count + 1);
    let (at, width) = tables.type_method_column();
    for rid in 1..=type_count {
        cancel.check()?;
        let row = tables.row(2, rid).expect("validated TypeDef row");
        claims.push(index(row.data, at, width));
    }
    claims.push(last);
    if claims[0] != 1
        || claims.windows(2).any(|pair| pair[0] > pair[1])
        || last != tables.count(6) + 1
    {
        warnings.push("CLR TypeDef method lists have invalid bounds or ordering.".into());
        return Ok(owners);
    }
    let mut seen = if list_table == 5 {
        vec![false; last]
    } else {
        Vec::new()
    };
    for (type_index, pair) in claims.windows(2).enumerate() {
        cancel.check()?;
        let owner = token(2, type_index + 1);
        if list_table == 6 {
            let end = (pair[1] - 1).min(output_count);
            let start = (pair[0] - 1).min(end);
            owners[start..end].fill(Some(owner));
            continue;
        }
        for rid in pair[0]..pair[1] {
            cancel.check()?;
            let row = tables.row(5, rid).expect("validated MethodPtr row");
            let method = index(row.data, 0, tables.index_width(6));
            if !(1..last).contains(&method) || std::mem::replace(&mut seen[method], true) {
                warnings.push("CLR MethodPtr table does not uniquely map MethodDef rows.".into());
                owners.fill(None);
                return Ok(owners);
            }
            if let Some(slot) = owners.get_mut(method - 1) {
                *slot = Some(owner);
            }
        }
    }
    Ok(owners)
}

fn il_body(image: &Image<'_>, rva: u32) -> Option<IlBody> {
    let first = *image.read(rva, 1)?.0.first()?;
    let (header_size, code_size, max_stack, flags, local_signature_token) = match first & 3 {
        2 => (1, u32::from(first >> 2), 8, 0, 0),
        3 if rva.is_multiple_of(4) => {
            let (data, _) = image.read(rva, 12)?;
            let info = u16_le(data, 0);
            let size = usize::from(info >> 12) * 4;
            if size < 12 {
                return None;
            }
            (
                size,
                u32_le(data, 4),
                u16_le(data, 2),
                info,
                u32_le(data, 8),
            )
        }
        _ => return None,
    };
    let (_, span) = image.read(rva, header_size.checked_add(code_size as usize)?)?;
    let header = Span {
        size: header_size,
        ..span
    };
    let code = (code_size != 0).then(|| Span {
        rva: rva.checked_add(header_size as u32),
        size: code_size as usize,
        file_offset: span.file_offset + header_size,
    });
    Some(IlBody {
        header,
        code,
        code_size,
        max_stack,
        init_locals: flags & 0x10 != 0,
        local_signature_token,
        more_sections: flags & 8 != 0,
        exception_clauses: Vec::new(),
        exception_sections_complete: None,
    })
}
