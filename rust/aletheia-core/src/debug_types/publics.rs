use super::{BoundedSource, Error, MAX_SYMBOLS, open_matched};
use crate::cancellation::Cancellation;
use crate::pe::{
    PeInfo,
    codeview::{Rsds, mapped_offset},
};
use pdb::{FallibleIterator, PDB};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_PUBLIC_RECORDS: usize = 16_384;
const MAX_NAME_BYTES: usize = 512;

pub(super) fn name_agrees_at<'pdb>(
    pdb: &mut PDB<'pdb, BoundedSource<'pdb>>,
    rva: u32,
    procedure_name: &[u8],
    cancel: Cancellation<'_>,
) -> Result<bool, Error> {
    cancel.check()?;
    let addresses = pdb.address_map()?;
    let table = pdb.global_symbols()?;
    let mut records = table.iter();
    let mut examined = 0usize;
    while let Some(symbol) = records.next()? {
        examined += 1;
        if examined.is_multiple_of(256) {
            cancel.check()?;
        }
        if examined > MAX_SYMBOLS {
            return Err(Error::SymbolLimit);
        }
        if matches!(symbol.raw_kind(), 0x110e | 0x1009)
            && let pdb::SymbolData::Public(public) = symbol.parse()?
            && public
                .offset
                .to_rva(&addresses)
                .is_some_and(|address| address.0 == rva)
            && public.name.as_bytes() != procedure_name
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSymbols {
    pub identity: Rsds,
    pub pdb_sha256: String,
    pub pdb_linker_age: u32,
    pub functions: Vec<PublicFunction>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicFunction {
    pub rva: u32,
    pub file_offset: usize,
    pub symbols: Vec<PublicSymbol>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSymbol {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<crate::symbols::DemangledName>,
    /// Byte offset of this record in the PDB global symbol records stream.
    pub record_offset: u32,
    pub pdb_section: u16,
    pub pdb_offset: u32,
}

pub(crate) fn read(
    pe_bytes: &[u8],
    pe: &PeInfo,
    pdb_bytes: &[u8],
    cancel: Cancellation<'_>,
) -> Result<PublicSymbols, Error> {
    cancel.check()?;
    let (mut pdb, _, matched) = open_matched(pe_bytes, pe, pdb_bytes)?;
    let addresses = pdb.address_map()?;
    let table = pdb.global_symbols()?;
    let mut symbols = table.iter();
    let mut functions = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut examined = 0;
    let mut retained = 0;
    let mut unmapped = 0;
    let mut invalid_names = 0;
    while let Some(symbol) = symbols.next()? {
        cancel.check()?;
        examined += 1;
        if examined > MAX_SYMBOLS {
            warnings.push(format!(
                "PDB symbol scan reached the {MAX_SYMBOLS}-record budget."
            ));
            break;
        }
        if !matches!(symbol.raw_kind(), 0x110e | 0x1009) {
            continue;
        }
        let pdb::SymbolData::Public(public) = symbol.parse()? else {
            continue;
        };
        if !public.function {
            continue;
        }
        let Some((rva, file_offset)) = public.offset.to_rva(&addresses).and_then(|address| {
            let rva = address.0;
            pe.sections
                .iter()
                .any(|section| section.executable && section.contains_rva(rva))
                .then(|| mapped_offset(pe_bytes, pe, rva, 1))
                .flatten()
                .map(|offset| (rva, offset))
        }) else {
            unmapped += 1;
            continue;
        };
        let raw = public.name.as_bytes();
        let name = std::str::from_utf8(raw).ok().filter(|name| {
            !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.chars().any(char::is_control)
        });
        let Some(name) = name else {
            invalid_names += 1;
            continue;
        };
        if retained == MAX_PUBLIC_RECORDS {
            warnings.push(format!(
                "PDB public function output reached the {MAX_PUBLIC_RECORDS}-record budget."
            ));
            break;
        }
        retained += 1;
        functions
            .entry(rva)
            .or_insert_with(|| PublicFunction {
                rva,
                file_offset,
                symbols: Vec::new(),
            })
            .symbols
            .push(PublicSymbol {
                name: name.into(),
                demangled: crate::symbols::demangle(name),
                record_offset: symbol.index().0,
                pdb_section: public.offset.section,
                pdb_offset: public.offset.offset,
            });
    }
    if unmapped != 0 || invalid_names != 0 {
        warnings.push(format!("PDB skipped {unmapped} unmapped public functions and {invalid_names} invalid or oversized names."));
    }
    let functions = functions
        .into_values()
        .map(|mut function| {
            function.symbols.sort_unstable_by(|a, b| {
                (&a.name, a.record_offset).cmp(&(&b.name, b.record_offset))
            });
            function.symbols.dedup_by(|a, b| a.name == b.name);
            function
        })
        .collect();
    let mut hash = Sha256::new();
    for chunk in pdb_bytes.chunks(64 * 1024) {
        cancel.check()?;
        hash.update(chunk);
    }
    Ok(PublicSymbols {
        identity: matched.identity,
        pdb_sha256: format!("{:x}", hash.finalize()),
        pdb_linker_age: matched.linker_age,
        functions,
        warnings,
    })
}
