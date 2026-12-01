use super::{ClrTable, Region};
use crate::pe::{u32_le, u64_le};

const NAMES: [&str; 45] = [
    "Module",
    "TypeRef",
    "TypeDef",
    "FieldPtr",
    "Field",
    "MethodPtr",
    "MethodDef",
    "ParamPtr",
    "Param",
    "InterfaceImpl",
    "MemberRef",
    "Constant",
    "CustomAttribute",
    "FieldMarshal",
    "DeclSecurity",
    "ClassLayout",
    "FieldLayout",
    "StandAloneSig",
    "EventMap",
    "EventPtr",
    "Event",
    "PropertyMap",
    "PropertyPtr",
    "Property",
    "MethodSemantics",
    "MethodImpl",
    "ModuleRef",
    "TypeSpec",
    "ImplMap",
    "FieldRVA",
    "ENCLog",
    "ENCMap",
    "Assembly",
    "AssemblyProcessor",
    "AssemblyOS",
    "AssemblyRef",
    "AssemblyRefProcessor",
    "AssemblyRefOS",
    "File",
    "ExportedType",
    "ManifestResource",
    "NestedClass",
    "GenericParam",
    "MethodSpec",
    "GenericParamConstraint",
];

pub(super) struct Tables<'a> {
    pub(super) strings: usize,
    pub(super) guids: usize,
    pub(super) blobs: usize,
    valid: u64,
    counts: [u32; NAMES.len()],
    bounds: [(usize, usize); NAMES.len()],
    region: Region<'a>,
}

impl<'a> Tables<'a> {
    pub(super) fn read(region: Region<'a>, optimized: bool) -> Result<Self, &'static str> {
        let header = region.data.get(..24).ok_or("truncated tables header")?;
        if !matches!((header[4], header[5]), (1 | 2, 0)) {
            return Err("unsupported tables stream version");
        }
        let flags = header[6];
        let valid = u64_le(header, 8);
        if valid >> NAMES.len() != 0 {
            return Err("unsupported metadata table identifier");
        }
        if optimized
            && [3, 5, 7, 19, 22]
                .into_iter()
                .any(|id| valid & (1 << id) != 0)
        {
            return Err("pointer tables in an optimized #~ stream");
        }
        let mut tables = Self {
            strings: heap_width(flags, 1),
            guids: heap_width(flags, 2),
            blobs: heap_width(flags, 4),
            valid,
            counts: [0; NAMES.len()],
            bounds: [(0, 0); NAMES.len()],
            region,
        };
        let mut cursor = 24;
        for id in 0..NAMES.len() {
            if tables.has(id) {
                let field = region
                    .data
                    .get(cursor..cursor + 4)
                    .ok_or("truncated table row counts")?;
                tables.counts[id] = u32_le(field, 0);
                if tables.counts[id] > 0x00ff_ffff {
                    return Err("table row count exceeds the metadata token range");
                }
                cursor += 4;
            }
        }
        if flags & 0x40 != 0 {
            // Some producers set the legacy ExtraData flag in the heap sizes byte.
            cursor += 4;
        }
        if cursor > region.data.len() {
            return Err("truncated tables header extension");
        }
        for id in 0..NAMES.len() {
            if tables.has(id) {
                let width = tables.row_width(id);
                tables.bounds[id] = (cursor, width);
                let bytes = (tables.counts[id] as usize)
                    .checked_mul(width)
                    .ok_or("table size overflow")?;
                cursor = cursor.checked_add(bytes).ok_or("table end overflow")?;
                if cursor > region.data.len() {
                    return Err("table rows exceed the tables stream");
                }
            }
        }
        Ok(tables)
    }

    pub(super) fn has(&self, id: usize) -> bool {
        self.valid & (1 << id) != 0
    }

    pub(super) fn count(&self, id: usize) -> usize {
        self.counts[id] as usize
    }

    pub(super) fn list(&self) -> Vec<ClrTable> {
        NAMES
            .iter()
            .enumerate()
            .filter(|&(id, _)| self.has(id))
            .map(|(id, &name)| {
                let (start, width) = self.bounds[id];
                ClrTable {
                    id: id as u8,
                    name: name.into(),
                    rows: self.counts[id],
                    row_bytes: width,
                    source: self
                        .region
                        .part(start, self.count(id) * width)
                        .map(|part| part.span),
                }
            })
            .collect()
    }

    pub(super) fn row(&self, id: usize, rid: usize) -> Option<Region<'a>> {
        if !(1..=self.count(id)).contains(&rid) {
            return None;
        }
        let (start, width) = self.bounds[id];
        self.region.part(start + (rid - 1) * width, width)
    }

    pub(super) fn index_width(&self, id: usize) -> usize {
        if self.counts[id] >= 1 << 16 { 4 } else { 2 }
    }

    pub(super) fn list_table(&self, pointer: usize, target: usize) -> usize {
        if self.counts[pointer] != 0 {
            pointer
        } else {
            target
        }
    }

    pub(super) fn coded(&self, tags: u8, tables: &[usize]) -> usize {
        if tables.iter().any(|&id| self.counts[id] >= 1 << (16 - tags)) {
            4
        } else {
            2
        }
    }

    pub(super) fn type_method_column(&self) -> (usize, usize) {
        let field = self.index_width(3).max(self.index_width(4));
        let method = self.index_width(5).max(self.index_width(6));
        (
            4 + self.strings * 2 + self.coded(2, &[2, 1, 27]) + field,
            method,
        )
    }

    pub(super) fn member_forwarded_width(&self) -> usize {
        self.coded(1, &[4, 6])
    }

    pub(super) fn implementation_width(&self) -> usize {
        self.coded(2, &[38, 35, 39])
    }

    fn row_width(&self, id: usize) -> usize {
        let ix = |table| self.index_width(table);
        let list = |pointer, target| ix(pointer).max(ix(target));
        let coded = |tags, tables: &[usize]| self.coded(tags, tables);
        let type_ref = || coded(2, &[2, 1, 27]);
        let method_ref = || coded(1, &[6, 10]);
        let (s, g, b) = (self.strings, self.guids, self.blobs);
        match id {
            0 => 2 + s + 3 * g,
            1 => coded(2, &[0, 26, 35, 1]) + 2 * s,
            2 => {
                let (offset, width) = self.type_method_column();
                offset + width
            }
            3 => ix(4),
            4 => 2 + s + b,
            5 => ix(6),
            6 => 8 + s + b + list(7, 8),
            7 => ix(8),
            8 => 4 + s,
            9 => ix(2) + type_ref(),
            10 => coded(3, &[2, 1, 26, 6, 27]) + s + b,
            11 => 2 + coded(2, &[4, 8, 23]) + b,
            12 => {
                coded(
                    5,
                    &[
                        6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42,
                        44, 43,
                    ],
                ) + coded(3, &[6, 10])
                    + b
            }
            13 => coded(1, &[4, 8]) + b,
            14 => 2 + coded(2, &[2, 6, 32]) + b,
            15 => 6 + ix(2),
            16 => 4 + ix(4),
            17 => b,
            18 => ix(2) + list(19, 20),
            19 => ix(20),
            20 => 2 + s + type_ref(),
            21 => ix(2) + list(22, 23),
            22 => ix(23),
            23 => 2 + s + b,
            24 => 2 + ix(6) + coded(1, &[20, 23]),
            25 => ix(2) + 2 * method_ref(),
            26 => s,
            27 => b,
            28 => 2 + self.member_forwarded_width() + s + ix(26),
            29 => 4 + ix(4),
            30 | 31 => {
                if id == 30 {
                    8
                } else {
                    4
                }
            }
            32 => 16 + b + 2 * s,
            33 => 4,
            34 => 12,
            35 => 12 + 2 * b + 2 * s,
            36 => 4 + ix(35),
            37 => 12 + ix(35),
            38 => 4 + s + b,
            39 => 8 + 2 * s + self.implementation_width(),
            40 => 8 + s + self.implementation_width(),
            41 => 2 * ix(2),
            42 => 4 + coded(1, &[2, 6]) + s,
            43 => method_ref() + b,
            44 => ix(42) + type_ref(),
            _ => unreachable!("standard CLR table id"),
        }
    }
}

fn heap_width(flags: u8, bit: u8) -> usize {
    if flags & bit != 0 { 4 } else { 2 }
}
