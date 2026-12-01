//! A synthetic corpus WP5 fixture: a temporary repository with one program
//! (`p_one`, exports `alpha` and `beta`) built by the two ordinary-code
//! recipe ids, and its "built" files written by hand: a DLL from
//! `pe_builder`, an MSF 7.00 PDB from the small writer below (DBI module
//! list, module symbols, C13 lines and SHA-256 file checksums, `/names`),
//! and a `/MAP` text in the MSVC linker's layout. [`Knobs`] change one fact
//! of one source at a time, so each cross-check can be shown to refuse.
//!
//! [`build_with_data`] adds the truth-objects layout ([`DataKnobs`]): a
//! `.rdata` section with one relocated pointer, a writable `.data` section
//! (with a `.bss` tail) holding typed objects, a function-local static, a
//! string literal, and runtime variables, a `.reloc` section, the PDB's
//! global symbol stream and TPI type stream, and the MAP's section group
//! table and data symbols. [`build`] leaves all of it out, byte for byte as
//! before.
//!
//! The PDB writer follows the layout LLVM documents (`llvm/docs/PDB/*.rst`),
//! not the reader under test.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::pe_builder::{CODE, DATA, PeBuilder, RDATA};

pub const IMAGE_BASE: u64 = 0x1_8000_0000;
pub const BLOCK: usize = 512;
pub const S_GPROC32: u16 = 0x1110;
pub const S_LPROC32: u16 = 0x110f;
pub const S_LDATA32: u16 = 0x110c;
pub const S_GDATA32: u16 = 0x110d;
/// Type indices of [`default_types`].
pub const T_TABLE: u32 = 0x1000;
pub const T_POINTER: u32 = 0x1001;
pub const T_FIELDS: u32 = 0x1002;
pub const T_REC_FORWARD: u32 = 0x1003;
pub const T_REC: u32 = 0x1004;
pub const T_CONST_POINTER: u32 = 0x1005;
/// Simple types: `int`, `unsigned int`, `unsigned __int64`, 64-bit `void *`.
pub const T_INT4: u32 = 0x74;
pub const T_UINT4: u32 = 0x75;
pub const T_UQUAD: u32 = 0x23;
pub const T_64PVOID: u32 = 0x603;
const S_END: u16 = 0x0006;
const S_SEPCODE: u16 = 0x1132;

pub const SOURCE: &str = "test-corpus/programs/p_one/src/one.c";
/// Line 3 declares `alpha` (its `{` is on line 4); line 8 declares `beta`
/// with the `{` on the same line.
pub const SOURCE_TEXT: &str = "/* SPDX-License-Identifier: MIT */\n\
#include <stdint.h>\n\
int alpha(int x)\n\
{\n\
    return x + 1;\n\
}\n\
\n\
int beta(int x) {\n\
    return x - 1;\n\
}\n";

/// One temporary repository, removed on drop.
pub struct Repo(pub PathBuf);

impl Repo {
    pub fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("aletheia-corpus-wp5-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        let repo = Self(fs::canonicalize(&path).unwrap());
        repo.populate();
        repo
    }

    pub fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }

    fn populate(&self) {
        for (id, level) in [("msvc-od-ord", "/Od"), ("msvc-o2-ord", "/O2")] {
            let recipe = serde_json::json!({
                "format": "aletheia.recipe", "version": 1, "id": id, "tier": "A",
                "target": {"format": "pe", "arch": "x64"},
                "toolchain": {"kind": "msvc", "min_version": "14.44",
                              "flags": ["/nologo", "/c", level, "/Z7"]},
                "link_flags": ["/DLL", "/MAP", "/PDB:{stem}.pdb"],
                "deterministic": true, "produces_pdb": true, "needs_network": false
            });
            self.write(
                &format!("test-corpus/recipes/{id}.json"),
                &serde_json::to_vec_pretty(&recipe).unwrap(),
            );
        }
        let int = serde_json::json!({"kind": "int", "bits": 32, "signed": true});
        let export = |name: &str, line: u32| {
            serde_json::json!({
                "name": name,
                "signature": {"params": [int.clone()], "returns": int.clone()},
                "oracle": true,
                "source": {"path": SOURCE, "line": line},
                "family": "gap_integer"
            })
        };
        let program = serde_json::json!({
            "format": "aletheia.program", "version": 1, "id": "p_one", "license": "MIT",
            "language": "c", "sources": [SOURCE], "execution": "oracle",
            "exports": [export("alpha", 3), export("beta", 8)],
            "recipes": ["msvc-od-ord", "msvc-o2-ord"]
        });
        self.write(
            "test-corpus/programs/p_one/program.json",
            &serde_json::to_vec_pretty(&program).unwrap(),
        );
        self.write(SOURCE, SOURCE_TEXT.as_bytes());
        self.write(
            "test-corpus/vendor/p_one/selection.json",
            b"{\"draft\": true}\n",
        );
        self.write(
            "test-corpus/vendor/p_one/upstream/one.h",
            b"int alpha(int);\n",
        );
        self.write("test-corpus/plans/p_one/inputs.json", b"{\"plan\": 1}\n");
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One fact of one source per field.
#[derive(Debug, Clone)]
pub struct Knobs {
    pub alpha_kind: u16,
    pub alpha_pdb_offset: u32,
    pub alpha_length: u32,
    pub alpha_first_line: u32,
    pub alpha_lines: bool,
    /// `alpha` is defined in a module that is not a corpus object instead.
    pub alpha_in_crt_module: bool,
    /// `alpha` is also defined, as a global, in a second corpus module.
    pub alpha_twice: bool,
    pub alpha_separated: Option<(u32, u32)>,
    pub map_alpha_offset: u32,
    /// The offset `alpha`'s MAP `Rva+Base` column is computed from, when it
    /// differs from `map_alpha_offset` (the `section:offset` column).
    pub map_alpha_rva_base_offset: Option<u32>,
    pub map_alpha_origin: &'static str,
    pub map_alpha_flags: &'static str,
    pub map_base: u64,
    pub checksum_matches: bool,
    pub recorded_path: &'static str,
    pub export_beta: bool,
    pub beta_offset: u32,
    pub pdata: Vec<(u32, u32)>,
    /// Extra DBI modules (`junk.obj`) that all name the corpus module's
    /// symbol stream.
    pub shared_stream_modules: usize,
    /// Extra DBI modules (`junk.obj`), each with its own stream whose block
    /// list is the corpus module stream's.
    pub aliased_stream_modules: usize,
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            alpha_kind: S_GPROC32,
            alpha_pdb_offset: 0,
            alpha_length: 0x10,
            alpha_first_line: 4,
            alpha_lines: true,
            alpha_in_crt_module: false,
            alpha_twice: false,
            alpha_separated: None,
            map_alpha_offset: 0,
            map_alpha_rva_base_offset: None,
            map_alpha_origin: "one.obj",
            map_alpha_flags: "f",
            map_base: IMAGE_BASE,
            checksum_matches: true,
            recorded_path: "C:\\work\\repo\\test-corpus\\programs\\p_one\\build\\..\\src\\one.c",
            export_beta: true,
            beta_offset: 0x20,
            pdata: vec![(0, 0x10)],
            shared_stream_modules: 0,
            aliased_stream_modules: 0,
        }
    }
}

/// The built files of the fixture.
pub struct Built {
    pub dll: Vec<u8>,
    pub pdb: Vec<u8>,
    pub map: Vec<u8>,
}

/// The truth-objects additions of [`build_with_data`]. Offsets are from
/// the start of `.data` unless named otherwise.
#[derive(Debug, Clone)]
pub struct DataKnobs {
    /// Types of `table` (`unsigned int[4]` at 0x00), `ptr` (`unsigned int
    /// *` at 0x10, relocated to `table + 4`), `rec` (a forward reference to
    /// `struct rec_t { int a; void *p; }` at 0x18, `p` relocated to the
    /// start of `.text`), and `alpha::count` (`int` at 0x28).
    pub table_type: u32,
    pub ptr_type: u32,
    pub rec_type: u32,
    pub count_type: u32,
    /// The value stored in `ptr` (default: the image address of
    /// `table + 4`).
    pub ptr_value: Option<u64>,
    /// The kind of `ptr`'s relocation entry (10, `DIR64`).
    pub relocation_kind: u16,
    /// Extra relocation blocks of one entry: `(page RVA, entry)`.
    pub extra_relocations: Vec<(u32, u16)>,
    /// `table`'s MAP `section:offset` offset and `Rva+Base` delta.
    pub table_map_offset: u32,
    pub table_rva_base_delta: u64,
    pub table_origin: &'static str,
    /// `rec`'s MAP origin (its PDB module is `one.obj`).
    pub rec_origin: &'static str,
    /// Whether the MAP lists `table` at all.
    pub map_table: bool,
    /// Length of the MAP's `.data` group (`.bss` follows it, 8 bytes).
    pub data_group_length: u32,
    /// Extra global-stream data symbols: `(kind, name, type, .data offset)`.
    pub extra_global_data: Vec<(u16, &'static str, u32, u32)>,
    /// The TPI records from index 0x1000.
    pub types: Vec<(u16, Vec<u8>)>,
    /// Little-endian words written over `.data` after it is laid out:
    /// `(offset, value)`.
    pub data_patches: Vec<(u32, u32)>,
    /// A quadword written over `.text`: `(offset, value)`.
    pub text_patch: Option<(u32, u64)>,
    /// Whether `rec.p` has its relocation.
    pub rec_relocated: bool,
}

impl Default for DataKnobs {
    fn default() -> Self {
        Self {
            table_type: T_TABLE,
            ptr_type: T_POINTER,
            rec_type: T_REC_FORWARD,
            count_type: T_INT4,
            ptr_value: None,
            relocation_kind: 10,
            extra_relocations: Vec::new(),
            table_map_offset: 0,
            table_rva_base_delta: 0,
            table_origin: "one.obj",
            rec_origin: "one.obj",
            map_table: true,
            data_group_length: 0x40,
            extra_global_data: Vec::new(),
            types: default_types(),
            data_patches: Vec::new(),
            text_patch: None,
            rec_relocated: true,
        }
    }
}

/// `LF_ARRAY` of 4 `unsigned int`, `LF_POINTER` to `unsigned int`, the
/// field list of `rec_t`, its forward reference and definition (by unique
/// name), and a `const` modifier of the pointer.
pub fn default_types() -> Vec<(u16, Vec<u8>)> {
    let mut array = Vec::new();
    array.extend_from_slice(&T_UINT4.to_le_bytes());
    array.extend_from_slice(&T_UQUAD.to_le_bytes());
    array.extend_from_slice(&16u16.to_le_bytes());
    array.push(0);
    let mut pointer = Vec::new();
    pointer.extend_from_slice(&T_UINT4.to_le_bytes());
    pointer.extend_from_slice(&(0x0c_u32 | (8 << 13)).to_le_bytes());
    let mut fields = Vec::new();
    for (name, kind, offset) in [("a", T_INT4, 0u16), ("p", T_64PVOID, 8)] {
        fields.extend_from_slice(&0x150d_u16.to_le_bytes());
        fields.extend_from_slice(&3u16.to_le_bytes());
        fields.extend_from_slice(&kind.to_le_bytes());
        fields.extend_from_slice(&offset.to_le_bytes());
        fields.extend_from_slice(name.as_bytes());
        fields.push(0);
        while !fields.len().is_multiple_of(4) {
            let pad = 4 - fields.len() % 4;
            fields.push(0xf0 | pad as u8);
        }
    }
    let record = |count: u16, property: u16, fields: u32, size: u16| {
        let mut body = Vec::new();
        body.extend_from_slice(&count.to_le_bytes());
        body.extend_from_slice(&property.to_le_bytes());
        body.extend_from_slice(&fields.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(b"rec_t .?AUrec_t@@ ");
        body
    };
    let mut modifier = Vec::new();
    modifier.extend_from_slice(&T_POINTER.to_le_bytes());
    modifier.extend_from_slice(&1u16.to_le_bytes());
    vec![
        (0x1503, array),
        (0x1002, pointer),
        (0x1203, fields),
        (0x1505, record(0, 0x0280, 0, 0)),
        (0x1505, record(2, 0x0200, T_FIELDS, 16)),
        (0x1001, modifier),
    ]
}

/// A TPI stream (V80 header) of `records`, the first at index 0x1000.
pub fn tpi_stream(records: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut data = Vec::new();
    for (kind, body) in records {
        let mut record = kind.to_le_bytes().to_vec();
        record.extend_from_slice(body);
        while !(record.len() + 2).is_multiple_of(4) {
            let pad = 4 - (record.len() + 2) % 4;
            record.push(0xf0 | pad as u8);
        }
        data.extend_from_slice(&(record.len() as u16).to_le_bytes());
        data.extend_from_slice(&record);
    }
    let mut stream = Vec::new();
    for value in [
        20_040_203u32,
        56,
        0x1000,
        0x1000 + records.len() as u32,
        data.len() as u32,
    ] {
        stream.extend_from_slice(&value.to_le_bytes());
    }
    stream.resize(56, 0);
    stream.extend_from_slice(&data);
    stream
}

/// One `S_GDATA32` or `S_LDATA32` record (length and kind included).
pub fn data_record(kind: u16, name: &str, type_index: u32, segment: u16, offset: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&type_index.to_le_bytes());
    body.extend_from_slice(&offset.to_le_bytes());
    body.extend_from_slice(&segment.to_le_bytes());
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    while !(body.len() + 4).is_multiple_of(4) {
        body.push(0);
    }
    let mut record = ((body.len() + 2) as u16).to_le_bytes().to_vec();
    record.extend_from_slice(&kind.to_le_bytes());
    record.extend_from_slice(&body);
    record
}

/// Section indices and RVAs of the data layout.
#[derive(Debug, Clone, Copy)]
pub struct DataLayout {
    pub rdata: u16,
    pub data: u16,
    pub rdata_rva: u32,
    pub data_rva: u32,
    pub reloc_rva: u32,
}

/// Where [`build_with_data`] puts the data sections for `knobs`.
pub fn data_layout(knobs: &Knobs) -> DataLayout {
    let first = if knobs.pdata.is_empty() { 2 } else { 3 };
    DataLayout {
        rdata: first,
        data: first + 1,
        rdata_rva: 0x1000 * u32::from(first),
        data_rva: 0x1000 * u32::from(first + 1),
        reloc_rva: 0x1000 * u32::from(first + 2),
    }
}

pub fn build(knobs: &Knobs) -> Built {
    build_with(knobs, None)
}

/// [`build`] plus the truth-objects layout of `data`.
pub fn build_with_data(knobs: &Knobs, data: &DataKnobs) -> Built {
    build_with(knobs, Some(data))
}

fn build_with(knobs: &Knobs, data: Option<&DataKnobs>) -> Built {
    let layout = data_layout(knobs);
    // DLL: .text at RVA 0x1000 (section 1), .pdata after it.
    let mut builder = PeBuilder::pe32_plus();
    builder.image_base(IMAGE_BASE).dll();
    let mut code = vec![0xcc; 0x40];
    if let Some((offset, value)) = data.and_then(|data| data.text_patch) {
        let at = offset as usize;
        code[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let text = builder.section(".text", &code, CODE);
    let text_rva = 0x1000u32;
    let mut pdata = Vec::new();
    for &(begin, end) in &knobs.pdata {
        pdata.extend_from_slice(&(text_rva + begin).to_le_bytes());
        pdata.extend_from_slice(&(text_rva + end).to_le_bytes());
        pdata.extend_from_slice(&0x3000u32.to_le_bytes());
    }
    if !pdata.is_empty() {
        let section = builder.section(".pdata", &pdata, RDATA);
        builder.directory(3, section, 0, pdata.len() as u32);
    }
    if let Some(data) = data {
        add_data_sections(&mut builder, &layout, data);
    }
    builder.export("alpha", text, 0);
    if knobs.export_beta {
        builder.export("beta", text, knobs.beta_offset);
    }
    let dll = builder.build().bytes;
    assert_eq!(builder.section_rva(text), text_rva);

    // PDB.
    let mut names = vec![0u8];
    let path_offset = names.len() as u32;
    names.extend_from_slice(knobs.recorded_path.as_bytes());
    names.push(0);
    let mut digest: Vec<u8> = Sha256::digest(SOURCE_TEXT.as_bytes()).to_vec();
    if !knobs.checksum_matches {
        digest[0] ^= 1;
    }
    let mut corpus_module = ModuleStream::default();
    let mut crt_module = ModuleStream::default();
    let alpha_module = if knobs.alpha_in_crt_module {
        &mut crt_module
    } else {
        &mut corpus_module
    };
    let alpha_record = alpha_module.procedure(
        knobs.alpha_kind,
        "alpha",
        1,
        knobs.alpha_pdb_offset,
        knobs.alpha_length,
    );
    if let Some((offset, length)) = knobs.alpha_separated {
        alpha_module.sepcode(alpha_record, 1, offset, length);
    }
    if let Some(data) = data {
        alpha_module.data(S_LDATA32, "count", data.count_type, layout.data, 0x28);
    }
    alpha_module.end();
    corpus_module.procedure(S_GPROC32, "beta", 1, knobs.beta_offset, 0x10);
    corpus_module.end();
    corpus_module.procedure(S_LPROC32, "helper", 1, 0x30, 0x8);
    corpus_module.end();
    if let Some(data) = data {
        corpus_module.data(S_LDATA32, "rec", data.rec_type, layout.data, 0x18);
    }
    let file = corpus_module.checksum(path_offset, &digest);
    if knobs.alpha_lines {
        corpus_module.lines(
            1,
            knobs.alpha_pdb_offset,
            knobs.alpha_length,
            file,
            &[(0, knobs.alpha_first_line), (4, 5)],
        );
    }
    corpus_module.lines(1, knobs.beta_offset, 0x10, file, &[(0, 8), (6, 9)]);
    let mut modules = vec![
        (
            "C:\\work\\build\\one.obj".to_owned(),
            corpus_module.finish(),
        ),
        ("VCRUNTIME140.dll".to_owned(), crt_module.finish()),
    ];
    if knobs.alpha_twice {
        let mut twin = ModuleStream::default();
        twin.procedure(S_GPROC32, "alpha", 1, 0x38, 0x4);
        twin.end();
        modules.push(("C:\\work\\build\\one.obj".to_owned(), twin.finish()));
    }
    let (tpi, globals) = match data {
        Some(data) => {
            let mut globals = Vec::new();
            let mut global = |kind, name: &str, type_index, segment, offset| {
                globals.extend(data_record(kind, name, type_index, segment, offset));
            };
            global(S_GDATA32, "table", data.table_type, layout.data, 0);
            global(S_GDATA32, "ptr", data.ptr_type, layout.data, 0x10);
            global(S_GDATA32, "cptr", T_CONST_POINTER, layout.rdata, 0);
            for &(kind, name, type_index, offset) in &data.extra_global_data {
                global(kind, name, type_index, layout.data, offset);
            }
            (tpi_stream(&data.types), Some(globals))
        }
        None => (Vec::new(), None),
    };
    let pdb = pdb_file_full(
        &names,
        &modules,
        knobs.shared_stream_modules,
        knobs.aliased_stream_modules,
        tpi,
        globals,
    );

    // MAP.
    let mut map =
        String::from(" p_one\n\n Timestamp is 6a4b14ac (reproducible build file hash)\n\n");
    map.push_str(&format!(
        " Preferred load address is {:016x}\n\n",
        knobs.map_base
    ));
    map.push_str(" Start         Length     Name                   Class\n");
    map.push_str(" 0001:00000000 00000040H .text$mn                CODE\n");
    if let Some(data) = data {
        let (r, d) = (layout.rdata, layout.data);
        map.push_str(&format!(
            " {r:04x}:00000000 00000008H .rdata                  DATA\n"
        ));
        map.push_str(&format!(
            " {d:04x}:00000000 {:08x}H .data                   DATA\n",
            data.data_group_length
        ));
        map.push_str(&format!(
            " {d:04x}:00000040 00000008H .bss                    DATA\n"
        ));
    }
    map.push('\n');
    map.push_str(
        "  Address         Publics by Value              Rva+Base               Lib:Object\n\n",
    );
    map.push_str(
        " 0000:00000000       __AbsoluteZero             0000000000000000     <absolute>\n",
    );
    let line_at = |offset: u32, rva_base: u32, name: &str, flags: &str, origin: &str| {
        format!(
            " 0001:{offset:08x}       {name:<26} {:016x} {flags:<3} {origin}\n",
            IMAGE_BASE + u64::from(text_rva + rva_base)
        )
    };
    let line = |offset: u32, name: &str, flags: &str, origin: &str| {
        line_at(offset, offset, name, flags, origin)
    };
    map.push_str(&line_at(
        knobs.map_alpha_offset,
        knobs
            .map_alpha_rva_base_offset
            .unwrap_or(knobs.map_alpha_offset),
        "alpha",
        knobs.map_alpha_flags,
        knobs.map_alpha_origin,
    ));
    map.push_str(&line(knobs.beta_offset, "beta", "f", "one.obj"));
    map.push_str(&line(0x3a, "memcpy", "f", "vcruntime:VCRUNTIME140.dll"));
    map.push_str(" 0002:00000000       __imp_memcpy               0000000180003000     vcruntime:VCRUNTIME140.dll\n");
    let data_line = |section: u16, rva: u32, offset: u32, delta: u64, name: &str, origin: &str| {
        format!(
            " {section:04x}:{offset:08x}       {name:<26} {:016x}     {origin}\n",
            IMAGE_BASE + u64::from(rva + offset) + delta
        )
    };
    if let Some(data) = data {
        let (d, rd) = (layout.data_rva, layout.rdata_rva);
        if data.map_table {
            map.push_str(&data_line(
                layout.data,
                d,
                data.table_map_offset,
                data.table_rva_base_delta,
                "table",
                data.table_origin,
            ));
        }
        map.push_str(&data_line(layout.data, d, 0x10, 0, "ptr", "one.obj"));
        map.push_str(&data_line(layout.rdata, rd, 0, 0, "cptr", "one.obj"));
        map.push_str(&data_line(
            layout.data,
            d,
            0x44,
            0,
            "__crt_flag",
            "libcmt:flag.obj",
        ));
    }
    map.push_str("\n entry point at        0000:00000000\n\n Static symbols\n\n");
    map.push_str(&line(0x30, "helper", "f", "one.obj"));
    if let Some(data) = data {
        let d = layout.data_rva;
        let at =
            |offset, name: &str, origin: &str| data_line(layout.data, d, offset, 0, name, origin);
        map.push_str(&at(0x18, "rec", data.rec_origin));
        map.push_str(&at(0x28, "?count@?1??alpha@@9@9", "one.obj"));
        map.push_str(&at(0x30, "$SG1", "one.obj"));
        map.push_str(&at(0x40, "__isa_available", "one.obj"));
        map.push_str(&at(0x40, "__isa_available_default", "one.obj"));
    }
    Built {
        dll,
        pdb,
        map: map.into_bytes(),
    }
}

/// A finished module stream: its bytes, symbol bytes, and C13 bytes.
pub type BuiltModule = (Vec<u8>, usize, usize);

/// One module's symbol stream and C13 subsections.
#[derive(Default)]
pub struct ModuleStream {
    symbols: Vec<u8>,
    checksums: Vec<u8>,
    lines: Vec<u8>,
}

impl ModuleStream {
    fn offset(&self) -> u32 {
        4 + self.symbols.len() as u32
    }

    fn record(&mut self, kind: u16, body: &[u8]) -> u32 {
        let at = self.offset();
        let mut record = body.to_vec();
        while !(record.len() + 4).is_multiple_of(4) {
            record.push(0);
        }
        self.symbols
            .extend_from_slice(&((record.len() + 2) as u16).to_le_bytes());
        self.symbols.extend_from_slice(&kind.to_le_bytes());
        self.symbols.extend_from_slice(&record);
        at
    }

    /// Returns the record's offset in the module stream.
    pub fn procedure(
        &mut self,
        kind: u16,
        name: &str,
        segment: u16,
        offset: u32,
        length: u32,
    ) -> u32 {
        let mut body = Vec::new();
        for value in [0u32, 0, 0, length, 0, 0, 0x1001, offset] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body.extend_from_slice(&segment.to_le_bytes());
        body.push(0);
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        self.record(kind, &body)
    }

    pub fn sepcode(&mut self, parent: u32, segment: u16, offset: u32, length: u32) {
        let mut body = Vec::new();
        for value in [parent, 0, length, 0, offset, 0] {
            body.extend_from_slice(&value.to_le_bytes());
        }
        body.extend_from_slice(&segment.to_le_bytes());
        body.extend_from_slice(&segment.to_le_bytes());
        self.record(S_SEPCODE, &body);
    }

    pub fn end(&mut self) {
        self.record(S_END, &[]);
    }

    /// An `S_GDATA32` or `S_LDATA32` record.
    pub fn data(&mut self, kind: u16, name: &str, type_index: u32, segment: u16, offset: u32) {
        let record = data_record(kind, name, type_index, segment, offset);
        self.symbols.extend_from_slice(&record);
    }

    /// Adds a SHA-256 checksum entry; returns its offset.
    pub fn checksum(&mut self, name: u32, digest: &[u8]) -> u32 {
        let at = self.checksums.len() as u32;
        self.checksums.extend_from_slice(&name.to_le_bytes());
        self.checksums.push(digest.len() as u8);
        self.checksums.push(3);
        self.checksums.extend_from_slice(digest);
        while !self.checksums.len().is_multiple_of(4) {
            self.checksums.push(0);
        }
        at
    }

    pub fn lines(
        &mut self,
        segment: u16,
        offset: u32,
        size: u32,
        file: u32,
        entries: &[(u32, u32)],
    ) {
        let mut body = Vec::new();
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&segment.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&file.to_le_bytes());
        body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        body.extend_from_slice(&(12 + 8 * entries.len() as u32).to_le_bytes());
        for &(code, line) in entries {
            body.extend_from_slice(&code.to_le_bytes());
            body.extend_from_slice(&(line | 0x8000_0000).to_le_bytes());
        }
        subsection(&mut self.lines, 0xf2, &body);
    }

    /// `(stream bytes, symbol bytes, C13 bytes)`.
    pub fn finish(self) -> BuiltModule {
        let mut stream = 4u32.to_le_bytes().to_vec();
        stream.extend_from_slice(&self.symbols);
        let symbol_bytes = stream.len();
        let mut c13 = Vec::new();
        if !self.checksums.is_empty() {
            subsection(&mut c13, 0xf4, &self.checksums);
        }
        c13.extend_from_slice(&self.lines);
        stream.extend_from_slice(&c13);
        (stream, symbol_bytes, c13.len())
    }
}

fn subsection(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// A PDB with streams 0 to 4 (1 the info stream, 3 the DBI), 5 `/names`,
/// and one stream per module.
pub fn pdb_file(names: &[u8], modules: &[(String, BuiltModule)]) -> Vec<u8> {
    pdb_file_with(names, modules, 0, 0)
}

/// [`pdb_file`] plus `shared` DBI modules that name the first module's
/// stream (6) and `aliased` DBI modules, each with a stream of its own
/// whose size and block list are stream 6's. The extra modules are all
/// `junk.obj` with the first module's symbol and C13 sizes.
pub fn pdb_file_with(
    names: &[u8],
    modules: &[(String, BuiltModule)],
    shared: usize,
    aliased: usize,
) -> Vec<u8> {
    pdb_file_full(names, modules, shared, aliased, Vec::new(), None)
}

/// [`pdb_file_with`] with a TPI stream (stream 2) and, when `globals` is
/// given, a global symbol record stream (stream 4, named by the DBI
/// header).
pub fn pdb_file_full(
    names: &[u8],
    modules: &[(String, BuiltModule)],
    shared: usize,
    aliased: usize,
    tpi: Vec<u8>,
    globals: Option<Vec<u8>>,
) -> Vec<u8> {
    let mut info = Vec::new();
    for value in [20_000_404u32, 0x1234_5678, 1] {
        info.extend_from_slice(&value.to_le_bytes());
    }
    info.extend_from_slice(&[0x11; 16]);
    let key = b"/names\0";
    info.extend_from_slice(&(key.len() as u32).to_le_bytes());
    info.extend_from_slice(key);
    for value in [1u32, 1, 1, 1, 0, 0, 5] {
        info.extend_from_slice(&value.to_le_bytes());
    }

    let mut names_stream = Vec::new();
    for value in [0xEFFE_EFFEu32, 1, names.len() as u32] {
        names_stream.extend_from_slice(&value.to_le_bytes());
    }
    names_stream.extend_from_slice(names);

    let mut rows: Vec<ModuleRow> = modules
        .iter()
        .enumerate()
        .map(|(index, (name, (_, symbol_bytes, c13_bytes)))| ModuleRow {
            name: name.clone(),
            stream: 6 + index as u16,
            symbol_bytes: *symbol_bytes as u32,
            c13_bytes: *c13_bytes as u32,
        })
        .collect();
    let first = rows[0].clone();
    let junk = |stream: u16| ModuleRow {
        name: "C:\\work\\build\\junk.obj".to_owned(),
        stream,
        ..first.clone()
    };
    rows.extend((0..shared).map(|_| junk(6)));
    let after = 6 + modules.len();
    rows.extend((0..aliased).map(|index| junk((after + index) as u16)));
    let mut dbi = dbi_stream(&module_rows(&rows));
    if globals.is_some() {
        dbi[20..22].copy_from_slice(&4u16.to_le_bytes());
    }

    let streams_globals = globals.unwrap_or_default();
    let mut streams = vec![Vec::new(), info, tpi, dbi, streams_globals, names_stream];
    for (_, (stream, _, _)) in modules {
        streams.push(stream.clone());
    }
    msf_with(BLOCK, &streams, &vec![6; aliased])
}

/// One DBI module information row.
#[derive(Debug, Clone)]
pub struct ModuleRow {
    pub name: String,
    pub stream: u16,
    pub symbol_bytes: u32,
    pub c13_bytes: u32,
}

/// The DBI module information substream of `rows`.
pub fn module_rows(rows: &[ModuleRow]) -> Vec<u8> {
    let mut module_info = Vec::new();
    for row in rows {
        let mut fixed = [0u8; 64];
        fixed[34..36].copy_from_slice(&row.stream.to_le_bytes());
        fixed[36..40].copy_from_slice(&row.symbol_bytes.to_le_bytes());
        fixed[44..48].copy_from_slice(&row.c13_bytes.to_le_bytes());
        module_info.extend_from_slice(&fixed);
        module_info.extend_from_slice(row.name.as_bytes());
        module_info.push(0);
        module_info.extend_from_slice(row.name.as_bytes());
        module_info.push(0);
        while !module_info.len().is_multiple_of(4) {
            module_info.push(0);
        }
    }
    module_info
}

/// A DBI stream (header and module information) over `module_info`.
pub fn dbi_stream(module_info: &[u8]) -> Vec<u8> {
    let mut dbi = vec![0u8; 64];
    dbi[0..4].copy_from_slice(&(-1i32).to_le_bytes());
    dbi[4..8].copy_from_slice(&19_990_903u32.to_le_bytes());
    dbi[24..28].copy_from_slice(&(module_info.len() as u32).to_le_bytes());
    dbi.extend_from_slice(module_info);
    dbi
}

/// A PDB information stream with no named streams.
pub fn empty_info_stream() -> Vec<u8> {
    let mut info = vec![0u8; 28];
    info.extend_from_slice(&[0; 24]);
    info
}

/// An MSF 7.00 container of `streams` with 512-byte blocks.
pub fn msf(streams: &[Vec<u8>]) -> Vec<u8> {
    msf_with(BLOCK, streams, &[])
}

/// An MSF 7.00 container with `block`-byte blocks: `streams`, then one
/// directory entry per element of `aliases`, each the size and block list
/// of `streams[alias]` (blocks shared between streams, which no well-formed
/// MSF has).
pub fn msf_with(block: usize, streams: &[Vec<u8>], aliases: &[usize]) -> Vec<u8> {
    let mut blocks: Vec<Vec<u8>> = vec![vec![0; block]; 3];
    let place = |data: &[u8], blocks: &mut Vec<Vec<u8>>| -> Vec<u32> {
        let mut list = Vec::new();
        for chunk in data.chunks(block) {
            let mut bytes = chunk.to_vec();
            bytes.resize(block, 0);
            list.push(blocks.len() as u32);
            blocks.push(bytes);
        }
        list
    };
    let mut directory = ((streams.len() + aliases.len()) as u32)
        .to_le_bytes()
        .to_vec();
    let mut lists = Vec::new();
    for stream in streams {
        directory.extend_from_slice(&(stream.len() as u32).to_le_bytes());
        lists.push(place(stream, &mut blocks));
    }
    for &alias in aliases {
        directory.extend_from_slice(&(streams[alias].len() as u32).to_le_bytes());
        lists.push(lists[alias].clone());
    }
    for list in lists {
        for block in list {
            directory.extend_from_slice(&block.to_le_bytes());
        }
    }
    let directory_blocks = place(&directory, &mut blocks);
    let mut map = Vec::new();
    for block in &directory_blocks {
        map.extend_from_slice(&block.to_le_bytes());
    }
    let map_block = place(&map, &mut blocks)[0];
    let mut superblock = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0".to_vec();
    for value in [
        block as u32,
        1,
        blocks.len() as u32,
        directory.len() as u32,
        0,
        map_block,
    ] {
        superblock.extend_from_slice(&value.to_le_bytes());
    }
    superblock.resize(block, 0);
    blocks[0] = superblock;
    blocks.concat()
}

/// The `.rdata`, `.data` (with a `.bss` tail), and `.reloc` sections of
/// [`DataKnobs`], at the RVAs [`data_layout`] gives.
fn add_data_sections(builder: &mut PeBuilder, layout: &DataLayout, data: &DataKnobs) {
    let address = |rva: u32| IMAGE_BASE + u64::from(rva);
    let rdata = address(layout.data_rva).to_le_bytes().to_vec();
    let section = builder.section(".rdata", &rdata, RDATA);
    assert_eq!(builder.section_rva(section), layout.rdata_rva);

    let mut bytes = Vec::new();
    for value in [1u32, 2, 3, 4] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    let ptr = data.ptr_value.unwrap_or(address(layout.data_rva + 4));
    bytes.extend_from_slice(&ptr.to_le_bytes());
    bytes.extend_from_slice(&7u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);
    bytes.extend_from_slice(&address(0x1000).to_le_bytes());
    bytes.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(b"hi\0");
    bytes.resize(0x40, 0);
    for &(offset, value) in &data.data_patches {
        let at = offset as usize;
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let section = builder.section_with_virtual_size(".data", &bytes, 0x48, DATA);
    assert_eq!(builder.section_rva(section), layout.data_rva);

    let block = |page: u32, entries: &[u16]| {
        let mut block = page.to_le_bytes().to_vec();
        let mut entries = entries.to_vec();
        if entries.len() % 2 == 1 {
            entries.push(0);
        }
        block.extend_from_slice(&(8 + 2 * entries.len() as u32).to_le_bytes());
        for entry in entries {
            block.extend_from_slice(&entry.to_le_bytes());
        }
        block
    };
    let mut reloc = block(layout.rdata_rva, &[0xa000]);
    let mut entries = vec![(data.relocation_kind << 12) | 0x10];
    if data.rec_relocated {
        entries.push(0xa020);
    }
    reloc.extend(block(layout.data_rva, &entries));
    for &(page, entry) in &data.extra_relocations {
        reloc.extend(block(page, &[entry]));
    }
    let section = builder.section(".reloc", &reloc, RDATA);
    assert_eq!(builder.section_rva(section), layout.reloc_rva);
    builder.directory(5, section, 0, reloc.len() as u32);
}
