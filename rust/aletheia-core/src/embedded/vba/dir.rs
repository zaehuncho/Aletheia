//! Read project and module records from a decompressed VBA `dir` stream.

use crate::{cancellation::Cancellation, image::FileSpan};

const MAX_DIR_BYTES: usize = 1024 * 1024;
const MAX_MODULES: usize = 1024;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bytes: usize,
    pub modules: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: MAX_DIR_BYTES,
            modules: MAX_MODULES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ByteLimit,
    ModuleLimit {
        count: usize,
    },
    Truncated {
        at: usize,
    },
    UnexpectedRecord {
        at: usize,
        expected: u16,
        found: u16,
    },
    InvalidRecord {
        at: usize,
        id: u16,
    },
    DuplicateRecord {
        at: usize,
        id: u16,
    },
    MissingModuleField {
        at: usize,
        id: u16,
    },
    TrailingData {
        at: usize,
    },
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Field<T> {
    pub value: T,
    /// Offsets are relative to the decompressed `dir` stream.
    pub source: FileSpan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextPair<'a> {
    pub multibyte: Field<&'a [u8]>,
    pub utf16le: Field<&'a [u8]>,
}

impl TextPair<'_> {
    pub fn unicode_text(&self) -> Option<String> {
        decode_utf16(self.utf16le.value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    pub major: u32,
    pub minor: u16,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProjectInfo<'a> {
    pub system_kind: Option<Field<u32>>,
    pub compatibility: Option<Field<u32>>,
    pub locale: Option<Field<u32>>,
    pub invoke_locale: Option<Field<u32>>,
    pub code_page: Option<Field<u16>>,
    pub name: Option<Field<&'a [u8]>>,
    pub description: Option<TextPair<'a>>,
    pub help_file: Option<Field<&'a [u8]>>,
    pub help_context: Option<Field<u32>>,
    pub library_flags: Option<Field<u32>>,
    pub version: Option<Field<Version>>,
    pub constants: Option<TextPair<'a>>,
    pub cookie: Option<Field<u16>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModuleKind {
    Procedural,
    DocumentClassOrDesigner,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Module<'a> {
    pub source: FileSpan,
    pub name: Field<&'a [u8]>,
    pub name_utf16le: Option<Field<&'a [u8]>>,
    pub stream_name: TextPair<'a>,
    pub description: Option<TextPair<'a>>,
    pub text_offset: Field<u32>,
    pub help_context: Option<Field<u32>>,
    pub cookie: Option<Field<u16>>,
    pub kind: Field<ModuleKind>,
    pub read_only: Option<FileSpan>,
    pub private: Option<FileSpan>,
}

impl Module<'_> {
    pub fn unicode_name(&self) -> Option<String> {
        decode_utf16(self.name_utf16le.as_ref()?.value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Directory<'a> {
    pub project: ProjectInfo<'a>,
    pub modules: Vec<Module<'a>>,
    pub unknown_records: usize,
}

pub fn parse<'a>(bytes: &'a [u8], limits: &Limits) -> Result<Directory<'a>, Error> {
    parse_with_cancel(bytes, limits, Cancellation::NEVER)
}

pub fn parse_with_cancel<'a>(
    bytes: &'a [u8],
    limits: &Limits,
    cancel: Cancellation<'_>,
) -> Result<Directory<'a>, Error> {
    if bytes.len() > limits.bytes.min(MAX_DIR_BYTES) {
        return Err(Error::ByteLimit);
    }
    let mut reader = Reader {
        bytes,
        cursor: 0,
        records: 0,
        unknown: 0,
        cancel,
    };
    let (mut project, count) = reader.project()?;
    if count > limits.modules.min(MAX_MODULES) {
        return Err(Error::ModuleLimit { count });
    }
    reader.skip_unknown()?;
    if reader.peek() == Some(0x0013) {
        project.cookie = Some(reader.expected(0x0013)?.u16()?);
    }
    let mut modules = Vec::with_capacity(count);
    for _ in 0..count {
        reader.skip_unknown()?;
        modules.push(reader.module()?);
    }
    reader.skip_unknown()?;
    reader.expected(0x0010)?.empty()?;
    if let Some(index) = bytes[reader.cursor..].iter().position(|byte| *byte != 0) {
        return Err(Error::TrailingData {
            at: reader.cursor + index,
        });
    }
    Ok(Directory {
        project,
        modules,
        unknown_records: reader.unknown,
    })
}

struct Reader<'a, 'c> {
    bytes: &'a [u8],
    cursor: usize,
    records: usize,
    unknown: usize,
    cancel: Cancellation<'c>,
}

#[derive(Clone, Copy)]
struct Tag {
    at: usize,
    id: u16,
}

struct Record<'a> {
    tag: Tag,
    value_at: usize,
    value: &'a [u8],
}

impl<'a> Record<'a> {
    fn invalid(&self) -> Error {
        Error::InvalidRecord {
            at: self.tag.at,
            id: self.tag.id,
        }
    }

    fn field<T>(&self, value: T) -> Field<T> {
        Field {
            value,
            source: span(self.value_at, self.value.len()),
        }
    }

    fn bytes(&self) -> Field<&'a [u8]> {
        self.field(self.value)
    }

    fn unicode(&self) -> Result<Field<&'a [u8]>, Error> {
        if !self.value.len().is_multiple_of(2) {
            return Err(self.invalid());
        }
        Ok(self.bytes())
    }

    fn u16(&self) -> Result<Field<u16>, Error> {
        let bytes = self.value.try_into().map_err(|_| self.invalid())?;
        Ok(self.field(u16::from_le_bytes(bytes)))
    }

    fn u32(&self) -> Result<Field<u32>, Error> {
        let bytes = self.value.try_into().map_err(|_| self.invalid())?;
        Ok(self.field(u32::from_le_bytes(bytes)))
    }

    fn empty(&self) -> Result<FileSpan, Error> {
        if !self.value.is_empty() {
            return Err(self.invalid());
        }
        Ok(span(self.tag.at, self.value_at - self.tag.at))
    }
}

impl<'a> Reader<'a, '_> {
    fn skip_unknown(&mut self) -> Result<(), Error> {
        while let Some(id) = self.peek() {
            if matches!(id, 0x0001..=0x0009 | 0x000c..=0x0010 | 0x0013 | 0x0014 | 0x0016 | 0x0019 | 0x001a
                | 0x001c | 0x001e | 0x0021 | 0x0022 | 0x0025 | 0x0028 | 0x002b | 0x002c
                | 0x002f..=0x0033 | 0x003c..=0x003e | 0x0040 | 0x0047 | 0x0048 | 0x004a)
            {
                break;
            }
            let tag = self.tag()?;
            self.record(tag)?;
            self.unknown += 1;
        }
        Ok(())
    }

    fn project(&mut self) -> Result<(ProjectInfo<'a>, usize), Error> {
        let mut project = ProjectInfo::default();
        loop {
            let tag = self.tag()?;
            match tag.id {
                0x0009 => {
                    // PROJECTVERSION carries a four-byte reserved value followed
                    // by a u32 major version and a u16 minor version.
                    if self.length()? != 4 {
                        return Err(Error::InvalidRecord {
                            at: tag.at,
                            id: tag.id,
                        });
                    }
                    let at = self.cursor;
                    let major = u32::from_le_bytes(self.fixed()?);
                    let minor = u16::from_le_bytes(self.fixed()?);
                    assign(
                        &mut project.version,
                        Field {
                            value: Version { major, minor },
                            source: span(at, 6),
                        },
                        tag,
                    )?;
                }
                0x000d | 0x000e | 0x002f => self.reference(tag.id)?,
                id => {
                    let record = self.record(tag)?;
                    match id {
                        0x0001 => assign(&mut project.system_kind, record.u32()?, tag)?,
                        0x004a => assign(&mut project.compatibility, record.u32()?, tag)?,
                        0x0002 => assign(&mut project.locale, record.u32()?, tag)?,
                        0x0014 => assign(&mut project.invoke_locale, record.u32()?, tag)?,
                        0x0003 => assign(&mut project.code_page, record.u16()?, tag)?,
                        0x0004 => assign(&mut project.name, record.bytes(), tag)?,
                        0x0005 => {
                            assign(&mut project.description, self.pair(record, 0x0040)?, tag)?
                        }
                        0x0006 => {
                            let secondary = self.expected(0x003d)?;
                            if secondary.value != record.value {
                                return Err(secondary.invalid());
                            }
                            assign(&mut project.help_file, record.bytes(), tag)?;
                        }
                        0x0007 => assign(&mut project.help_context, record.u32()?, tag)?,
                        0x0008 => assign(&mut project.library_flags, record.u32()?, tag)?,
                        0x000c => assign(&mut project.constants, self.pair(record, 0x003c)?, tag)?,
                        0x0016 => {
                            self.pair(record, 0x003e)?;
                        }
                        0x0033 => {} // REFERENCEORIGINAL is a single length-delimited value.
                        0x000f => return Ok((project, usize::from(record.u16()?.value))),
                        _ => self.unknown += 1,
                    }
                }
            }
        }
    }

    fn reference(&mut self, id: u16) -> Result<(), Error> {
        // The outer reference size is advisory. Each library identifier is length-delimited.
        self.length()?;
        self.blob()?;
        match id {
            0x000d => {
                self.take(6)?;
            }
            0x000e => {
                self.blob()?;
                self.take(6)?;
            }
            0x002f => {
                self.take(6)?;
                if self.peek() == Some(0x0016) {
                    let record = self.expected(0x0016)?;
                    self.pair(record, 0x003e)?;
                }
                self.expect_tag(0x0030)?;
                self.length()?;
                self.blob()?;
                self.take(26)?;
            }
            _ => unreachable!("reference layout selected from known IDs"),
        }
        Ok(())
    }

    fn module(&mut self) -> Result<Module<'a>, Error> {
        let name_record = self.expected(0x0019)?;
        let start = name_record.tag.at;
        let name = name_record.bytes();
        let mut name_utf16le = None;
        let mut stream_name = None;
        let mut description = None;
        let mut text_offset = None;
        let mut help_context = None;
        let mut cookie = None;
        let mut kind = None;
        let mut read_only = None;
        let mut private = None;
        loop {
            let tag = self.tag()?;
            let record = self.record(tag)?;
            match tag.id {
                0x0047 => assign(&mut name_utf16le, record.unicode()?, tag)?,
                0x001a => assign(&mut stream_name, self.pair(record, 0x0032)?, tag)?,
                0x001c => assign(&mut description, self.pair(record, 0x0048)?, tag)?,
                0x0031 => assign(&mut text_offset, record.u32()?, tag)?,
                0x001e => assign(&mut help_context, record.u32()?, tag)?,
                0x002c => assign(&mut cookie, record.u16()?, tag)?,
                0x0021 | 0x0022 => {
                    let source = record.empty()?;
                    let value = if tag.id == 0x0021 {
                        ModuleKind::Procedural
                    } else {
                        ModuleKind::DocumentClassOrDesigner
                    };
                    assign(&mut kind, Field { value, source }, tag)?;
                }
                0x0025 => assign(&mut read_only, record.empty()?, tag)?,
                0x0028 => assign(&mut private, record.empty()?, tag)?,
                0x002b => {
                    record.empty()?;
                    break;
                }
                0x0019 | 0x0010 => {
                    return Err(Error::UnexpectedRecord {
                        at: tag.at,
                        expected: 0x002b,
                        found: tag.id,
                    });
                }
                _ => self.unknown += 1,
            }
        }
        let missing = |id| Error::MissingModuleField { at: start, id };
        Ok(Module {
            source: span(start, self.cursor - start),
            name,
            name_utf16le,
            stream_name: stream_name.ok_or_else(|| missing(0x001a))?,
            description,
            text_offset: text_offset.ok_or_else(|| missing(0x0031))?,
            help_context,
            cookie,
            kind: kind.ok_or_else(|| missing(0x0021))?,
            read_only,
            private,
        })
    }

    fn pair(&mut self, multibyte: Record<'a>, id: u16) -> Result<TextPair<'a>, Error> {
        let unicode = self.expected(id)?.unicode()?;
        Ok(TextPair {
            multibyte: multibyte.bytes(),
            utf16le: unicode,
        })
    }

    fn peek(&self) -> Option<u16> {
        self.bytes
            .get(self.cursor..self.cursor + 2)?
            .try_into()
            .ok()
            .map(u16::from_le_bytes)
    }

    fn tag(&mut self) -> Result<Tag, Error> {
        if self.records.is_multiple_of(256) {
            self.cancel.check().map_err(|_| Error::Cancelled)?;
        }
        self.records += 1;
        let at = self.cursor;
        let id = u16::from_le_bytes(self.fixed()?);
        Ok(Tag { at, id })
    }

    fn expect_tag(&mut self, expected: u16) -> Result<Tag, Error> {
        let tag = self.tag()?;
        if tag.id != expected {
            return Err(Error::UnexpectedRecord {
                at: tag.at,
                expected,
                found: tag.id,
            });
        }
        Ok(tag)
    }

    fn expected(&mut self, id: u16) -> Result<Record<'a>, Error> {
        let tag = self.expect_tag(id)?;
        self.record(tag)
    }

    fn record(&mut self, tag: Tag) -> Result<Record<'a>, Error> {
        let size = self.length()?;
        let value_at = self.cursor;
        let value = self.take(size)?;
        Ok(Record {
            tag,
            value_at,
            value,
        })
    }

    fn blob(&mut self) -> Result<&'a [u8], Error> {
        let length = self.length()?;
        self.take(length)
    }

    fn length(&mut self) -> Result<usize, Error> {
        Ok(u32::from_le_bytes(self.fixed()?) as usize)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let at = self.cursor;
        self.take(N)?
            .try_into()
            .map_err(|_| Error::Truncated { at })
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8], Error> {
        let at = self.cursor;
        let end = at.checked_add(size).ok_or(Error::Truncated { at })?;
        let value = self.bytes.get(at..end).ok_or(Error::Truncated { at })?;
        self.cursor = end;
        Ok(value)
    }
}

fn assign<T>(slot: &mut Option<T>, value: T, tag: Tag) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::DuplicateRecord {
            at: tag.at,
            id: tag.id,
        });
    }
    *slot = Some(value);
    Ok(())
}

fn decode_utf16(bytes: &[u8]) -> Option<String> {
    let (units, tail) = bytes.as_chunks::<2>();
    if !tail.is_empty() {
        return None;
    }
    char::decode_utf16(units.iter().copied().map(u16::from_le_bytes))
        .collect::<Result<String, _>>()
        .ok()
}

fn span(offset: usize, length: usize) -> FileSpan {
    FileSpan {
        offset: offset as u64,
        length: length as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append(output: &mut Vec<u8>, id: u16, bytes: &[u8]) {
        output.extend(id.to_le_bytes());
        sized(output, bytes);
    }

    fn sized(output: &mut Vec<u8>, bytes: &[u8]) {
        output.extend((bytes.len() as u32).to_le_bytes());
        output.extend(bytes);
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn item(output: &mut Vec<u8>, ansi: &[u8], unicode: &str, kind: u16, position: u32) {
        append(output, 0x0019, ansi);
        append(output, 0x0047, &utf16(unicode));
        append(output, 0x001a, b"StreamName");
        append(output, 0x0032, &utf16("StreamName"));
        append(output, 0x001c, b"module description");
        append(output, 0x0048, &utf16("module description"));
        append(output, 0x0031, &position.to_le_bytes());
        append(output, 0x001e, &8u32.to_le_bytes());
        append(output, 0x002c, &0xfaceu16.to_le_bytes());
        append(output, kind, &[]);
        append(output, 0x0025, &[]);
        append(output, 0x0028, &[]);
        append(output, 0x9999, &0x0010u16.to_le_bytes());
        append(output, 0x002b, &[]);
    }

    fn fixture() -> Vec<u8> {
        let mut output = Vec::new();
        append(&mut output, 0x0001, &3u32.to_le_bytes());
        append(&mut output, 0x004a, &7u32.to_le_bytes());
        append(&mut output, 0x0002, &0x409u32.to_le_bytes());
        append(&mut output, 0x0014, &0x409u32.to_le_bytes());
        append(&mut output, 0x0003, &1252u16.to_le_bytes());
        append(&mut output, 0x0004, b"ProjectName");
        append(&mut output, 0x0005, b"project info");
        append(&mut output, 0x0040, &utf16("project info"));
        append(&mut output, 0x0006, b"help.chm");
        append(&mut output, 0x003d, b"help.chm");
        append(&mut output, 0x0007, &8u32.to_le_bytes());
        append(&mut output, 0x0008, &0u32.to_le_bytes());
        output.extend(b"\x09\0\x04\0\0\0\x02\0\0\0\x03\0");
        append(&mut output, 0x000c, b"NAME=1");
        append(&mut output, 0x003c, &utf16("NAME=1"));
        append(&mut output, 0x0016, b"reference name");
        append(&mut output, 0x003e, &utf16("reference name"));
        append(&mut output, 0x0033, b"original library");
        output.extend(b"\x0d\0\0\0\0\0");
        sized(&mut output, b"registered library");
        output.extend([0; 6]);
        output.extend(b"\x0e\0\0\0\0\0");
        sized(&mut output, b"absolute library");
        sized(&mut output, b"relative library");
        output.extend([0; 6]);
        output.extend(b"\x2f\0\0\0\0\0");
        sized(&mut output, b"twips library");
        output.extend([0; 6]);
        append(&mut output, 0x0016, b"control name");
        append(&mut output, 0x003e, &utf16("control name"));
        output.extend(b"\x30\0\0\0\0\0");
        sized(&mut output, b"extended library");
        output.extend([0; 26]);
        append(&mut output, 0x9998, b"unknown project record");
        append(&mut output, 0x000f, &2u16.to_le_bytes());
        append(&mut output, 0x0013, &0x4321u16.to_le_bytes());
        append(&mut output, 0x9997, b"unknown before module");
        item(&mut output, b"M\xf3dulo", "Módulo", 0x0021, 0x1234);
        item(&mut output, b"Sheet", "Sheet", 0x0022, 0);
        append(&mut output, 0x0010, &[]);
        output
    }

    #[test]
    fn project_and_module_records_preserve_values_and_spans() {
        let bytes = fixture();
        let dir = parse(&bytes, &Limits::default()).unwrap();
        let info = dir.project;
        assert_eq!(info.system_kind.unwrap().value, 3);
        assert_eq!(info.compatibility.unwrap().value, 7);
        assert_eq!(info.invoke_locale.unwrap().value, 0x409);
        assert_eq!(info.code_page.unwrap().value, 1252);
        assert_eq!(info.name.unwrap().value, b"ProjectName");
        assert_eq!(
            info.description.unwrap().unicode_text().as_deref(),
            Some("project info")
        );
        assert_eq!(info.help_file.unwrap().value, b"help.chm");
        assert_eq!(info.version.unwrap().value, Version { major: 2, minor: 3 });
        assert_eq!(info.constants.unwrap().multibyte.value, b"NAME=1");
        assert_eq!(info.cookie.unwrap().value, 0x4321);
        assert_eq!(dir.unknown_records, 4);
        assert_eq!(dir.modules.len(), 2);
        let module = &dir.modules[0];
        assert_eq!(module.kind.value, ModuleKind::Procedural);
        assert_eq!(module.name.value, b"M\xf3dulo");
        assert_eq!(module.unicode_name().as_deref(), Some("Módulo"));
        assert_eq!(
            module.stream_name.unicode_text().as_deref(),
            Some("StreamName")
        );
        assert_eq!(
            module
                .description
                .as_ref()
                .unwrap()
                .unicode_text()
                .as_deref(),
            Some("module description")
        );
        assert_eq!(module.text_offset.value, 0x1234);
        assert_eq!(
            module.text_offset.source.bytes(&bytes),
            Some(&0x1234u32.to_le_bytes()[..])
        );
        assert_eq!(module.name.source.bytes(&bytes), Some(module.name.value));
        assert_eq!(module.cookie.as_ref().unwrap().value, 0xface);
        assert!(module.read_only.is_some() && module.private.is_some());
        assert_eq!(
            dir.modules[1].kind.value,
            ModuleKind::DocumentClassOrDesigner
        );
        assert_eq!(dir.modules[1].text_offset.value, 0);
    }

    #[test]
    fn bounds_and_malformed_records_do_not_shift_following_fields() {
        let limits = Limits::default();
        let mut bytes = Vec::new();
        append(&mut bytes, 0x000f, &1025u16.to_le_bytes());
        assert_eq!(
            parse(
                &bytes,
                &Limits {
                    modules: usize::MAX,
                    ..limits
                }
            ),
            Err(Error::ModuleLimit { count: 1025 })
        );
        assert_eq!(
            parse(&bytes, &Limits { bytes: 2, ..limits }),
            Err(Error::ByteLimit)
        );
        assert_eq!(
            parse_with_cancel(&bytes, &limits, Cancellation::new(&|| true)),
            Err(Error::Cancelled)
        );
        bytes.clear();
        append(&mut bytes, 0x000f, &1u16.to_le_bytes());
        append(&mut bytes, 0x0019, b"Name");
        append(&mut bytes, 0x001a, b"Stream");
        append(&mut bytes, 0x0032, &utf16("Stream"));
        append(&mut bytes, 0x002b, &[]);
        append(&mut bytes, 0x0010, &[]);
        assert_eq!(
            parse(&bytes, &limits),
            Err(Error::MissingModuleField { at: 8, id: 0x0031 })
        );
        bytes = fixture();
        for end in 0..bytes.len() {
            assert!(parse(&bytes[..end], &limits).is_err(), "prefix {end}");
        }
        bytes.extend([0; 12]);
        assert!(parse(&bytes, &limits).is_ok());
        bytes.push(1);
        assert_eq!(
            parse(&bytes, &limits),
            Err(Error::TrailingData {
                at: bytes.len() - 1
            })
        );
    }

    #[test]
    fn directory_mutations_keep_successful_fields_file_backed() {
        let seed = fixture();
        let limits = Limits::default();
        for bytes in crate::test_mutations::byte_mutations(&seed, 2048, 0x3891_af4f_ea94_2074) {
            if let Ok(report) = parse(&bytes, &limits) {
                for module in report.modules {
                    assert!(module.source.bytes(&bytes).is_some());
                    assert_eq!(module.name.source.bytes(&bytes), Some(module.name.value));
                    assert_eq!(
                        module.stream_name.utf16le.source.bytes(&bytes),
                        Some(module.stream_name.utf16le.value)
                    );
                }
            }
        }
    }
}
