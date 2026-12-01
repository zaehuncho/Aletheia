use super::{Span, child_span, utf16};
use crate::pe::{u16_le, u32_le};
use serde::{Deserialize, Serialize};
use std::ops::Range;

const MAX_BLOCKS: usize = 1024;
const MAX_KEY_UNITS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Version {
    pub source: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<FixedVersion>,
    pub strings: Vec<VersionString>,
    pub translations: Vec<VersionTranslation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedVersion {
    pub source: Span,
    pub file_version: [u16; 4],
    pub product_version: [u16; 4],
    pub flags_mask: u32,
    pub flags: u32,
    pub operating_system: u32,
    pub file_type: u32,
    pub file_subtype: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionString {
    pub language: u16,
    pub code_page: u16,
    pub key: String,
    pub value: String,
    pub source: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionTranslation {
    pub language: u16,
    pub code_page: u16,
    pub source: Span,
}

pub(super) fn read(data: &[u8], source: Span) -> (Option<Version>, bool) {
    let Some(root) = Block::read(data, 0..data.len())
        .filter(|block| block.key == "VS_VERSION_INFO" && block.kind == 0)
    else {
        return (None, false);
    };
    let fixed = read_fixed(
        &data[root.value.clone()],
        child_span(source, root.value.clone()),
    );
    let mut reader = Reader {
        data,
        remaining: MAX_BLOCKS,
        valid: root.value.is_empty() || fixed.is_some(),
    };
    let mut version = Version {
        source: child_span(source, root.span.clone()),
        fixed,
        strings: Vec::new(),
        translations: Vec::new(),
    };
    for group in reader.children(&root) {
        match group.key.as_str() {
            "StringFileInfo" => {
                for table in reader.children(&group) {
                    let Some((language, code_page)) = table_key(&table.key) else {
                        reader.valid = false;
                        continue;
                    };
                    for entry in reader.children(&table) {
                        if let Some(value) = text_value(data, &entry) {
                            version.strings.push(VersionString {
                                language,
                                code_page,
                                key: entry.key,
                                value,
                                source: child_span(source, entry.span),
                            });
                        } else {
                            reader.valid = false;
                        }
                    }
                }
            }
            "VarFileInfo" => {
                for entry in reader.children(&group) {
                    if entry.key != "Translation" {
                        continue;
                    }
                    if entry.kind != 0 || !entry.value.len().is_multiple_of(4) {
                        reader.valid = false;
                        continue;
                    }
                    for (index, value) in data[entry.value.clone()]
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .enumerate()
                    {
                        let start = entry.value.start + index * 4;
                        version.translations.push(VersionTranslation {
                            language: u16_le(value, 0),
                            code_page: u16_le(value, 2),
                            source: child_span(source, start..start + 4),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    (Some(version), reader.valid)
}

fn table_key(key: &str) -> Option<(u16, u16)> {
    if key.len() != 8 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((
        u16::from_str_radix(&key[..4], 16).ok()?,
        u16::from_str_radix(&key[4..], 16).ok()?,
    ))
}

fn text_value(data: &[u8], entry: &Block) -> Option<String> {
    if entry.kind != 1 {
        return None;
    }
    let bytes = &data[entry.value.clone()];
    if bytes.is_empty() {
        return Some(String::new());
    }
    let text = utf16(bytes, false)?;
    Some(text.strip_suffix('\0')?.trim_end_matches('\0').to_owned())
}

fn read_fixed(data: &[u8], source: Span) -> Option<FixedVersion> {
    if data.len() != 52 || u32_le(data, 0) != 0xfeef04bd {
        return None;
    }
    let version = |offset| {
        [
            u16_le(data, offset + 2),
            u16_le(data, offset),
            u16_le(data, offset + 6),
            u16_le(data, offset + 4),
        ]
    };
    Some(FixedVersion {
        source,
        file_version: version(8),
        product_version: version(16),
        flags_mask: u32_le(data, 24),
        flags: u32_le(data, 28),
        operating_system: u32_le(data, 32),
        file_type: u32_le(data, 36),
        file_subtype: u32_le(data, 40),
    })
}

struct Block {
    span: Range<usize>,
    key: String,
    kind: u16,
    value: Range<usize>,
}

impl Block {
    fn read(data: &[u8], parent: Range<usize>) -> Option<Self> {
        if !parent.start.is_multiple_of(4) {
            return None;
        }
        let header = data.get(parent.clone())?.get(..6)?;
        let size = usize::from(u16_le(header, 0));
        let end = parent.start.checked_add(size)?;
        if size < 8 || end > parent.end {
            return None;
        }
        let start = parent.start + 6;
        let mut key_end = start;
        let limit = end.min(start + 2 * (MAX_KEY_UNITS + 1));
        while key_end + 2 <= limit && u16_le(data, key_end) != 0 {
            key_end += 2;
        }
        if key_end == start || key_end + 2 > limit {
            return None;
        }
        let key = utf16(&data[start..key_end], false)?;
        let kind = u16_le(header, 4);
        let mut length = usize::from(u16_le(header, 2));
        if kind == 1 {
            length *= 2;
        } else if kind != 0 {
            return None;
        }
        let mut value_start = (key_end + 2).next_multiple_of(4);
        if length == 0 {
            value_start = value_start.min(end);
        }
        let value_end = value_start.checked_add(length)?;
        if value_end > end {
            return None;
        }
        Some(Self {
            span: parent.start..end,
            key,
            kind,
            value: value_start..value_end,
        })
    }
}

struct Reader<'a> {
    data: &'a [u8],
    remaining: usize,
    valid: bool,
}

impl Reader<'_> {
    fn children(&mut self, parent: &Block) -> Vec<Block> {
        let mut children = Vec::new();
        let mut start = parent.value.end.next_multiple_of(4);
        while start < parent.span.end {
            if self.remaining == 0 {
                self.valid = false;
                break;
            }
            self.remaining -= 1;
            let Some(child) = Block::read(self.data, start..parent.span.end) else {
                self.valid = false;
                break;
            };
            start = child.span.end.next_multiple_of(4);
            children.push(child);
        }
        children
    }
}
