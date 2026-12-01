//! Read the payload and file offsets of members in a local COFF archive.

use crate::emit::Mode;

pub const MAGIC: &[u8] = b"!<arch>\n";
pub const THIN_MAGIC: &[u8] = b"!<thin>\n";
const HEADER: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid COFF archive member header at file offset {0:#x}")]
    Header(usize),
    #[error("invalid or out-of-bounds archive member size at file offset {0:#x}")]
    Size(usize),
    #[error("invalid inline archive member name length at file offset {0:#x}")]
    Name(usize),
}

#[derive(Debug, Clone, Copy)]
pub struct Member<'a> {
    pub offset: usize,
    pub bytes: &'a [u8],
}

pub struct Members<'a> {
    archive: &'a [u8],
    cursor: usize,
    mode: Mode,
}

impl<'a> Members<'a> {
    pub fn new(archive: &'a [u8], mode: Mode) -> Self {
        Self {
            archive,
            cursor: MAGIC.len(),
            mode,
        }
    }

    fn read(&mut self) -> Result<Option<Member<'a>>, Error> {
        let offset = self.cursor;
        let cursor = self.archive.get(offset..).ok_or(Error::Header(offset))?;
        let header = cursor
            .first_chunk::<HEADER>()
            .ok_or(Error::Header(offset))?;
        if &header[58..] != b"`\n" {
            return Err(Error::Header(offset));
        }
        let size = decimal(&header[48..58]).ok_or(Error::Size(offset))?;
        let payload = cursor
            .get(HEADER..HEADER.checked_add(size).ok_or(Error::Size(offset))?)
            .ok_or(Error::Size(offset))?;
        let start = offset + HEADER;
        let end = start + payload.len();
        self.cursor = end.checked_add(size & 1).ok_or(Error::Size(offset))?;
        if self.cursor > self.archive.len() {
            // The legacy reader accepts an odd last member without a pad.
            if self.mode == Mode::Legacy {
                self.cursor = end;
            } else {
                return Err(Error::Size(offset));
            }
        }
        let name = header[..16].trim_ascii_end();
        if matches!(
            name,
            b"/" | b"//" | b"/SYM64/" | b"__.SYMDEF" | b"__.SYMDEF SORTED"
        ) {
            return Ok(None);
        }
        let inline_length = if let Some(length) = name.strip_prefix(b"#1/") {
            if self.mode == Mode::Legacy {
                return Ok(None);
            }
            decimal(length).ok_or(Error::Name(offset))?
        } else {
            0
        };
        let bytes = payload.get(inline_length..).ok_or(Error::Name(offset))?;
        Ok(Some(Member {
            offset: start + inline_length,
            bytes,
        }))
    }
}

impl<'a> Iterator for Members<'a> {
    type Item = Result<Member<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.archive.len() {
            match self.read() {
                Ok(Some(member)) => return Some(Ok(member)),
                Ok(None) => {}
                Err(error) => {
                    self.cursor = self.archive.len();
                    return Some(Err(error));
                }
            }
        }
        None
    }
}

fn decimal(bytes: &[u8]) -> Option<usize> {
    let bytes = bytes.trim_ascii();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

#[cfg(test)]
pub(crate) fn fixture_member(name: &str, payload: &[u8]) -> Vec<u8> {
    let mut member = format!(
        "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        0,
        0,
        0,
        0,
        payload.len()
    )
    .into_bytes();
    assert_eq!(member.len(), HEADER);
    member.extend_from_slice(payload);
    if !payload.len().is_multiple_of(2) {
        member.push(b'\n');
    }
    member
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_indexes_and_tracks_extended_member_offsets() {
        let mut archive = MAGIC.to_vec();
        archive.extend(fixture_member("/", b"metadata"));
        archive.extend(fixture_member("//", b"long-name.obj/\n"));
        let extended_at = archive.len();
        archive.extend(fixture_member("#1/8", b"long.objpayload"));
        let legacy_at = archive.len();
        archive.extend(fixture_member("/0", b"coff"));
        let members: Vec<_> = Members::new(&archive, Mode::Masked)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(members[0].offset, extended_at + HEADER + 8);
        assert_eq!(members[0].bytes, b"payload");
        assert_eq!(members[1].offset, legacy_at + HEADER);
        assert_eq!(members[1].bytes, b"coff");
        assert_eq!(Members::new(&archive, Mode::Legacy).count(), 1);
    }

    #[test]
    fn malformed_archive_headers_and_extents_stop_the_walk() {
        let mut archive = MAGIC.to_vec();
        archive.extend(b"unfinished");
        assert!(matches!(
            Members::new(&archive, Mode::Masked).next(),
            Some(Err(Error::Header(8)))
        ));
        let mut archive = MAGIC.to_vec();
        archive.extend(fixture_member("name/", b"abc"));
        archive[8 + 48..8 + 58].copy_from_slice(b"9999999999");
        let mut members = Members::new(&archive, Mode::Masked);
        assert!(matches!(members.next(), Some(Err(Error::Size(8)))));
        assert!(members.next().is_none());
    }
}
