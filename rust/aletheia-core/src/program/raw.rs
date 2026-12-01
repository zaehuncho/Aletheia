use super::*;
use std::ops::Range;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSpec {
    pub arch: ArchId,
    pub base: u64,
    pub entries: Vec<u64>,
    pub file_range: Range<usize>,
}

impl Loader for RawSpec {
    fn load<'a>(
        &self,
        bytes: &'a [u8],
        cancel: Cancellation<'_>,
    ) -> Result<Program<'a>, LoadError> {
        cancel.check()?;
        let code = bytes
            .get(self.file_range.clone())
            .filter(|bytes| !bytes.is_empty())
            .ok_or(LoadError::Mapping(
                "raw file range is empty or outside the input",
            ))?;
        let mut ranges = Vec::new();
        Segment {
            va: self.base,
            size: code.len() as u64,
            perms: Permissions {
                read: true,
                write: false,
                execute: true,
            },
            origin: Origin::Raw,
        }
        .append(
            &mut ranges,
            Some((self.base, self.file_range.start as u64, code)),
            Backing::Unavailable,
        )?;
        let mut program = Program::new(
            sample_sha256(bytes, cancel)?,
            Format::Raw,
            self.arch,
            ByteOrder::Little,
            self.base,
            ranges,
        )?;
        if self.entries.len() > MAX_FUNCTION_STARTS {
            program.diagnostics.push(format!(
                "Kept the first {MAX_FUNCTION_STARTS} supplied raw function starts."
            ));
        }
        program.entry = self.entries.first().copied();
        let mut entries: Vec<_> = self
            .entries
            .iter()
            .take(MAX_FUNCTION_STARTS)
            .copied()
            .collect();
        entries.sort_unstable();
        entries.dedup();
        for va in entries {
            cancel.check()?;
            if !program.valid_entry(va) {
                return Err(LoadError::Entry(va));
            }
            program.seeds.push(FunctionSeed {
                va,
                sources: vec![SeedSource::Explicit],
            });
        }
        cancel.check()?;
        Ok(program)
    }
}
