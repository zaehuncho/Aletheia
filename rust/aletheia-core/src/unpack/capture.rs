//! Assemble a bounded entry-region snapshot from read-only debugger observations.

use crate::recovered::{self, Backing, Capture, Imports, Machine, Manifest, Mapping};
use std::ops::Range;

#[cfg(any(windows, test))]
pub(super) mod imports;

const PAGE_BYTES: u64 = 4096;
const MAX_CAPTURE_BYTES: u64 = 64 * 1024;

pub(super) fn encode_entry_region(
    region: Range<u64>,
    entry: u64,
    writable: bool,
    event: &str,
    parent_sha256: &str,
    read: impl FnMut(u64, &mut [u8]) -> usize,
    import_evidence: impl FnOnce(&mut Vec<Mapping>, &mut Vec<u8>) -> Imports,
) -> Result<super::EntryCapture, String> {
    if !region.contains(&entry) {
        return Err("The observed entry is outside the reported memory region.".into());
    }
    let start = (entry & !(PAGE_BYTES - 1)).max(region.start);
    let end = start.saturating_add(MAX_CAPTURE_BYTES).min(region.end);
    let mut capture = RegionCapture {
        writable,
        mappings: Vec::new(),
        payload: Vec::new(),
    };
    capture.add(region.start..start, None);
    capture.read(start..end, read)?;
    capture.add(end..region.end, None);
    if !capture.mappings.iter().any(|mapping| {
        mapping.payload.is_some_and(|backing| {
            (mapping.base_va..mapping.base_va + u64::from(backing.byte_len)).contains(&entry)
        })
    }) {
        return Err("The executable bytes at the observed entry could not be read.".into());
    }
    let payload_bytes = capture.payload.len();
    let region_size = region.end - region.start;
    let imports = import_evidence(&mut capture.mappings, &mut capture.payload);
    let manifest = Manifest {
        machine: Machine::X64,
        entry_va: entry,
        mappings: capture.mappings,
        capture: Some(Capture {
            parent_sha256: Some(parent_sha256.to_owned()),
            event: Some(event.to_owned()),
            observed_entry_va: Some(entry),
        }),
        imports,
    };
    let manifest_json = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
    let artifact =
        recovered::encode(&manifest_json, &capture.payload).map_err(|error| error.to_string())?;
    Ok(super::EntryCapture {
        artifact,
        entry_va: entry,
        payload_bytes,
        partial: (payload_bytes as u64) < region_size,
    })
}

struct RegionCapture {
    writable: bool,
    mappings: Vec<Mapping>,
    payload: Vec<u8>,
}

impl RegionCapture {
    fn add(&mut self, region: Range<u64>, payload: Option<Backing>) {
        let memory_size = region.end - region.start;
        if memory_size == 0 {
            return;
        }
        // Coalesce adjacent backed runs so an instruction can cross a page boundary.
        if let Some(prior) = self.mappings.last_mut()
            && let Some(backing) = &mut prior.payload
            && let Some(next) = payload
            && prior.base_va + prior.memory_size == region.start
            && u64::from(backing.byte_len) == prior.memory_size
        {
            prior.memory_size += memory_size;
            backing.byte_len += next.byte_len;
            return;
        }
        self.mappings.push(Mapping {
            base_va: region.start,
            memory_size,
            readable: true,
            writable: self.writable,
            executable: true,
            payload,
        });
    }

    fn read(
        &mut self,
        region: Range<u64>,
        mut read: impl FnMut(u64, &mut [u8]) -> usize,
    ) -> Result<(), String> {
        let mut address = region.start;
        let mut page = [0; PAGE_BYTES as usize];
        while address < region.end {
            let count =
                (region.end - address).min(PAGE_BYTES - (address & (PAGE_BYTES - 1))) as usize;
            let got = read(address, &mut page[..count]);
            if got > count {
                return Err("The capture reader returned an invalid byte count.".into());
            }
            let offset = self.payload.len() as u32;
            self.payload.extend_from_slice(&page[..got]);
            let next = address + count as u64;
            self.add(
                address..next,
                (got != 0).then_some(Backing {
                    offset,
                    byte_len: got as u32,
                }),
            );
            address = next;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellation::Cancellation;

    #[test]
    fn bounded_entry_capture_preserves_holes_and_cross_page_instructions() {
        let base = 0x0001_8000_0000;
        let capture = encode_entry_region(
            base..base + 0x20000,
            base + 0x2fff,
            true,
            "fixture",
            &"a".repeat(64),
            |address, bytes| {
                if address == base + 0x4000 {
                    return 0;
                }
                bytes.fill(0x90);
                if address == base + 0x2000 {
                    bytes[4095] = 0xb8;
                }
                if address == base + 0x3000 {
                    bytes[..5].copy_from_slice(&[42, 0, 0, 0, 0xc3]);
                }
                bytes.len()
            },
            |_, _| Imports::default(),
        )
        .unwrap();
        assert!(capture.partial);
        assert_eq!(capture.payload_bytes as u64, MAX_CAPTURE_BYTES - PAGE_BYTES);
        let snapshot =
            recovered::Snapshot::from_bytes(capture.artifact, Cancellation::NEVER).unwrap();
        let manifest = &snapshot.metadata().manifest;
        assert_eq!(
            manifest.capture.as_ref().unwrap().event.as_deref(),
            Some("fixture")
        );
        assert_eq!(manifest.entry_va, base + 0x2fff);
        assert!(
            snapshot
                .disassemble(base + 0x4000, 8, false, Cancellation::NEVER)
                .is_err()
        );
        assert!(
            snapshot
                .disassemble(base + 0x5000, 8, false, Cancellation::NEVER)
                .is_ok()
        );
        let code = snapshot.decompile(0, 8, Cancellation::NEVER).unwrap();
        assert!(code.source.contains("0x2a"));
        assert!(code.source.contains("return eax;"));
    }

    #[test]
    fn incomplete_reads_never_publish_an_unbacked_entry() {
        let identity = "b".repeat(64);
        assert!(
            encode_entry_region(
                0x1000..0x2000,
                0x1010,
                false,
                "fixture",
                &identity,
                |_, _| 8,
                |_, _| Imports::default(),
            )
            .is_err()
        );
        let capture = encode_entry_region(
            0x1000..0x2000,
            0x1010,
            false,
            "fixture",
            &identity,
            |_, bytes| {
                bytes[..17].fill(0xc3);
                17
            },
            |_, _| Imports::default(),
        )
        .unwrap();
        assert_eq!(capture.payload_bytes, 17);
        assert!(capture.partial);
        assert!(
            encode_entry_region(
                0x1000..0x2000,
                0x1010,
                false,
                "fixture",
                &identity,
                |_, bytes| bytes.len() + 1,
                |_, _| Imports::default(),
            )
            .is_err()
        );
    }
}
