//! Evidence for a candidate inside the main image.

use iced_x86::{Decoder, DecoderOptions};
use std::ops::Range;

const PAGE_BYTES: u64 = 4096;
const MAX_BASELINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_INSTRUCTION_BYTES: usize = 15;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetKind {
    ReservedEmpty,
    WritableExecutable,
}

impl TargetKind {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::ReservedEmpty => "executable page in a reserved-empty section",
            Self::WritableExecutable => {
                "instruction bytes changed in a writable executable section"
            }
        }
    }

    pub(super) fn event(self) -> &'static str {
        match self {
            Self::ReservedEmpty => "Execution reached an executable reserved-empty section",
            Self::WritableExecutable => {
                "Execution reached a changed instruction in a writable executable section"
            }
        }
    }
}

pub(super) struct PackerTarget {
    pub(super) range: Range<u64>,
    pub(super) kind: TargetKind,
    baseline: Vec<CodeRun>,
}

struct CodeRun {
    start: u64,
    bytes: Vec<u8>,
}

pub(super) fn read_targets(base: u64, image_size: u64, headers: &[u8]) -> Vec<PackerTarget> {
    const MEM_EXECUTE: u32 = 0x2000_0000;
    const MEM_WRITE: u32 = 0x8000_0000;
    if headers.len() < 0x40 || &headers[..2] != b"MZ" {
        return Vec::new();
    }
    let pe_offset = u32::from_le_bytes(headers[0x3c..0x40].try_into().unwrap()) as usize;
    let Some(pe) = headers
        .get(pe_offset..)
        .filter(|pe| pe.len() >= 24 && &pe[..4] == b"PE\0\0")
    else {
        return Vec::new();
    };
    let section_count = u16::from_le_bytes(pe[6..8].try_into().unwrap()) as usize;
    let optional_size = u16::from_le_bytes(pe[20..22].try_into().unwrap()) as usize;
    let Some(sections) = pe.get(24 + optional_size..) else {
        return Vec::new();
    };
    sections
        .as_chunks::<40>()
        .0
        .iter()
        .take(section_count)
        .filter_map(|section| {
            let virtual_size = u32::from_le_bytes(section[8..12].try_into().unwrap()) as u64;
            let rva = u32::from_le_bytes(section[12..16].try_into().unwrap()) as u64;
            let raw_size = u32::from_le_bytes(section[16..20].try_into().unwrap());
            let flags = u32::from_le_bytes(section[36..40].try_into().unwrap());
            if virtual_size == 0 || rva >= image_size {
                return None;
            }
            let kind = if raw_size == 0 {
                TargetKind::ReservedEmpty
            } else if flags & (MEM_EXECUTE | MEM_WRITE) == (MEM_EXECUTE | MEM_WRITE) {
                TargetKind::WritableExecutable
            } else {
                return None;
            };
            let start = base.checked_add(rva)?;
            let end = start.checked_add(virtual_size.min(image_size - rva))?;
            Some(PackerTarget::new(start..end, kind))
        })
        .collect()
}

impl PackerTarget {
    pub(super) fn new(range: Range<u64>, kind: TargetKind) -> Self {
        Self {
            range,
            kind,
            baseline: Vec::new(),
        }
    }

    pub(super) fn matches(
        &self,
        address: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> usize,
        is_executable: impl FnOnce(u64) -> bool,
    ) -> bool {
        if !self.range.contains(&address) {
            return false;
        }
        if self.kind == TargetKind::ReservedEmpty {
            return is_executable(address);
        }
        let index = self.baseline.partition_point(|run| run.start <= address);
        let Some(run) = index
            .checked_sub(1)
            .and_then(|index| self.baseline.get(index))
        else {
            return false;
        };
        let Some(original) = usize::try_from(address - run.start)
            .ok()
            .and_then(|offset| run.bytes.get(offset..))
        else {
            return false;
        };
        let mut current = [0; MAX_INSTRUCTION_BYTES];
        let limit = original.len().min(current.len());
        let mut count = 0;
        while count < limit {
            let cursor = address + count as u64;
            let size = (limit - count).min(page_remaining(cursor));
            let got = read(cursor, &mut current[count..count + size]).min(size);
            count += got;
            if got != size {
                break;
            }
        }
        if current[..count] == original[..count] {
            return false;
        }
        let instruction =
            Decoder::with_ip(64, &current[..count], address, DecoderOptions::NONE).decode();
        !instruction.is_invalid()
            && current[..instruction.len()] != original[..instruction.len()]
            && is_executable(address)
    }
}

pub(super) fn snapshot_targets(
    targets: &mut [PackerTarget],
    read: impl FnMut(u64, &mut [u8]) -> usize,
) {
    snapshot_with_budget(targets, MAX_BASELINE_BYTES, read);
}

fn snapshot_with_budget(
    targets: &mut [PackerTarget],
    mut budget: usize,
    mut read: impl FnMut(u64, &mut [u8]) -> usize,
) {
    let mut page = [0; PAGE_BYTES as usize];
    for target in targets {
        target.baseline.clear();
        if target.kind != TargetKind::WritableExecutable {
            continue;
        }
        let mut cursor = target.range.start;
        while cursor < target.range.end && budget != 0 {
            let size =
                (target.range.end - cursor).min(page_remaining(cursor).min(budget) as u64) as usize;
            let got = read(cursor, &mut page[..size]).min(size);
            if got != 0 {
                if let Some(run) = target.baseline.last_mut()
                    && run.start + run.bytes.len() as u64 == cursor
                {
                    run.bytes.extend_from_slice(&page[..got]);
                } else {
                    target.baseline.push(CodeRun {
                        start: cursor,
                        bytes: page[..got].to_vec(),
                    });
                }
            }
            cursor += size as u64;
            budget -= size;
        }
    }
}

fn page_remaining(address: u64) -> usize {
    (PAGE_BYTES - address % PAGE_BYTES) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(base: u64, data: &[u8]) -> impl Fn(u64, &mut [u8]) -> usize + '_ {
        move |address, output| {
            let Some(offset) = address
                .checked_sub(base)
                .and_then(|offset| usize::try_from(offset).ok())
            else {
                return 0;
            };
            let Some(input) = data.get(offset..) else {
                return 0;
            };
            let count = input.len().min(output.len());
            output[..count].copy_from_slice(&input[..count]);
            count
        }
    }

    #[test]
    fn unchanged_upx_stub_is_ineligible_even_when_a_later_instruction_changes() {
        // The earlier capture stopped on `push rsi` at packed entry + 1.
        let packed_entry = 0x7ff6_8072_0070;
        let observed = packed_entry + 1;
        let packed = [
            0x53, 0x56, 0x57, 0x55, 0x48, 0x8d, 0x35, 0x85, 0x2f, 0xff, 0xff, 0x48, 0x8d, 0xbe, 0,
            0xe0, 0xfe, 0xff,
        ];
        let mut targets = [PackerTarget::new(
            packed_entry..packed_entry + 0xf90,
            TargetKind::WritableExecutable,
        )];
        snapshot_targets(&mut targets, reader(packed_entry, &packed));
        let target = &targets[0];
        let access_denied =
            |_| panic!("identical instruction never reaches the executable-page check");
        assert!(!target.matches(observed, reader(packed_entry, &packed), access_denied));
        let mut current = packed;
        current[2] = 0x50;
        assert!(!target.matches(observed, reader(packed_entry, &current), access_denied));
        assert!(target.matches(observed + 1, reader(packed_entry, &current), |_| true));
        assert!(!target.matches(observed + 1, reader(packed_entry, &current), |_| false));
    }

    #[test]
    fn complete_changed_instruction_can_span_two_pages() {
        let entry = 0x1ffe;
        let original = [0xb8, 1, 0, 0, 0]; // mov eax, 1
        let changed = [0xb8, 2, 0, 0, 1];
        let mut targets = [PackerTarget::new(
            entry..entry + 5,
            TargetKind::WritableExecutable,
        )];
        snapshot_targets(&mut targets, reader(entry, &original));
        assert_eq!(targets[0].baseline.len(), 1);
        assert!(targets[0].matches(entry, reader(entry, &changed), |_| true));
        assert!(!targets[0].matches(entry, reader(entry, &changed[..4]), |_| true));
        snapshot_targets(&mut targets, reader(entry, &original[..4]));
        assert!(!targets[0].matches(entry, reader(entry, &changed), |_| true));
    }

    #[test]
    fn failed_snapshot_reads_spend_budget_and_leave_a_gap() {
        let entry = 0x1ffe;
        let mut targets = [PackerTarget::new(
            entry..0x3000,
            TargetKind::WritableExecutable,
        )];
        let mut reads = Vec::new();
        snapshot_with_budget(&mut targets, 6, |address, output| {
            reads.push((address, output.len()));
            if address == entry {
                return 0;
            }
            output.fill(0x56);
            output.len()
        });
        assert_eq!(reads, [(entry, 2), (0x2000, 4)]);
        let live = reader(0x2000, &[0x57; 6]);
        assert!(!targets[0].matches(entry, &live, |_| true));
        assert!(targets[0].matches(0x2000, &live, |_| true));
        assert!(!targets[0].matches(0x2004, &live, |_| true));
    }

    #[test]
    fn reserved_empty_target_requires_an_executable_page_and_skips_byte_sampling() {
        let target = PackerTarget::new(0x1000..0x13000, TargetKind::ReservedEmpty);
        let unread = |_, _: &mut [u8]| panic!("reserved range does not use a byte baseline");
        assert!(target.matches(0x125cc, unread, |address| address == 0x125cc));
        assert!(!target.matches(0x125cc, unread, |_| false));
        assert!(!target.matches(0x13000, unread, |_| true));
        assert!(target.kind.reason().contains("reserved-empty"));
        assert!(target.kind.event().contains("reserved-empty"));
    }

    #[test]
    fn parses_only_complete_sections_within_the_mapped_image() {
        let mut headers = [0; 0x40 + 24 + 2 * 40 + 20];
        headers[..2].copy_from_slice(b"MZ");
        headers[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        let pe = &mut headers[0x40..];
        pe[..4].copy_from_slice(b"PE\0\0");
        pe[6..8].copy_from_slice(&3_u16.to_le_bytes());
        // A reserved section and a writable executable section clipped at SizeOfImage.
        for (section, rva, virtual_size, raw_size) in [
            (24, 0x1000_u32, 0x12000_u32, 0_u32),
            (64, 0x13000, 0xe000, 0xd000),
        ] {
            pe[section + 8..section + 12].copy_from_slice(&virtual_size.to_le_bytes());
            pe[section + 12..section + 16].copy_from_slice(&rva.to_le_bytes());
            pe[section + 16..section + 20].copy_from_slice(&raw_size.to_le_bytes());
            pe[section + 36..section + 40].copy_from_slice(&0xe000_0040_u32.to_le_bytes());
        }
        let base = 0x1_4000_0000;
        let targets = read_targets(base, 0x20500, &headers);
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].kind, TargetKind::ReservedEmpty);
        assert_eq!(targets[1].kind, TargetKind::WritableExecutable);
        assert_eq!(targets[1].range, base + 0x13000..base + 0x20500);
        assert!(read_targets(base, 0x20500, &headers[..0x45]).is_empty());
        assert!(read_targets(u64::MAX - 1, 0x20500, &headers).is_empty());
    }
}
