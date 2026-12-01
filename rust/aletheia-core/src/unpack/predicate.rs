//! Stage predicate: is one transfer of control an unpacked stage? (T01-P1)
//!
//! [`classify`] is pure. It takes the main image's [`Layout`] and one
//! [`Transfer`] (where `RIP` came from and went, `rsp`, the memory region it
//! landed in, and whether its page changed since arming) and returns a scored
//! [`StageCandidate`] or nothing. One hard signal is required:
//!
//! - a committed executable page of a reserved-empty section
//!   (`SizeOfRawData == 0`, so it loads as zeros);
//! - a committed executable main-image page whose content changed after
//!   arming (a page-hash baseline or a write-trap record);
//! - committed executable `MEM_PRIVATE` or `MEM_MAPPED` memory outside every
//!   loaded module.
//!
//! Soft signals raise the score: a transfer out of the entry section, `rsp`
//! equal to its value at the entry breakpoint (the stub restored its
//! registers), and an MZ/PE header at a private or mapped region's allocation
//! base (a reflective load). A cross-section transfer alone is not a hard
//! signal, an unchanged writable executable entry section never fires (the
//! recorded UPX false positive one byte past the entry), and `MEM_IMAGE`
//! memory past a module's `SizeOfImage` is never a candidate. A T05
//! `entry_stub` match (master plan C24) is a soft signal still to come.
//!
//! [`StageTracker`] is the state the single-step loop keeps around
//! `classify`. At the entry breakpoint it hashes the pages of the entry
//! section and of every other writable executable section (SHA-256 per page,
//! at most [`MAX_BASELINE_BYTES`]) and records `rsp`. Afterwards it re-checks
//! only the main-image page `RIP` enters from another page, tracks the
//! previous `RIP` per thread, and asks for the region type outside every
//! module so `MEM_MAPPED` views qualify. Whether a step is inside a module is
//! [`in_any_module`] over the loaded [`ModuleRange`]s. It reads the target
//! only through [`TargetMemory`], so replays of recorded layouts run on every
//! host.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ops::Range;

/// Granularity of the page baseline and of "the page `RIP` enters".
pub const PAGE_BYTES: u64 = 4096;
/// Upper bound on the bytes hashed into the page baseline at arming.
pub const MAX_BASELINE_BYTES: u64 = 16 * 1024 * 1024;
/// Section headers read from an image; the PE/COFF limit.
pub const MAX_SECTIONS: usize = 96;
/// Candidates a run keeps in `UnpackResult::candidates`.
pub const MAX_CANDIDATES: usize = 16;

/// Score of a candidate with its hard signal and no soft signal.
pub const HARD_SIGNAL_SCORE: u8 = 50;
/// Added when the transfer left the entry section.
pub const LEFT_ENTRY_SECTION_SCORE: u8 = 20;
/// Added when `rsp` equals its value at the entry breakpoint.
pub const STACK_RESTORED_SCORE: u8 = 20;
/// Added for an MZ/PE header at a private or mapped region's allocation base.
pub const IMAGE_HEADER_SCORE: u8 = 10;

const MAX_BASELINE_PAGES: usize = (MAX_BASELINE_BYTES / PAGE_BYTES) as usize;
const HEADER_BYTES: usize = 0x400;

// `MEMORY_BASIC_INFORMATION` values (WinNT.h).
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_FREE: u32 = 0x1_0000;
const MEM_PRIVATE: u32 = 0x2_0000;
const MEM_MAPPED: u32 = 0x4_0000;
const MEM_IMAGE: u32 = 0x100_0000;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
const PAGE_GUARD: u32 = 0x100;
const PAGE_MODIFIERS: u32 = PAGE_GUARD | 0x200 | 0x400;

/// The main image as the predicate sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    /// `[base, base + SizeOfImage)`.
    pub image: Range<u64>,
    /// `base + AddressOfEntryPoint`.
    pub static_entry: u64,
    /// Sections in header order, each clipped to `image`.
    pub sections: Vec<SectionView>,
}

/// One section of the main image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionView {
    /// Mapped range: `VirtualSize` (or `SizeOfRawData` when it is 0) from the
    /// section's RVA, clipped to the image.
    pub range: Range<u64>,
    /// `SizeOfRawData == 0`: the section loads as zeros.
    pub reserved_empty: bool,
    /// Both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` are set.
    pub rwx: bool,
    /// `range` holds the static entry.
    pub contains_entry: bool,
}

impl Layout {
    /// Parses the section table from the first bytes of a mapped image.
    /// `None` for a missing MZ or PE signature, a truncated file or optional
    /// header, or an image range past the address space. Sections that are
    /// empty, start at or past `SizeOfImage`, or do not fit in `headers` are
    /// left out; at most [`MAX_SECTIONS`] are read.
    pub fn from_headers(base: u64, image_size: u64, headers: &[u8]) -> Option<Self> {
        const MEM_EXECUTE: u32 = 0x2000_0000;
        const MEM_WRITE: u32 = 0x8000_0000;
        let image = base..base.checked_add(image_size)?;
        if headers.get(..2)? != b"MZ" {
            return None;
        }
        let pe_offset = usize::try_from(le_u32(headers, 0x3c)?).ok()?;
        let pe = headers.get(pe_offset..)?;
        if pe.get(..4)? != b"PE\0\0" {
            return None;
        }
        let section_count = usize::from(le_u16(pe, 6)?);
        let optional_size = usize::from(le_u16(pe, 20)?);
        // AddressOfEntryPoint is at offset 16 of either optional header.
        if optional_size < 20 {
            return None;
        }
        let static_entry = base.checked_add(u64::from(le_u32(pe, 24 + 16)?))?;
        let table = pe.get(24 + optional_size..)?;
        let sections = table
            .as_chunks::<40>()
            .0
            .iter()
            .take(section_count.min(MAX_SECTIONS))
            .filter_map(|header| {
                let virtual_size = u64::from(section_u32(header, 8));
                let rva = u64::from(section_u32(header, 12));
                let raw_size = section_u32(header, 16);
                let flags = section_u32(header, 36);
                let size = if virtual_size != 0 {
                    virtual_size
                } else {
                    u64::from(raw_size)
                };
                if size == 0 || rva >= image_size {
                    return None;
                }
                let start = base.checked_add(rva)?;
                let end = start.checked_add(size.min(image_size - rva))?;
                Some(SectionView {
                    contains_entry: (start..end).contains(&static_entry),
                    range: start..end,
                    reserved_empty: raw_size == 0,
                    rwx: flags & (MEM_EXECUTE | MEM_WRITE) == MEM_EXECUTE | MEM_WRITE,
                })
            })
            .collect();
        Some(Self {
            image,
            static_entry,
            sections,
        })
    }

    /// The first section whose range holds `va`.
    pub fn section_at(&self, va: u64) -> Option<&SectionView> {
        self.sections
            .iter()
            .find(|section| section.range.contains(&va))
    }

    /// The first section that holds the static entry.
    pub fn entry_section(&self) -> Option<&SectionView> {
        self.sections.iter().find(|section| section.contains_entry)
    }

    /// True inside a reserved-empty or writable executable section: the
    /// sections the step profile counts as `image_target`.
    pub fn in_target(&self, va: u64) -> bool {
        self.section_at(va)
            .is_some_and(|section| section.reserved_empty || section.rwx)
    }
}

/// `MEMORY_BASIC_INFORMATION.State`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RegionState {
    /// The query failed or returned another value.
    #[default]
    Unknown,
    Free,
    Reserved,
    Committed,
}

/// `MEMORY_BASIC_INFORMATION.Type`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RegionKind {
    /// The query failed, the region is free, or the value is unexpected.
    #[default]
    Unknown,
    Private,
    Mapped,
    Image,
}

/// The memory region holding a transfer's destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegionInfo {
    pub state: RegionState,
    pub kind: RegionKind,
    /// Raw `Protect`, modifiers (`PAGE_GUARD`, `PAGE_NOCACHE`,
    /// `PAGE_WRITECOMBINE`) included.
    pub protect: u32,
    pub allocation_base: u64,
    /// Inside a loaded module's `[base, base + SizeOfImage)`, the main image
    /// included.
    pub in_module: bool,
    /// An MZ/PE header sits at `allocation_base`. Only read for private and
    /// mapped regions that already carry a hard signal.
    pub image_header_at_base: bool,
}

impl RegionInfo {
    /// Builds the region from a `VirtualQueryEx` answer.
    pub fn from_query(state: u32, kind: u32, protect: u32, allocation_base: u64) -> Self {
        Self {
            state: match state {
                MEM_COMMIT => RegionState::Committed,
                MEM_RESERVE => RegionState::Reserved,
                MEM_FREE => RegionState::Free,
                _ => RegionState::Unknown,
            },
            kind: match kind {
                MEM_PRIVATE => RegionKind::Private,
                MEM_MAPPED => RegionKind::Mapped,
                MEM_IMAGE => RegionKind::Image,
                _ => RegionKind::Unknown,
            },
            protect,
            allocation_base,
            in_module: false,
            image_header_at_base: false,
        }
    }

    /// Committed with an executable protection, ignoring modifiers.
    pub fn is_committed_executable(&self) -> bool {
        self.state == RegionState::Committed
            && matches!(
                self.protect & !PAGE_MODIFIERS,
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            )
    }

    /// Committed executable `MEM_PRIVATE`: the step profile's `private` class.
    pub fn is_private_executable(&self) -> bool {
        self.kind == RegionKind::Private && self.is_committed_executable()
    }

    /// Committed, unguarded, and readable, so reading it changes nothing in
    /// the target.
    pub fn is_readable(&self) -> bool {
        let protect = self.protect & !PAGE_MODIFIERS;
        self.state == RegionState::Committed
            && self.protect & PAGE_GUARD == 0
            && protect != PAGE_NOACCESS
            && protect != PAGE_EXECUTE
            && protect != 0
    }
}

/// One transfer of control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The previous `RIP` on the same thread, when known.
    pub from: Option<u64>,
    pub to: u64,
    pub rsp: u64,
    /// `rsp` at arming (the entry breakpoint).
    pub entry_rsp: Option<u64>,
    pub region: RegionInfo,
    /// Whether `to`'s page changed after arming; `None` when the page has no
    /// baseline or could not be read again.
    pub page_changed: Option<bool>,
}

/// The hard signal behind a candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Trigger {
    ReservedEmptySection,
    ChangedPage,
    PrivateExecutable,
    MappedExecutable,
}

impl Trigger {
    /// The capture provenance text for a stop on this trigger.
    pub fn event(self) -> &'static str {
        match self {
            Self::ReservedEmptySection => "Execution reached an executable reserved-empty section",
            Self::ChangedPage => "Execution reached a main-image page that changed after arming",
            Self::PrivateExecutable => "Execution reached a private executable region",
            Self::MappedExecutable => "Execution reached a mapped executable view",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::ReservedEmptySection | Self::ChangedPage => "in-image entry candidate",
            Self::PrivateExecutable | Self::MappedExecutable => "write-then-execute detected",
        }
    }
}

/// One signal behind a candidate, hard or soft.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum Evidence {
    ReservedEmptySection { section: Range<u64> },
    PageChanged { page: u64 },
    PrivateRegion { allocation_base: u64, protect: u32 },
    MappedRegion { allocation_base: u64, protect: u32 },
    LeftEntrySection { from: u64, section: Range<u64> },
    StackRestored { rsp: u64 },
    ImageHeaderAtAllocationBase { allocation_base: u64 },
}

impl Evidence {
    fn describe(&self) -> String {
        match self {
            Self::ReservedEmptySection { section } => format!(
                "executable page in the reserved-empty section [{:#x}, {:#x})",
                section.start, section.end
            ),
            Self::PageChanged { page } => format!("page {page:#x} changed after arming"),
            Self::PrivateRegion {
                allocation_base,
                protect,
            } => format!(
                "fresh MEM_PRIVATE executable, allocation {allocation_base:#x}, protect {protect:#x}"
            ),
            Self::MappedRegion {
                allocation_base,
                protect,
            } => format!(
                "MEM_MAPPED executable view, allocation {allocation_base:#x}, protect {protect:#x}"
            ),
            Self::LeftEntrySection { from, section } => format!(
                "left the entry section [{:#x}, {:#x}) from {from:#x}",
                section.start, section.end
            ),
            Self::StackRestored { rsp } => format!("rsp {rsp:#x} equals the entry rsp"),
            Self::ImageHeaderAtAllocationBase { allocation_base } => {
                format!("MZ/PE header at allocation base {allocation_base:#x}")
            }
        }
    }
}

/// A transfer that carries a hard signal, scored as an original entry point.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageCandidate {
    /// The transfer's destination.
    pub va: u64,
    pub trigger: Trigger,
    /// [`HARD_SIGNAL_SCORE`] plus each soft signal's weight, at most 100.
    pub score: u8,
    /// The hard signal first, then the soft signals.
    pub evidence: Vec<Evidence>,
}

impl StageCandidate {
    /// `UnpackResult::reason` for a run that stopped on this candidate.
    pub fn reason(&self, main_base: u64) -> String {
        let signals = self
            .evidence
            .iter()
            .map(Evidence::describe)
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{} at {:#x} (score {}: {signals}; main_base {main_base:#x})",
            self.trigger.label(),
            self.va,
            self.score,
        )
    }
}

/// The highest-scored candidate, the earliest among equals.
pub fn top_candidate(candidates: &[StageCandidate]) -> Option<&StageCandidate> {
    candidates
        .iter()
        .rev()
        .max_by_key(|candidate| candidate.score)
}

/// Classifies one transfer. See the module docs for the signals.
pub fn classify(layout: &Layout, transfer: &Transfer) -> Option<StageCandidate> {
    let to = transfer.to;
    let region = &transfer.region;
    if !region.is_committed_executable() {
        return None;
    }
    let mut evidence = Vec::with_capacity(4);
    let trigger = if layout.image.contains(&to) {
        match layout.section_at(to) {
            Some(section) if section.reserved_empty => {
                evidence.push(Evidence::ReservedEmptySection {
                    section: section.range.clone(),
                });
                Trigger::ReservedEmptySection
            }
            _ if transfer.page_changed == Some(true) => {
                evidence.push(Evidence::PageChanged { page: page_of(to) });
                Trigger::ChangedPage
            }
            _ => return None,
        }
    } else if region.in_module {
        return None;
    } else {
        let allocation_base = region.allocation_base;
        let protect = region.protect;
        match region.kind {
            RegionKind::Private => {
                evidence.push(Evidence::PrivateRegion {
                    allocation_base,
                    protect,
                });
                Trigger::PrivateExecutable
            }
            RegionKind::Mapped => {
                evidence.push(Evidence::MappedRegion {
                    allocation_base,
                    protect,
                });
                Trigger::MappedExecutable
            }
            // Image memory outside every module: past a `SizeOfImage`.
            RegionKind::Image | RegionKind::Unknown => return None,
        }
    };
    let mut score = HARD_SIGNAL_SCORE;
    if let Some(entry) = layout.entry_section()
        && let Some(from) = transfer.from
        && entry.range.contains(&from)
        && !entry.range.contains(&to)
    {
        evidence.push(Evidence::LeftEntrySection {
            from,
            section: entry.range.clone(),
        });
        score = score.saturating_add(LEFT_ENTRY_SECTION_SCORE);
    }
    if transfer.entry_rsp == Some(transfer.rsp) {
        evidence.push(Evidence::StackRestored { rsp: transfer.rsp });
        score = score.saturating_add(STACK_RESTORED_SCORE);
    }
    if region.image_header_at_base
        && matches!(
            trigger,
            Trigger::PrivateExecutable | Trigger::MappedExecutable
        )
    {
        evidence.push(Evidence::ImageHeaderAtAllocationBase {
            allocation_base: region.allocation_base,
        });
        score = score.saturating_add(IMAGE_HEADER_SCORE);
    }
    Some(StageCandidate {
        va: to,
        trigger,
        score,
        evidence,
    })
}

/// How [`StageTracker`] reads the target.
pub trait TargetMemory {
    /// The region holding `address`; `RegionInfo::default()` when the query
    /// fails. `in_module` and `image_header_at_base` are filled in by the
    /// tracker.
    fn region(&mut self, address: u64) -> RegionInfo;
    /// Reads main-image bytes at `address`, never past the region holding
    /// it and never from a guarded page, and returns the count read.
    fn read_image(&mut self, address: u64, bytes: &mut [u8]) -> usize;
    /// Reads target bytes at `address` and returns the count read.
    fn read(&mut self, address: u64, bytes: &mut [u8]) -> usize;
}

/// One stop of the stepped thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub thread: u32,
    pub rip: u64,
    pub rsp: u64,
    /// Inside a loaded module, the main image included: [`in_any_module`].
    pub in_module: bool,
}

/// A loaded module as its load event reports it: `base` and `SizeOfImage`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleRange {
    pub base: u64,
    /// `SizeOfImage`; a module that reports zero still covers its base.
    pub size: u64,
}

impl ModuleRange {
    /// True for `address` in `[base, base + SizeOfImage)`, with the end
    /// saturating at the top of the address space.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && address < self.base.saturating_add(self.size.max(1))
    }
}

/// True when `address` is inside any of `modules`: how the single-step loop
/// fills [`Step::in_module`] and [`RegionInfo::in_module`].
pub fn in_any_module(modules: impl IntoIterator<Item = ModuleRange>, address: u64) -> bool {
    modules.into_iter().any(|module| module.contains(address))
}

#[derive(Debug)]
struct PageBaseline {
    page: u64,
    digest: [u8; 32],
    changed: bool,
}

/// The single-step loop's state around [`classify`].
#[derive(Debug, Default)]
pub struct StageTracker {
    layout: Layout,
    armed: bool,
    entry_rsp: Option<u64>,
    previous: Option<(u32, u64)>,
    /// Sorted by page.
    baseline: Vec<PageBaseline>,
}

impl StageTracker {
    pub fn new(layout: Layout) -> Self {
        Self {
            layout,
            ..Self::default()
        }
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// True once [`Self::arm`] ran; main-image signals need it.
    pub fn is_armed(&self) -> bool {
        self.armed
    }

    /// Pages with a baseline digest.
    pub fn baselined_pages(&self) -> usize {
        self.baseline.len()
    }

    /// Arms the main-image signals at the entry breakpoint, after the entry
    /// byte is restored: records `entry_rsp`, makes `entry` the thread's
    /// previous `RIP`, and hashes each page of the entry section and then of
    /// the other writable executable sections, at most
    /// [`MAX_BASELINE_BYTES`]. A page that does not read in full spends its
    /// share of the budget and gets no baseline. Returns the pages hashed.
    pub fn arm(
        &mut self,
        thread: u32,
        entry: u64,
        entry_rsp: Option<u64>,
        memory: &mut impl TargetMemory,
    ) -> usize {
        self.armed = true;
        self.entry_rsp = entry_rsp;
        self.previous = Some((thread, entry));
        self.baseline.clear();
        let mut page_bytes = vec![0; PAGE_BYTES as usize];
        for page in self.tracked_pages() {
            if memory.read_image(page, &mut page_bytes) == page_bytes.len() {
                self.baseline.push(PageBaseline {
                    page,
                    digest: Sha256::digest(&page_bytes).into(),
                    changed: false,
                });
            }
        }
        self.baseline.len()
    }

    /// One counted single step. `region` is the caller's query of `rip`
    /// outside every module, when it already made one. Main-image steps are
    /// classified only after arming and only when `rip` enters its page from
    /// another page or the thread has no previous `RIP`; steps in other
    /// modules never are.
    pub fn step(
        &mut self,
        step: Step,
        region: Option<RegionInfo>,
        memory: &mut impl TargetMemory,
    ) -> Option<StageCandidate> {
        let from = self.previous_on(step.thread);
        self.previous = Some((step.thread, step.rip));
        if self.layout.image.contains(&step.rip) {
            if !self.armed || from.is_some_and(|from| page_of(from) == page_of(step.rip)) {
                return None;
            }
            let page_changed = self.page_changed(step.rip, memory);
            let region = RegionInfo {
                in_module: true,
                ..region.unwrap_or_else(|| memory.region(step.rip))
            };
            self.classify_at(from, step, region, page_changed)
        } else if step.in_module {
            None
        } else {
            let mut region = RegionInfo {
                in_module: false,
                ..region.unwrap_or_else(|| memory.region(step.rip))
            };
            if matches!(region.kind, RegionKind::Private | RegionKind::Mapped)
                && region.is_committed_executable()
                && memory.region(region.allocation_base).is_readable()
            {
                let mut header = [0; HEADER_BYTES];
                let count = memory
                    .read(region.allocation_base, &mut header)
                    .min(HEADER_BYTES);
                region.image_header_at_base = has_image_header(&header[..count]);
            }
            self.classify_at(from, step, region, None)
        }
    }

    /// Execution reached `step.rip`, in a page the write tracker (guard
    /// pages) saw written. Classified as a changed page whether or not the
    /// tracker is armed.
    pub fn written_page_executed(
        &mut self,
        step: Step,
        memory: &mut impl TargetMemory,
    ) -> Option<StageCandidate> {
        let from = self.previous_on(step.thread);
        self.previous = Some((step.thread, step.rip));
        let page = page_of(step.rip);
        if let Ok(index) = self
            .baseline
            .binary_search_by_key(&page, |state| state.page)
        {
            self.baseline[index].changed = true;
        }
        let region = RegionInfo {
            in_module: step.in_module,
            ..memory.region(step.rip)
        };
        self.classify_at(from, step, region, Some(true))
    }

    fn previous_on(&self, thread: u32) -> Option<u64> {
        self.previous
            .filter(|&(previous, _)| previous == thread)
            .map(|(_, rip)| rip)
    }

    fn classify_at(
        &self,
        from: Option<u64>,
        step: Step,
        region: RegionInfo,
        page_changed: Option<bool>,
    ) -> Option<StageCandidate> {
        classify(
            &self.layout,
            &Transfer {
                from,
                to: step.rip,
                rsp: step.rsp,
                entry_rsp: self.entry_rsp,
                region,
                page_changed,
            },
        )
    }

    /// Re-reads `rip`'s page when it has a baseline. A changed page stays
    /// changed without further reads.
    fn page_changed(&mut self, rip: u64, memory: &mut impl TargetMemory) -> Option<bool> {
        let page = page_of(rip);
        let index = self
            .baseline
            .binary_search_by_key(&page, |state| state.page)
            .ok()?;
        if self.baseline[index].changed {
            return Some(true);
        }
        let mut page_bytes = vec![0; PAGE_BYTES as usize];
        if memory.read_image(page, &mut page_bytes) != page_bytes.len() {
            return None;
        }
        let changed = <[u8; 32]>::from(Sha256::digest(&page_bytes)) != self.baseline[index].digest;
        self.baseline[index].changed = changed;
        Some(changed)
    }

    /// The pages [`Self::arm`] hashes, sorted and unique: the entry section's
    /// first, then those of the other writable executable sections, until the
    /// budget is spent. Reserved-empty sections need no baseline.
    fn tracked_pages(&self) -> Vec<u64> {
        let entry = self
            .layout
            .entry_section()
            .filter(|section| !section.reserved_empty);
        let writable = self
            .layout
            .sections
            .iter()
            .filter(|section| section.rwx && !section.reserved_empty);
        let mut pages = BTreeSet::new();
        for section in entry.into_iter().chain(writable) {
            let mut page = page_of(section.range.start);
            while page < section.range.end {
                if pages.len() == MAX_BASELINE_PAGES {
                    return pages.into_iter().collect();
                }
                pages.insert(page);
                let Some(next) = page.checked_add(PAGE_BYTES) else {
                    break;
                };
                page = next;
            }
        }
        pages.into_iter().collect()
    }
}

/// True when `bytes` start with an MZ header whose `e_lfanew` points at a
/// `PE\0\0` signature inside `bytes`.
pub fn has_image_header(bytes: &[u8]) -> bool {
    bytes.starts_with(b"MZ")
        && le_u32(bytes, 0x3c)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| bytes.get(offset..offset.checked_add(4)?))
            .is_some_and(|signature| signature == b"PE\0\0")
}

fn page_of(address: u64) -> u64 {
    address & !(PAGE_BYTES - 1)
}

fn le_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn section_u32(header: &[u8; 40], at: usize) -> u32 {
    u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The local `pack.ps1` UPX build (spec §2) at the M1 replay base.
    const BASE: u64 = 0x7ff6_8070_0000;
    const UPX_IMAGE_SIZE: u64 = 0x23000;
    /// (RVA, VirtualSize, SizeOfRawData, Characteristics).
    const UPX0: (u32, u32, u32, u32) = (0x1000, 0x13000, 0, 0xe000_0080);
    const UPX1: (u32, u32, u32, u32) = (0x14000, 0xe000, 0xd400, 0xe000_0040);
    const UPX2: (u32, u32, u32, u32) = (0x22000, 0x1000, 0x200, 0xc000_0040);
    const UPX_ENTRY_RVA: u32 = 0x20c20;
    const OEP_RVA: u64 = 0x125cc;
    const KERNEL32: Range<u64> = 0x7ffc_3cbd_0000..0x7ffc_3cc9_b000;
    const ENTRY_RSP: u64 = 0x14_ff28;
    const RX: u32 = PAGE_EXECUTE_READ;
    const RWX: u32 = PAGE_EXECUTE_READWRITE;

    /// A PE32+ header block with `sections` as (RVA, VirtualSize,
    /// SizeOfRawData, Characteristics).
    fn headers(entry_rva: u32, sections: &[(u32, u32, u32, u32)]) -> Vec<u8> {
        let pe = 0x80;
        let table = pe + 24 + 0xf0;
        let mut bytes = vec![0; (table + sections.len() * 40).max(0x1000)];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        bytes[pe..pe + 4].copy_from_slice(b"PE\0\0");
        bytes[pe + 4..pe + 6].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[pe + 6..pe + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        bytes[pe + 20..pe + 22].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[pe + 24..pe + 26].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[pe + 40..pe + 44].copy_from_slice(&entry_rva.to_le_bytes());
        for (index, &(rva, virtual_size, raw_size, flags)) in sections.iter().enumerate() {
            let at = table + index * 40;
            bytes[at + 8..at + 12].copy_from_slice(&virtual_size.to_le_bytes());
            bytes[at + 12..at + 16].copy_from_slice(&rva.to_le_bytes());
            bytes[at + 16..at + 20].copy_from_slice(&raw_size.to_le_bytes());
            bytes[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
        }
        bytes
    }

    fn layout(image_size: u64, entry_rva: u32, sections: &[(u32, u32, u32, u32)]) -> Layout {
        Layout::from_headers(BASE, image_size, &headers(entry_rva, sections)).unwrap()
    }

    fn upx_layout(entry_rva: u32) -> Layout {
        layout(UPX_IMAGE_SIZE, entry_rva, &[UPX0, UPX1, UPX2])
    }

    fn region(kind: RegionKind, protect: u32, allocation_base: u64) -> RegionInfo {
        RegionInfo {
            state: RegionState::Committed,
            kind,
            protect,
            allocation_base,
            ..RegionInfo::default()
        }
    }

    /// Target memory: regions by range (first match wins), bytes in
    /// contiguous blocks, and a log of every read.
    #[derive(Default)]
    struct Fake {
        image: Range<u64>,
        regions: Vec<(Range<u64>, RegionInfo)>,
        blocks: Vec<(u64, Vec<u8>)>,
        failing_pages: Vec<u64>,
        image_reads: Vec<u64>,
        reads: Vec<u64>,
    }

    impl Fake {
        fn with_image(image_size: u64) -> Self {
            Self {
                image: BASE..BASE + image_size,
                ..Self::default()
            }
        }

        fn upx() -> Self {
            let mut fake = Self::with_image(UPX_IMAGE_SIZE);
            fake.map(BASE..BASE + 0x1000, region(RegionKind::Image, 0x02, BASE));
            fake.map(
                BASE + 0x1000..BASE + 0x14000,
                region(RegionKind::Image, RWX, BASE),
            );
            fake.map(
                BASE + 0x14000..BASE + 0x22000,
                region(RegionKind::Image, RWX, BASE),
            );
            fake.map(
                BASE + 0x22000..BASE + 0x23000,
                region(RegionKind::Image, 0x04, BASE),
            );
            fake.map(KERNEL32, region(RegionKind::Image, RX, KERNEL32.start));
            // UPX0 loads as zeros; UPX1 holds the compressed data and the stub.
            fake.block(BASE + 0x1000, vec![0; 0x13000]);
            fake.block(
                BASE + 0x14000,
                (0..0xe000_u32).map(|index| (index * 7 + 3) as u8).collect(),
            );
            fake
        }

        fn map(&mut self, range: Range<u64>, info: RegionInfo) {
            self.regions.push((range, info));
        }

        fn block(&mut self, start: u64, bytes: Vec<u8>) {
            self.blocks.push((start, bytes));
        }

        fn find(&self, address: u64) -> Option<(u64, &Vec<u8>)> {
            self.blocks
                .iter()
                .find(|(start, block)| (*start..*start + block.len() as u64).contains(&address))
                .map(|(start, block)| (*start, block))
        }

        fn write(&mut self, address: u64, bytes: &[u8]) {
            let (start, block) = self
                .blocks
                .iter_mut()
                .find(|(start, block)| (*start..*start + block.len() as u64).contains(&address))
                .unwrap();
            let offset = (address - *start) as usize;
            block[offset..offset + bytes.len()].copy_from_slice(bytes);
        }

        fn copy(&self, address: u64, bytes: &mut [u8]) -> usize {
            let Some((start, block)) = self.find(address) else {
                return 0;
            };
            let input = &block[(address - start) as usize..];
            let count = input.len().min(bytes.len());
            bytes[..count].copy_from_slice(&input[..count]);
            count
        }
    }

    impl TargetMemory for Fake {
        fn region(&mut self, address: u64) -> RegionInfo {
            self.regions
                .iter()
                .find(|(range, _)| range.contains(&address))
                .map(|(_, info)| *info)
                .unwrap_or_default()
        }

        fn read_image(&mut self, address: u64, bytes: &mut [u8]) -> usize {
            self.image_reads.push(address);
            if !self.image.contains(&address) || self.failing_pages.contains(&page_of(address)) {
                return 0;
            }
            self.copy(address, bytes)
        }

        fn read(&mut self, address: u64, bytes: &mut [u8]) -> usize {
            self.reads.push(address);
            self.copy(address, bytes)
        }
    }

    /// A step of thread 1 inside a loaded module (the main image included).
    fn step(rip: u64, rsp: u64) -> Step {
        Step {
            thread: 1,
            rip,
            rsp,
            in_module: true,
        }
    }

    /// A step of thread 1 outside every module.
    fn outside(rip: u64, rsp: u64) -> Step {
        Step {
            in_module: false,
            ..step(rip, rsp)
        }
    }

    fn drive(tracker: &mut StageTracker, memory: &mut Fake, steps: &[Step]) -> Vec<StageCandidate> {
        steps
            .iter()
            .filter_map(|&step| tracker.step(step, None, memory))
            .collect()
    }

    #[test]
    fn layout_reads_the_local_upx_section_table() {
        let layout = upx_layout(UPX_ENTRY_RVA);
        assert_eq!(layout.image, BASE..BASE + UPX_IMAGE_SIZE);
        assert_eq!(layout.static_entry, BASE + 0x20c20);
        assert_eq!(
            layout.sections,
            [
                SectionView {
                    range: BASE + 0x1000..BASE + 0x14000,
                    reserved_empty: true,
                    rwx: true,
                    contains_entry: false,
                },
                SectionView {
                    range: BASE + 0x14000..BASE + 0x22000,
                    reserved_empty: false,
                    rwx: true,
                    contains_entry: true,
                },
                SectionView {
                    range: BASE + 0x22000..BASE + 0x23000,
                    reserved_empty: false,
                    rwx: false,
                    contains_entry: false,
                },
            ]
        );
        assert_eq!(layout.entry_section().unwrap().range.start, BASE + 0x14000);
        assert!(layout.in_target(BASE + OEP_RVA));
        assert!(layout.in_target(BASE + 0x21fff));
        assert!(!layout.in_target(BASE + 0x22000));
        assert!(!layout.in_target(BASE + 0x800));
    }

    #[test]
    fn layout_rejects_malformed_headers_and_keeps_only_complete_sections() {
        let full = headers(UPX_ENTRY_RVA, &[UPX0, UPX1, UPX2]);
        // The table ends inside the third section header.
        let table = 0x80 + 24 + 0xf0;
        let cut = Layout::from_headers(BASE, UPX_IMAGE_SIZE, &full[..table + 2 * 40 + 20]).unwrap();
        assert_eq!(cut.sections.len(), 2);
        // A section at or past SizeOfImage is dropped; one crossing it is clipped.
        let clipped = Layout::from_headers(BASE, 0x20500, &full).unwrap();
        assert_eq!(clipped.sections.len(), 2);
        assert_eq!(clipped.sections[1].range, BASE + 0x14000..BASE + 0x20500);
        assert!(Layout::from_headers(u64::MAX - 0x1000, UPX_IMAGE_SIZE, &full).is_none());
        assert!(Layout::from_headers(BASE, UPX_IMAGE_SIZE, &full[..0x3e]).is_none());
        // The optional header ends before AddressOfEntryPoint.
        assert!(Layout::from_headers(BASE, UPX_IMAGE_SIZE, &full[..0x80 + 24 + 16]).is_none());
        let mut bad = full.clone();
        bad[0] = b'N';
        assert!(Layout::from_headers(BASE, UPX_IMAGE_SIZE, &bad).is_none());
        let mut far = full.clone();
        far[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Layout::from_headers(BASE, UPX_IMAGE_SIZE, &far).is_none());
        let mut short_optional = full.clone();
        short_optional[0x80 + 20..0x80 + 22].copy_from_slice(&19_u16.to_le_bytes());
        assert!(Layout::from_headers(BASE, UPX_IMAGE_SIZE, &short_optional).is_none());
        // A header claiming 0xffff sections reads at most MAX_SECTIONS.
        let many: Vec<_> = (0..100)
            .map(|index| (0x1000 * (index + 1), 0x1000, 0x200, 0x6000_0020))
            .collect();
        let mut wide = headers(0x1000, &many);
        wide[0x80 + 6..0x80 + 8].copy_from_slice(&u16::MAX.to_le_bytes());
        let layout = Layout::from_headers(BASE, 0x20_0000, &wide).unwrap();
        assert_eq!(layout.sections.len(), MAX_SECTIONS);
    }

    #[test]
    fn upx_replay_has_no_candidate_at_entry_plus_one_and_0x125cc_is_top() {
        let layout = upx_layout(UPX_ENTRY_RVA);
        let entry = layout.static_entry;
        let mut memory = Fake::upx();
        let mut tracker = StageTracker::new(layout);
        // The 14 UPX1 pages; UPX0 is reserved-empty and UPX2 is not RWX.
        assert_eq!(tracker.arm(1, entry, Some(ENTRY_RSP), &mut memory), 14);
        memory.image_reads.clear();

        // push rbx at the entry, then push rsi at entry + 1: same page.
        let early = drive(
            &mut tracker,
            &mut memory,
            &[
                step(entry + 1, ENTRY_RSP - 8),
                step(entry + 2, ENTRY_RSP - 16),
            ],
        );
        assert!(early.is_empty(), "{early:?}");
        assert!(
            memory.image_reads.is_empty(),
            "same-page steps read nothing"
        );
        // The stub inflates into UPX0; it has no baseline to compare with.
        memory.write(BASE + 0x1000, &[0x48, 0x83, 0xec, 0x28]);
        memory.write(BASE + 0x12000, &[0xcc; 0x600]);
        // A call into kernel32, the return to another stub page, and a jump
        // back to the entry page with the registers restored.
        let stub = drive(
            &mut tracker,
            &mut memory,
            &[
                step(KERNEL32.start + 0x1_6ac0, ENTRY_RSP - 0x40),
                step(BASE + 0x21004, ENTRY_RSP - 0x38),
                step(BASE + 0x20d10, ENTRY_RSP),
            ],
        );
        assert!(stub.is_empty(), "{stub:?}");
        assert_eq!(memory.image_reads, [BASE + 0x21000, BASE + 0x20000]);

        // jmp to the original entry; later code on the same and another page.
        let candidates = drive(
            &mut tracker,
            &mut memory,
            &[
                step(BASE + OEP_RVA, ENTRY_RSP),
                step(BASE + OEP_RVA + 4, ENTRY_RSP - 0x28),
                step(BASE + 0x1010, ENTRY_RSP - 0x30),
            ],
        );
        assert_eq!(candidates.len(), 2, "{candidates:?}");
        let top = top_candidate(&candidates).unwrap();
        assert_eq!(top.va - BASE, OEP_RVA);
        assert_eq!(top.trigger, Trigger::ReservedEmptySection);
        assert_eq!(top.score, 90);
        assert_eq!(
            top.evidence,
            [
                Evidence::ReservedEmptySection {
                    section: BASE + 0x1000..BASE + 0x14000
                },
                Evidence::LeftEntrySection {
                    from: BASE + 0x20d10,
                    section: BASE + 0x14000..BASE + 0x22000
                },
                Evidence::StackRestored { rsp: ENTRY_RSP },
            ]
        );
        assert_eq!(candidates[1].va, BASE + 0x1010);
        assert_eq!(candidates[1].score, HARD_SIGNAL_SCORE);
        let reason = top.reason(BASE);
        assert!(
            reason.starts_with("in-image entry candidate at 0x7ff6807125cc (score 90: "),
            "{reason}"
        );
        assert!(reason.ends_with("; main_base 0x7ff680700000)"), "{reason}");
        assert_eq!(
            top.trigger.event(),
            "Execution reached an executable reserved-empty section"
        );
    }

    #[test]
    fn recorded_upx_entry_plus_one_is_not_a_candidate_even_after_a_later_instruction_changes() {
        // The guest-kit build stopped on `push rsi` at its entry 0x20070 + 1.
        let packed = [
            0x53, 0x56, 0x57, 0x55, 0x48, 0x8d, 0x35, 0x85, 0x2f, 0xff, 0xff, 0x48, 0x8d, 0xbe, 0,
            0xe0, 0xfe, 0xff,
        ];
        let layout = upx_layout(0x20070);
        let entry = layout.static_entry;
        let mut memory = Fake::upx();
        memory.write(entry, &packed);
        let mut tracker = StageTracker::new(layout.clone());
        tracker.arm(1, entry, Some(ENTRY_RSP), &mut memory);
        memory.write(entry + 2, &[0x50]);
        assert_eq!(
            tracker.step(step(entry + 1, ENTRY_RSP - 8), None, &mut memory),
            None
        );

        // classify alone: an RWX entry-section page that did not change, or
        // whose change is unknown, is not a hard signal.
        let rwx = RegionInfo {
            in_module: true,
            ..region(RegionKind::Image, RWX, BASE)
        };
        for page_changed in [Some(false), None] {
            let transfer = Transfer {
                from: Some(entry),
                to: entry + 1,
                rsp: ENTRY_RSP,
                entry_rsp: Some(ENTRY_RSP),
                region: rwx,
                page_changed,
            };
            assert_eq!(classify(&layout, &transfer), None, "{page_changed:?}");
        }

        // Entering the changed page from another page is a candidate.
        tracker.step(step(KERNEL32.start, ENTRY_RSP - 0x40), None, &mut memory);
        let candidate = tracker
            .step(step(entry + 7, ENTRY_RSP - 0x38), None, &mut memory)
            .unwrap();
        assert_eq!(candidate.trigger, Trigger::ChangedPage);
        assert_eq!(
            candidate.evidence,
            [Evidence::PageChanged {
                page: BASE + 0x20000
            }]
        );
    }

    #[test]
    fn changed_and_unchanged_writable_executable_pages() {
        // A stub in .stub (RX, entry) decrypts into .code (RWX, raw data).
        let layout = layout(
            0x6000,
            0x4010,
            &[
                (0x1000, 0x3000, 0x3000, 0xe000_0020),
                (0x4000, 0x1000, 0x200, 0x6000_0020),
            ],
        );
        let mut memory = Fake::with_image(0x6000);
        memory.map(
            BASE + 0x1000..BASE + 0x4000,
            region(RegionKind::Image, RWX, BASE),
        );
        memory.map(
            BASE + 0x4000..BASE + 0x5000,
            region(RegionKind::Image, RX, BASE),
        );
        memory.block(BASE + 0x1000, vec![0x90; 0x4000]);
        let mut tracker = StageTracker::new(layout);
        // The entry page and the three .code pages.
        assert_eq!(
            tracker.arm(1, BASE + 0x4010, Some(ENTRY_RSP), &mut memory),
            4
        );

        let unchanged = drive(
            &mut tracker,
            &mut memory,
            &[
                step(BASE + 0x1000, ENTRY_RSP),
                step(BASE + 0x4020, ENTRY_RSP),
            ],
        );
        assert!(unchanged.is_empty(), "{unchanged:?}");
        memory.write(BASE + 0x2ff0, &[0xc3]);
        // Another page of the same section stays unchanged.
        let other_page = drive(
            &mut tracker,
            &mut memory,
            &[
                step(BASE + 0x1000, ENTRY_RSP),
                step(BASE + 0x4020, ENTRY_RSP),
            ],
        );
        assert!(other_page.is_empty(), "{other_page:?}");
        let candidate = tracker
            .step(step(BASE + 0x2000, ENTRY_RSP - 8), None, &mut memory)
            .unwrap();
        assert_eq!(candidate.trigger, Trigger::ChangedPage);
        assert_eq!(
            candidate.score,
            HARD_SIGNAL_SCORE + LEFT_ENTRY_SECTION_SCORE
        );
        assert_eq!(
            candidate.trigger.event(),
            "Execution reached a main-image page that changed after arming"
        );

        // A changed page stays changed after the stub restores its bytes,
        // without another read.
        memory.write(BASE + 0x2ff0, &[0x90]);
        tracker.step(step(BASE + 0x4020, ENTRY_RSP), None, &mut memory);
        memory.image_reads.clear();
        assert!(
            tracker
                .step(step(BASE + 0x2004, ENTRY_RSP), None, &mut memory)
                .is_some()
        );
        assert!(memory.image_reads.is_empty());
    }

    #[test]
    fn cross_section_transfer_in_an_unchanged_image_is_not_a_candidate() {
        // .text (entry) and .text2, both RX and unchanged.
        let layout = layout(
            0x4000,
            0x1000,
            &[
                (0x1000, 0x1000, 0x1000, 0x6000_0020),
                (0x2000, 0x1000, 0x1000, 0x6000_0020),
            ],
        );
        let mut memory = Fake::with_image(0x4000);
        memory.map(
            BASE + 0x1000..BASE + 0x3000,
            region(RegionKind::Image, RX, BASE),
        );
        memory.block(BASE + 0x1000, vec![0xc3; 0x2000]);
        let mut tracker = StageTracker::new(layout.clone());
        assert_eq!(
            tracker.arm(1, BASE + 0x1000, Some(ENTRY_RSP), &mut memory),
            1
        );
        let candidates = drive(
            &mut tracker,
            &mut memory,
            &[
                step(BASE + 0x2000, ENTRY_RSP - 8),
                step(BASE + 0x1004, ENTRY_RSP),
            ],
        );
        assert!(candidates.is_empty(), "{candidates:?}");
        // Even an unchanged page reached with the entry stack is not enough.
        let transfer = Transfer {
            from: Some(BASE + 0x1004),
            to: BASE + 0x2000,
            rsp: ENTRY_RSP,
            entry_rsp: Some(ENTRY_RSP),
            region: RegionInfo {
                in_module: true,
                ..region(RegionKind::Image, RX, BASE)
            },
            page_changed: Some(false),
        };
        assert_eq!(classify(&layout, &transfer), None);
    }

    #[test]
    fn reserved_empty_section_needs_arming_and_a_committed_executable_page() {
        let layout = upx_layout(UPX_ENTRY_RVA);
        let mut memory = Fake::upx();
        let mut tracker = StageTracker::new(layout.clone());
        assert!(!tracker.is_armed());
        assert_eq!(
            tracker.step(step(BASE + OEP_RVA, ENTRY_RSP), None, &mut memory),
            None
        );
        tracker.arm(1, layout.static_entry, Some(ENTRY_RSP), &mut memory);
        assert!(tracker.is_armed());
        for (state, protect) in [
            (RegionState::Committed, 0x04),
            (RegionState::Committed, PAGE_NOACCESS),
            (RegionState::Reserved, RWX),
            (RegionState::Unknown, RWX),
        ] {
            let transfer = Transfer {
                from: Some(layout.static_entry),
                to: BASE + OEP_RVA,
                rsp: ENTRY_RSP,
                entry_rsp: Some(ENTRY_RSP),
                region: RegionInfo {
                    state,
                    in_module: true,
                    ..region(RegionKind::Image, protect, BASE)
                },
                page_changed: None,
            };
            assert_eq!(classify(&layout, &transfer), None, "{state:?} {protect:#x}");
        }
        // PAGE_GUARD on an executable page is a modifier, not a refusal.
        let guarded = Transfer {
            from: None,
            to: BASE + OEP_RVA,
            rsp: 0,
            entry_rsp: None,
            region: region(RegionKind::Image, RX | PAGE_GUARD, BASE),
            page_changed: None,
        };
        let candidate = classify(&layout, &guarded).unwrap();
        assert_eq!(
            (candidate.trigger, candidate.score),
            (Trigger::ReservedEmptySection, HARD_SIGNAL_SCORE)
        );
    }

    #[test]
    fn raw_canary_private_region_replay_fires() {
        // The raw canary: entry RVA 0x125cc in .text at 0x1000.
        let layout = layout(
            0x1b000,
            0x125cc,
            &[
                (0x1000, 0x13000, 0x13000, 0x6000_0020),
                (0x14000, 0x5000, 0x5000, 0x4000_0040),
            ],
        );
        let private = 0x1d_0000;
        let mut memory = Fake::with_image(0x1b000);
        memory.map(
            BASE + 0x1000..BASE + 0x14000,
            region(RegionKind::Image, RX, BASE),
        );
        memory.map(KERNEL32, region(RegionKind::Image, RX, KERNEL32.start));
        memory.map(
            private..private + 0x1000,
            region(RegionKind::Private, RWX, private),
        );
        memory.block(BASE + 0x1000, vec![0xcc; 0x13000]);
        // xor rax, rax ; ret
        memory.block(private, vec![0x48, 0x31, 0xc0, 0xc3]);
        let mut tracker = StageTracker::new(layout);
        tracker.arm(1, BASE + 0x125cc, Some(ENTRY_RSP), &mut memory);
        // main, VirtualAlloc in kernel32, back to main.
        let before = drive(
            &mut tracker,
            &mut memory,
            &[
                step(BASE + 0x125d0, ENTRY_RSP - 8),
                step(KERNEL32.start + 0x1000, ENTRY_RSP - 0x60),
                step(BASE + 0x2000, ENTRY_RSP - 0x58),
            ],
        );
        assert!(before.is_empty(), "{before:?}");
        // `call rax`, with the loop's own query of the region.
        let queried = memory.region(private);
        let candidate = tracker
            .step(
                outside(private, ENTRY_RSP - 0x60),
                Some(queried),
                &mut memory,
            )
            .unwrap();
        assert_eq!(candidate.trigger, Trigger::PrivateExecutable);
        assert_eq!(
            candidate.score,
            HARD_SIGNAL_SCORE + LEFT_ENTRY_SECTION_SCORE
        );
        assert_eq!(
            candidate.evidence[0],
            Evidence::PrivateRegion {
                allocation_base: private,
                protect: RWX
            }
        );
        let reason = candidate.reason(BASE);
        assert!(
            reason.starts_with(
                "write-then-execute detected at 0x1d0000 (score 70: fresh MEM_PRIVATE executable"
            ),
            "{reason}"
        );
        assert_eq!(
            candidate.trigger.event(),
            "Execution reached a private executable region"
        );

        // Private executable memory fires before arming too, as before P1.
        let mut unarmed = StageTracker::new(Layout::default());
        assert!(
            unarmed
                .step(outside(private, 0), None, &mut memory)
                .is_some()
        );
    }

    #[test]
    fn mapped_view_and_reflective_load_outside_every_module_fire() {
        let view = 0x2_4000_0000;
        let loaded = 0x2_5000_0000;
        let mut memory = Fake::default();
        memory.map(view..view + 0x2000, region(RegionKind::Mapped, RX, view));
        memory.map(
            loaded..loaded + 0x1000,
            region(RegionKind::Private, 0x04, loaded),
        );
        memory.map(
            loaded + 0x1000..loaded + 0x3000,
            region(RegionKind::Private, RX, loaded),
        );
        let mut image = headers(0x1000, &[(0x1000, 0x2000, 0x2000, 0x6000_0020)]);
        image.truncate(0x400);
        memory.block(loaded, image);
        let mut tracker = StageTracker::new(upx_layout(UPX_ENTRY_RVA));

        let mapped = tracker
            .step(outside(view + 0x10, 0), None, &mut memory)
            .unwrap();
        assert_eq!(mapped.trigger, Trigger::MappedExecutable);
        assert_eq!(mapped.score, HARD_SIGNAL_SCORE);
        assert_eq!(
            mapped.evidence,
            [Evidence::MappedRegion {
                allocation_base: view,
                protect: RX
            }]
        );
        assert_eq!(
            mapped.trigger.event(),
            "Execution reached a mapped executable view"
        );

        let reflective = tracker
            .step(outside(loaded + 0x1200, 0), None, &mut memory)
            .unwrap();
        assert_eq!(reflective.trigger, Trigger::PrivateExecutable);
        assert_eq!(reflective.score, HARD_SIGNAL_SCORE + IMAGE_HEADER_SCORE);
        assert_eq!(
            reflective.evidence[1],
            Evidence::ImageHeaderAtAllocationBase {
                allocation_base: loaded
            }
        );

        // A guarded allocation base is not read, so no header signal.
        memory.regions[1].1.protect = 0x04 | PAGE_GUARD;
        memory.reads.clear();
        let guarded = tracker
            .step(outside(loaded + 0x1200, 0), None, &mut memory)
            .unwrap();
        assert_eq!(guarded.score, HARD_SIGNAL_SCORE);
        assert!(memory.reads.is_empty());
    }

    #[test]
    fn image_memory_past_a_modules_size_of_image_is_never_a_candidate() {
        // ntdll's CFG dispatch page just past its SizeOfImage (T01-P6 log).
        let ntdll = 0x7ffc_3dad_0000;
        let ntdll_end = ntdll + 0x26_c000;
        let mut memory = Fake::default();
        memory.map(
            ntdll_end..ntdll_end + 0x1000,
            region(RegionKind::Image, RX, ntdll),
        );
        let layout = upx_layout(UPX_ENTRY_RVA);
        let mut tracker = StageTracker::new(layout.clone());
        tracker.arm(1, layout.static_entry, Some(ENTRY_RSP), &mut Fake::upx());
        assert_eq!(
            tracker.step(outside(ntdll_end + 0xc0, ENTRY_RSP), None, &mut memory),
            None
        );
        // Not even with a changed-page report and the entry stack.
        let transfer = Transfer {
            from: Some(layout.static_entry),
            to: ntdll_end + 0xc0,
            rsp: ENTRY_RSP,
            entry_rsp: Some(ENTRY_RSP),
            region: region(RegionKind::Image, RX, ntdll),
            page_changed: Some(true),
        };
        assert_eq!(classify(&layout, &transfer), None);
    }

    #[test]
    fn module_ranges_are_half_open_and_saturate() {
        let module = ModuleRange {
            base: KERNEL32.start,
            size: KERNEL32.end - KERNEL32.start,
        };
        assert!(!module.contains(KERNEL32.start - 1));
        assert!(module.contains(KERNEL32.start));
        assert!(module.contains(KERNEL32.end - 1));
        assert!(!module.contains(KERNEL32.end));
        let empty = ModuleRange {
            base: BASE,
            size: 0,
        };
        assert!(empty.contains(BASE));
        assert!(!empty.contains(BASE + 1));
        let top = ModuleRange {
            base: u64::MAX - 0xfff,
            size: 0x2000,
        };
        assert!(top.contains(u64::MAX - 1));
        assert!(!top.contains(u64::MAX - 0x1000));
        assert!(!in_any_module([], BASE));
        assert!(in_any_module([empty, module], KERNEL32.start));
        assert!(!in_any_module([empty, module], KERNEL32.end));
    }

    #[test]
    fn module_boundaries_are_exact() {
        let layout = upx_layout(UPX_ENTRY_RVA);
        let modules = [
            ModuleRange {
                base: BASE,
                size: UPX_IMAGE_SIZE,
            },
            ModuleRange {
                base: KERNEL32.start,
                size: KERNEL32.end - KERNEL32.start,
            },
        ];
        // A step as the single-step loop builds it, `in_module` included.
        let at = |rip: u64, rsp: u64| Step {
            thread: 1,
            rip,
            rsp,
            in_module: in_any_module(modules, rip),
        };
        let mut memory = Fake::upx();
        let after_image = BASE + UPX_IMAGE_SIZE;
        // Private RWX pages on both sides of each of kernel32's ends and just
        // past the main image. Only the pages outside every module may fire;
        // the ones inside kernel32 are private in name only, to show that the
        // module range alone decides.
        for start in [
            KERNEL32.start - 0x1000,
            KERNEL32.start,
            KERNEL32.end - 0x1000,
            KERNEL32.end,
        ] {
            memory.regions.insert(
                0,
                (
                    start..start + 0x1000,
                    region(RegionKind::Private, RWX, start),
                ),
            );
        }
        memory.map(
            after_image..after_image + 0x1000,
            region(RegionKind::Private, RWX, after_image),
        );
        let mut tracker = StageTracker::new(layout.clone());
        tracker.arm(1, layout.static_entry, Some(ENTRY_RSP), &mut memory);
        let steps = [
            at(KERNEL32.start - 1, 0),
            at(KERNEL32.start, 0),
            at(KERNEL32.end - 1, 0),
            at(KERNEL32.end, 0),
            // The main image's last byte, in UPX2 (not executable).
            at(BASE + UPX_IMAGE_SIZE - 1, 0),
            at(after_image, ENTRY_RSP),
        ];
        assert_eq!(
            steps.map(|step| step.in_module),
            [false, true, true, false, true, false]
        );
        let candidates = drive(&mut tracker, &mut memory, &steps);
        let fired: Vec<(u64, Trigger)> = candidates
            .iter()
            .map(|candidate| (candidate.va, candidate.trigger))
            .collect();
        assert_eq!(
            fired,
            [
                (KERNEL32.start - 1, Trigger::PrivateExecutable),
                (KERNEL32.end, Trigger::PrivateExecutable),
                (after_image, Trigger::PrivateExecutable),
            ]
        );
        // From UPX2, not the entry section; the stack matches the entry rsp.
        assert_eq!(
            candidates[2].score,
            HARD_SIGNAL_SCORE + STACK_RESTORED_SCORE
        );

        // `classify` itself refuses a region inside another module, however
        // it is protected, and accepts the same region outside every module.
        let transfer = |in_module: bool| Transfer {
            from: None,
            to: KERNEL32.end - 1,
            rsp: 0,
            entry_rsp: None,
            region: RegionInfo {
                in_module,
                ..region(RegionKind::Private, RWX, KERNEL32.end - 0x1000)
            },
            page_changed: None,
        };
        assert_eq!(classify(&layout, &transfer(true)), None);
        assert_eq!(
            classify(&layout, &transfer(false)).map(|candidate| candidate.trigger),
            Some(Trigger::PrivateExecutable)
        );
    }

    #[test]
    fn baseline_is_bounded_entry_first_and_failed_reads_leave_gaps() {
        // A 17 MiB writable executable section below a two-page entry section.
        let big = 17 * 1024 * 1024;
        let entry = BASE + 0x120_0000;
        let layout = layout(
            0x2000_0000,
            0x120_0000,
            &[
                (0x1000, big, big, 0xe000_0020),
                (0x120_0000, 0x2000, 0x2000, 0x6000_0020),
            ],
        );
        let mut memory = Fake::with_image(0x2000_0000);
        memory.failing_pages.push(entry + 0x1000);
        memory.block(BASE + 0x1000, vec![0x90; big as usize]);
        memory.block(entry, vec![0x90; 0x2000]);
        let mut tracker = StageTracker::new(layout);
        // Both entry pages spend budget; the unreadable one gets no baseline.
        assert_eq!(
            tracker.arm(1, entry, None, &mut memory),
            MAX_BASELINE_PAGES - 1
        );
        assert_eq!(tracker.baselined_pages(), MAX_BASELINE_PAGES - 1);
        assert_eq!(memory.image_reads.len(), MAX_BASELINE_PAGES);
        let last_tracked = BASE + 0x1000 + (MAX_BASELINE_PAGES as u64 - 3) * PAGE_BYTES;
        assert_eq!(memory.image_reads[MAX_BASELINE_PAGES - 3], last_tracked);
        assert_eq!(
            memory.image_reads[MAX_BASELINE_PAGES - 2..],
            [entry, entry + 0x1000]
        );

        memory.map(
            BASE..BASE + 0x2000_0000,
            region(RegionKind::Image, RWX, BASE),
        );
        let untracked = last_tracked + PAGE_BYTES;
        memory.write(last_tracked, &[0xc3]);
        memory.write(untracked, &[0xc3]);
        assert!(
            tracker
                .step(step(last_tracked, 0), None, &mut memory)
                .is_some()
        );
        assert_eq!(tracker.step(step(untracked, 0), None, &mut memory), None);
        // The gap page has no baseline, so its change stays unknown.
        memory.failing_pages.clear();
        memory.write(entry + 0x1000, &[0xc3]);
        assert_eq!(
            tracker.step(step(entry + 0x1000, 0), None, &mut memory),
            None
        );
    }

    #[test]
    fn unknown_or_uncommitted_regions_never_fire() {
        let mut tracker = StageTracker::new(upx_layout(UPX_ENTRY_RVA));
        let mut memory = Fake::default();
        // A failed context read leaves RIP 0 in an unknown region.
        assert_eq!(tracker.step(outside(0, 0), None, &mut memory), None);
        for (state, protect) in [
            (RegionState::Reserved, RWX),
            (RegionState::Free, RWX),
            (RegionState::Committed, 0x04),
        ] {
            let info = RegionInfo {
                state,
                ..region(RegionKind::Private, protect, 0x1000_0000)
            };
            assert_eq!(
                tracker.step(outside(0x1000_0000, 0), Some(info), &mut memory),
                None,
                "{state:?} {protect:#x}"
            );
        }
        assert!(memory.reads.is_empty());
    }

    #[test]
    fn a_write_trap_record_fires_as_a_changed_page() {
        let layout = upx_layout(UPX_ENTRY_RVA);
        let mut memory = Fake::upx();
        memory.regions.insert(
            0,
            (
                BASE + 0x22000..BASE + 0x23000,
                region(RegionKind::Image, RX, BASE),
            ),
        );
        let mut tracker = StageTracker::new(layout);
        let written = Step {
            thread: 4,
            rip: BASE + 0x22010,
            rsp: 0,
            in_module: true,
        };
        let candidate = tracker.written_page_executed(written, &mut memory).unwrap();
        assert_eq!(candidate.trigger, Trigger::ChangedPage);
        assert_eq!(
            candidate.evidence,
            [Evidence::PageChanged {
                page: BASE + 0x22000
            }]
        );
        // A write record for a baselined page makes it stay changed.
        tracker.arm(4, BASE + 0x20c20, None, &mut memory);
        let stub = Step {
            rip: BASE + 0x21008,
            ..written
        };
        assert!(tracker.written_page_executed(stub, &mut memory).is_some());
        memory.image_reads.clear();
        let in_kernel32 = Step {
            rip: KERNEL32.start,
            ..written
        };
        assert_eq!(tracker.step(in_kernel32, None, &mut memory), None);
        assert!(tracker.step(stub, None, &mut memory).is_some());
        assert!(memory.image_reads.is_empty());
    }

    #[test]
    fn a_thread_without_a_previous_rip_enters_its_page() {
        let layout = upx_layout(UPX_ENTRY_RVA);
        let mut memory = Fake::upx();
        let mut tracker = StageTracker::new(layout.clone());
        tracker.arm(1, layout.static_entry, None, &mut memory);
        memory.image_reads.clear();
        let other = Step {
            thread: 2,
            ..step(layout.static_entry + 1, 0)
        };
        assert_eq!(tracker.step(other, None, &mut memory), None);
        assert_eq!(memory.image_reads, [BASE + 0x20000]);
        // Thread 1 again: the one previous RIP kept belongs to thread 2.
        assert_eq!(
            tracker.step(step(layout.static_entry + 2, 0), None, &mut memory),
            None
        );
        assert_eq!(memory.image_reads.len(), 2);
    }

    #[test]
    fn region_info_maps_query_values() {
        let info = RegionInfo::from_query(0x1000, 0x2_0000, 0x40 | 0x200, 0x30_0000);
        assert_eq!(
            (info.state, info.kind, info.allocation_base),
            (RegionState::Committed, RegionKind::Private, 0x30_0000)
        );
        assert!(info.is_private_executable() && info.is_readable());
        assert_eq!(
            RegionInfo::from_query(0x2000, 0x4_0000, 0, 0).state,
            RegionState::Reserved
        );
        assert_eq!(
            RegionInfo::from_query(0x1_0000, 0, 0, 0).state,
            RegionState::Free
        );
        assert_eq!(
            RegionInfo::from_query(0x1000, 0x4_0000, RX, 0).kind,
            RegionKind::Mapped
        );
        assert_eq!(
            RegionInfo::from_query(7, 7, RX, 0).kind,
            RegionKind::Unknown
        );
        let image = RegionInfo::from_query(0x1000, 0x100_0000, RX, 0);
        assert_eq!(image.kind, RegionKind::Image);
        assert!(image.is_committed_executable() && !image.is_private_executable());
        for protect in [PAGE_NOACCESS, PAGE_EXECUTE, 0x04 | PAGE_GUARD, 0] {
            let info = RegionInfo::from_query(0x1000, 0x2_0000, protect, 0);
            assert!(!info.is_readable(), "{protect:#x}");
        }
        for protect in [0x02, 0x04, 0x08, RX, RWX, PAGE_EXECUTE_WRITECOPY] {
            let info = RegionInfo::from_query(0x1000, 0x2_0000, protect, 0);
            assert!(info.is_readable(), "{protect:#x}");
        }
        assert!(!RegionInfo::from_query(0x1000, 0x2_0000, 0x04, 0).is_committed_executable());
        assert!(!RegionInfo::from_query(0x2000, 0x2_0000, RX, 0).is_readable());
    }

    #[test]
    fn image_header_check_is_bounded() {
        let header = headers(0x1000, &[]);
        assert!(has_image_header(&header[..0x84]));
        assert!(!has_image_header(&header[..0x83]));
        assert!(!has_image_header(&header[..0x3f]));
        assert!(!has_image_header(b"MZ"));
        let mut far = header.clone();
        far[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(!has_image_header(&far));
        let mut no_signature = header.clone();
        no_signature[0x81] = b'X';
        assert!(!has_image_header(&no_signature));
    }

    #[test]
    fn top_candidate_prefers_the_highest_score_then_the_earliest() {
        let candidate = |va, score| StageCandidate {
            va,
            trigger: Trigger::ChangedPage,
            score,
            evidence: Vec::new(),
        };
        assert_eq!(top_candidate(&[]), None);
        let candidates = [
            candidate(1, 50),
            candidate(2, 90),
            candidate(3, 90),
            candidate(4, 70),
        ];
        assert_eq!(top_candidate(&candidates).unwrap().va, 2);
    }

    #[test]
    fn candidates_serialize_with_tagged_evidence() {
        let candidate = StageCandidate {
            va: BASE + OEP_RVA,
            trigger: Trigger::ReservedEmptySection,
            score: 90,
            evidence: vec![
                Evidence::ReservedEmptySection {
                    section: BASE + 0x1000..BASE + 0x14000,
                },
                Evidence::StackRestored { rsp: ENTRY_RSP },
            ],
        };
        let json = serde_json::to_value(&candidate).unwrap();
        assert_eq!(json["trigger"], "ReservedEmptySection");
        assert_eq!(json["evidence"][0]["kind"], "ReservedEmptySection");
        assert_eq!(json["evidence"][0]["section"]["start"], BASE + 0x1000);
        assert_eq!(json["evidence"][1]["kind"], "StackRestored");
        let parsed: StageCandidate = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, candidate);
    }

    #[test]
    fn unpack_results_without_candidates_deserialize_with_an_empty_list() {
        use crate::unpack::UnpackResult;

        // A result as written before T01-P1.
        let old = r#"{"detected": true, "oep": 140696693581260, "main_base": 140696693506048,
            "exit_code": null, "gave_up": false, "reason": "earlier result", "events": [],
            "steps": 12}"#;
        let result: UnpackResult = serde_json::from_str(old).unwrap();
        assert!(result.candidates.is_empty());
        assert_eq!((result.steps, result.oep), (12, Some(BASE + OEP_RVA)));

        let mut current = result.clone();
        current.candidates.push(StageCandidate {
            va: BASE + OEP_RVA,
            trigger: Trigger::ReservedEmptySection,
            score: 90,
            evidence: vec![Evidence::StackRestored { rsp: ENTRY_RSP }],
        });
        let json = serde_json::to_string(&current).unwrap();
        let parsed: UnpackResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.candidates, current.candidates);
    }
}
