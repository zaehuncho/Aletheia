//! The breakpoint arbiter's bookkeeping (T08 §4.4).
//!
//! One [`Arbiter`] owns every breakpoint of a session: software breakpoints
//! (an `int3` plus the shadow byte it covers) and the four debug-register
//! slots. It decides what memory reads show (shadow bytes, never `0xCC`),
//! what a memory write really writes (the `int3` stays and the shadow takes
//! the new byte), and what DR0–DR3/DR7 each thread gets. It does no I/O, so
//! the Windows engine and the tests share it.
//!
//! Recently removed software breakpoints are remembered ([`MAX_RETIRED`]), so
//! an `int3` hit that another thread raised before the removal can be told
//! from a foreign breakpoint.

use crate::dynamic::target::{BpId, DynError, HardwareAccess};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

pub const INT3: u8 = 0xCC;
pub const HARDWARE_SLOTS: usize = 4;
pub const MAX_SOFTWARE_BREAKPOINTS: usize = 65_536;
/// Removed software breakpoint addresses kept for stale-hit checks.
pub const MAX_RETIRED: usize = 256;
/// Instrumentation records kept per session; later ones are counted.
pub const MAX_INSTRUMENTATION: usize = 65_536;

/// DR6 bits B0–B3: which slot's condition was met.
pub const DR6_HIT_MASK: u64 = 0xF;
/// DR6 bit BS: the exception came from the trap flag.
pub const DR6_SINGLE_STEP: u64 = 1 << 14;

/// Who planted a software breakpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// The caller, through `set_breakpoint`.
    User,
    /// A `Resume::RunTo` target; removed at the next stop.
    RunTo,
    /// A `Resume::StepOver` return address for one thread; removed at the
    /// next stop. Other threads pass it without stopping.
    StepOver { tid: u32 },
    /// The engine's own one-shot breakpoint at the main entry point, which
    /// re-applies the debug registers the loader discarded (see
    /// [`Arbiter::add_loader_rearm`]). Invisible to the caller.
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoftwareBreakpoint {
    pub id: BpId,
    pub va: u64,
    /// The byte the `int3` replaced (or a later write's byte there).
    pub shadow: u8,
    pub owner: Owner,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareBreakpoint {
    pub id: BpId,
    pub va: u64,
    pub len: u8,
    pub access: HardwareAccess,
}

/// What [`Arbiter::remove`] took out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removed {
    Software(SoftwareBreakpoint),
    Hardware {
        slot: u8,
        bp: HardwareBreakpoint,
    },
    /// The caller's breakpoint is gone but the `int3` stays for the pending
    /// loader re-arm at the same address.
    Demoted,
}

/// What [`Arbiter::finish_loader_rearm`] found at a hit address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderRearm {
    /// No loader re-arm is pending at this address.
    NotPending,
    /// The re-arm is done; a caller breakpoint shares the address and stays.
    Shared,
    /// The re-arm is done and its engine-only breakpoint was removed: write
    /// the shadow byte back.
    Removed(SoftwareBreakpoint),
}

/// Where the main thread stands relative to the end of loader
/// initialization, as far as the engine can tell.
///
/// The loader ends with `NtContinue` on the main thread's initial context,
/// which resets that thread's debug registers (see
/// [`Arbiter::add_loader_rearm`]). The engine sees the end only as a trap at
/// the main entry point: a hardware breakpoint cannot watch it, since that
/// same `NtContinue` clears it. An `int3` at the entry is a change to the
/// target the caller may not want (anti-debug checks read it, and a TLS
/// callback that decrypts the entry would decrypt the `0xCC`), so the engine
/// plants one only for a hardware breakpoint armed while the main thread is
/// known to be in the loader, and otherwise reports what it cannot know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderPhase {
    /// Up to and at the `Initial` stop: the main thread is in the loader.
    Loading,
    /// The `Initial` stop was left with an `int3` at the main entry (the
    /// engine's or the caller's), so the main thread is in the loader until
    /// it reaches that `int3`.
    Watched,
    /// The main thread reached its entry point.
    Done,
    /// The `Initial` stop was left with nothing at the main entry, or that
    /// `int3` was removed before the main thread reached it: the main thread
    /// may or may not still be in the loader.
    Unknown,
}

impl LoaderPhase {
    /// The phase once the session resumes from the `Initial` stop;
    /// `entry_armed` says whether an `int3` is at the main entry then.
    pub fn leave_initial(self, entry_armed: bool) -> Self {
        match self {
            Self::Loading if entry_armed => Self::Watched,
            Self::Loading => Self::Unknown,
            other => other,
        }
    }

    /// The `int3` at the main entry was removed before the main thread
    /// reached it.
    pub fn entry_unarmed(self) -> Self {
        match self {
            Self::Watched => Self::Unknown,
            other => other,
        }
    }

    /// Whether a hardware breakpoint armed now needs the loader re-arm at the
    /// main entry: only while the main thread is known to be in the loader.
    pub fn needs_rearm(self) -> bool {
        matches!(self, Self::Loading | Self::Watched)
    }
}

/// DR0–DR3 and DR7 for one thread.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DebugRegisters {
    pub address: [u64; HARDWARE_SLOTS],
    pub dr7: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Location {
    Software(u64),
    Hardware(u8),
}

#[derive(Debug, Default)]
pub struct Arbiter {
    next_id: u32,
    software: BTreeMap<u64, SoftwareBreakpoint>,
    by_id: BTreeMap<BpId, Location>,
    hardware: [Option<HardwareBreakpoint>; HARDWARE_SLOTS],
    retired: VecDeque<u64>,
    loader_rearm: Option<u64>,
}

impl Arbiter {
    pub fn new() -> Self {
        Self::default()
    }

    fn allocate_id(&mut self) -> Result<BpId, DynError> {
        let id = BpId(self.next_id);
        self.next_id = self.next_id.checked_add(1).ok_or(DynError::Limit {
            what: "breakpoint id",
            limit: u32::MAX as usize,
        })?;
        Ok(id)
    }

    /// Records a software breakpoint whose original byte is `shadow`. The
    /// caller writes the `int3` afterwards and calls [`Arbiter::remove`] if
    /// that write fails.
    ///
    /// An engine-only [`Owner::Internal`] breakpoint at `va` is handed over
    /// instead: it keeps its `int3` and shadow and gets the new owner and id
    /// (the caller then writes nothing).
    pub fn add_software(&mut self, va: u64, shadow: u8, owner: Owner) -> Result<BpId, DynError> {
        if let Some(existing) = self.software.get(&va).copied() {
            if existing.owner != Owner::Internal || owner == Owner::Internal {
                return Err(DynError::DuplicateBreakpoint { va });
            }
            let id = self.allocate_id()?;
            self.by_id.remove(&existing.id);
            self.by_id.insert(id, Location::Software(va));
            self.software.insert(
                va,
                SoftwareBreakpoint {
                    id,
                    owner,
                    ..existing
                },
            );
            return Ok(id);
        }
        if self.software.len() >= MAX_SOFTWARE_BREAKPOINTS {
            return Err(DynError::Limit {
                what: "software breakpoint",
                limit: MAX_SOFTWARE_BREAKPOINTS,
            });
        }
        let id = self.allocate_id()?;
        self.software.insert(
            va,
            SoftwareBreakpoint {
                id,
                va,
                shadow,
                owner,
            },
        );
        self.by_id.insert(id, Location::Software(va));
        self.retired.retain(|&old| old != va);
        Ok(id)
    }

    /// Takes the lowest free debug-register slot.
    pub fn add_hardware(
        &mut self,
        va: u64,
        len: u8,
        access: HardwareAccess,
    ) -> Result<(BpId, u8), DynError> {
        validate_hardware(va, len, access)?;
        let slot = self
            .hardware
            .iter()
            .position(Option::is_none)
            .ok_or(DynError::NoHardwareSlot)?;
        let id = self.allocate_id()?;
        self.hardware[slot] = Some(HardwareBreakpoint {
            id,
            va,
            len,
            access,
        });
        let slot = slot as u8;
        self.by_id.insert(id, Location::Hardware(slot));
        Ok((id, slot))
    }

    pub fn remove(&mut self, id: BpId) -> Result<Removed, DynError> {
        match self.by_id.remove(&id) {
            Some(Location::Software(va)) => {
                if self.loader_rearm == Some(va)
                    && let Some(bp) = self.software.get_mut(&va)
                    && bp.owner != Owner::Internal
                {
                    let internal = BpId(self.next_id);
                    self.next_id = self.next_id.checked_add(1).ok_or(DynError::Limit {
                        what: "breakpoint id",
                        limit: u32::MAX as usize,
                    })?;
                    bp.id = internal;
                    bp.owner = Owner::Internal;
                    self.by_id.insert(internal, Location::Software(va));
                    return Ok(Removed::Demoted);
                }
                let bp = self
                    .software
                    .remove(&va)
                    .ok_or(DynError::UnknownBreakpoint(id))?;
                if self.retired.len() >= MAX_RETIRED {
                    self.retired.pop_front();
                }
                self.retired.push_back(va);
                Ok(Removed::Software(bp))
            }
            Some(Location::Hardware(slot)) => {
                let bp = self.hardware[usize::from(slot)]
                    .take()
                    .ok_or(DynError::UnknownBreakpoint(id))?;
                Ok(Removed::Hardware { slot, bp })
            }
            None => Err(DynError::UnknownBreakpoint(id)),
        }
    }

    pub fn software_at(&self, va: u64) -> Option<&SoftwareBreakpoint> {
        self.software.get(&va)
    }

    /// Ids of the `RunTo` and `StepOver` breakpoints.
    pub fn temporaries(&self) -> Vec<BpId> {
        self.software
            .values()
            .filter(|bp| matches!(bp.owner, Owner::RunTo | Owner::StepOver { .. }))
            .map(|bp| bp.id)
            .collect()
    }

    /// Records the engine-only breakpoint at the main entry point `va`.
    ///
    /// The loader ends its initialization with `NtContinue` on the main
    /// thread's initial context, which restores that thread's debug registers
    /// to what they were before the loader breakpoint (measured on Windows 11
    /// build 26200: DR7 set at the `Initial` stop reads 0 at the entry). The
    /// engine therefore applies them again when the main thread reaches its
    /// entry point. A caller breakpoint already at `va` takes the role, and
    /// nothing is planted; true means the caller must plant the `int3`.
    pub fn add_loader_rearm(&mut self, va: u64, shadow: u8) -> Result<bool, DynError> {
        if self.loader_rearm.is_some() {
            return Ok(false);
        }
        if self.software.contains_key(&va) {
            self.loader_rearm = Some(va);
            return Ok(false);
        }
        self.add_software(va, shadow, Owner::Internal)?;
        self.loader_rearm = Some(va);
        Ok(true)
    }

    pub fn loader_rearm(&self) -> Option<u64> {
        self.loader_rearm
    }

    /// Ends a pending loader re-arm when a thread hits `va`.
    pub fn finish_loader_rearm(&mut self, va: u64) -> LoaderRearm {
        if self.loader_rearm != Some(va) {
            return LoaderRearm::NotPending;
        }
        self.loader_rearm = None;
        match self.software.get(&va).copied() {
            Some(bp) if bp.owner == Owner::Internal => {
                self.software.remove(&va);
                self.by_id.remove(&bp.id);
                LoaderRearm::Removed(bp)
            }
            _ => LoaderRearm::Shared,
        }
    }

    pub fn hardware_slot(&self, slot: u8) -> Option<&HardwareBreakpoint> {
        self.hardware.get(usize::from(slot))?.as_ref()
    }

    pub fn has_hardware(&self) -> bool {
        self.hardware.iter().any(Option::is_some)
    }

    /// The lowest occupied slot whose DR6 hit bit is set.
    pub fn hardware_hit(&self, dr6: u64) -> Option<u8> {
        (0..HARDWARE_SLOTS as u8)
            .find(|&slot| dr6 & (1 << slot) != 0 && self.hardware[usize::from(slot)].is_some())
    }

    /// The debug registers for a thread, with the slots in the `suppressed`
    /// bit mask disabled (a thread stepping off a hardware execute hit).
    pub fn debug_registers(&self, suppressed: u8) -> DebugRegisters {
        let mut registers = DebugRegisters::default();
        for (slot, bp) in self.hardware.iter().enumerate() {
            let Some(bp) = bp else { continue };
            registers.address[slot] = bp.va;
            if suppressed & (1 << slot) == 0 {
                registers.dr7 |= dr7_bits(slot as u8, bp.len, bp.access);
            }
        }
        registers
    }

    /// Replaces the bytes of `buf` (read from `va`) that lie under software
    /// breakpoints with their shadow bytes.
    pub fn shadow_read(&self, va: u64, buf: &mut [u8]) {
        let Some(last) = last_address(va, buf.len()) else {
            return;
        };
        for (&address, bp) in self.software.range(va..=last) {
            buf[(address - va) as usize] = bp.shadow;
        }
    }

    /// The bytes to write for a caller's write of `bytes` at `va`: the same
    /// bytes with `int3` kept at every armed address.
    pub fn overlay_write(&self, va: u64, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        if let Some(last) = last_address(va, bytes.len()) {
            for &address in self.software.range(va..=last).map(|(address, _)| address) {
                out[(address - va) as usize] = INT3;
            }
        }
        out
    }

    /// Moves the first `written` bytes of a caller's write into the shadows
    /// of the breakpoints they cover.
    pub fn commit_write(&mut self, va: u64, bytes: &[u8], written: usize) {
        let written = written.min(bytes.len());
        let Some(last) = last_address(va, written) else {
            return;
        };
        for (&address, bp) in self.software.range_mut(va..=last) {
            bp.shadow = bytes[(address - va) as usize];
        }
    }

    /// Whether a software breakpoint at `va` was removed recently.
    pub fn was_retired(&self, va: u64) -> bool {
        self.retired.contains(&va)
    }
}

/// The last address of `len` bytes at `va`, or `None` when empty or wrapping.
fn last_address(va: u64, len: usize) -> Option<u64> {
    let len = u64::try_from(len).ok()?.checked_sub(1)?;
    va.checked_add(len)
}

pub fn validate_hardware(va: u64, len: u8, access: HardwareAccess) -> Result<(), DynError> {
    if !matches!(len, 1 | 2 | 4 | 8) {
        return Err(DynError::InvalidBreakpoint(
            "hardware length must be 1, 2, 4 or 8",
        ));
    }
    if access == HardwareAccess::Execute && len != 1 {
        return Err(DynError::InvalidBreakpoint(
            "a hardware execute breakpoint has length 1",
        ));
    }
    if !va.is_multiple_of(u64::from(len)) {
        return Err(DynError::InvalidBreakpoint(
            "a hardware breakpoint address is aligned to its length",
        ));
    }
    Ok(())
}

/// The DR7 bits that enable `slot` locally (Intel SDM vol. 3, 18.2.4):
/// L<slot> at bit 2·slot, R/W at 16 + 4·slot (00 execute, 01 write, 11 read
/// or write) and LEN at 18 + 4·slot (00 one byte, 01 two, 11 four, 10 eight).
pub fn dr7_bits(slot: u8, len: u8, access: HardwareAccess) -> u64 {
    let slot = u64::from(slot & 3);
    let rw: u64 = match access {
        HardwareAccess::Execute => 0b00,
        HardwareAccess::Write => 0b01,
        HardwareAccess::ReadWrite => 0b11,
    };
    let len: u64 = match len {
        2 => 0b01,
        4 => 0b11,
        8 => 0b10,
        _ => 0b00,
    };
    (1 << (2 * slot)) | (rw << (16 + 4 * slot)) | (len << (18 + 4 * slot))
}

/// One instrumentation write into the target (the future `INST` rows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstKind {
    /// An `int3` written for a new breakpoint.
    Int3Planted,
    /// A shadow byte written back for a removed breakpoint.
    Int3Removed,
    /// A shadow byte written back for one step off a breakpoint.
    Int3Lifted,
    /// The `int3` written again after that step.
    Int3Replanted,
    /// A caller's `write_memory`.
    MemoryWrite,
    /// DR0–DR3/DR7 written to a thread.
    DebugRegisters { tid: u32, dr7: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstRecord {
    /// Debug event sequence number at the write.
    pub seq: u64,
    pub va: u64,
    pub len: usize,
    pub kind: InstKind,
}

/// A bounded instrumentation log.
#[derive(Debug, Default, Clone, Serialize)]
pub struct InstLog {
    records: Vec<InstRecord>,
    dropped: u64,
}

impl InstLog {
    pub fn push(&mut self, record: InstRecord) {
        if self.records.len() < MAX_INSTRUMENTATION {
            self.records.push(record);
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    pub fn records(&self) -> &[InstRecord] {
        &self.records
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dr7_encodes_slot_access_and_length_as_the_sdm_says() {
        // Slot 0, execute, one byte: L0 only.
        assert_eq!(dr7_bits(0, 1, HardwareAccess::Execute), 0x1);
        // Slot 1, write, four bytes: L1 (bit 2), RW1 = 01 (bit 20), LEN1 = 11
        // (bits 22-23).
        assert_eq!(dr7_bits(1, 4, HardwareAccess::Write), 0x00D0_0004);
        // Slot 3, read/write, eight bytes: L3 (bit 6), RW3 = 11 (bits 28-29),
        // LEN3 = 10 (bit 31).
        assert_eq!(dr7_bits(3, 8, HardwareAccess::ReadWrite), 0xB000_0040);
        // Slot 2, write, two bytes: L2 (bit 4), RW2 = 01 (bit 24), LEN2 = 01
        // (bit 26).
        assert_eq!(dr7_bits(2, 2, HardwareAccess::Write), 0x0500_0010);
    }

    #[test]
    fn hardware_slots_fill_in_order_and_run_out_after_four() {
        let mut arbiter = Arbiter::new();
        for expected in 0..4u8 {
            let (_, slot) = arbiter
                .add_hardware(0x1000 + u64::from(expected) * 8, 8, HardwareAccess::Write)
                .unwrap();
            assert_eq!(slot, expected);
        }
        assert_eq!(
            arbiter.add_hardware(0x2000, 1, HardwareAccess::Execute),
            Err(DynError::NoHardwareSlot)
        );
        let registers = arbiter.debug_registers(0);
        assert_eq!(registers.address, [0x1000, 0x1008, 0x1010, 0x1018]);
        // Suppressing slot 2 drops only its enable, access and length bits.
        let suppressed = arbiter.debug_registers(1 << 2);
        assert_eq!(
            registers.dr7 & !suppressed.dr7,
            dr7_bits(2, 8, HardwareAccess::Write)
        );
    }

    #[test]
    fn a_freed_slot_is_reused_and_its_dr7_bits_are_gone() {
        let mut arbiter = Arbiter::new();
        let (first, _) = arbiter
            .add_hardware(0x1000, 1, HardwareAccess::Execute)
            .unwrap();
        let (_, slot) = arbiter
            .add_hardware(0x2000, 1, HardwareAccess::Execute)
            .unwrap();
        assert_eq!(slot, 1);
        assert!(matches!(
            arbiter.remove(first),
            Ok(Removed::Hardware { slot: 0, .. })
        ));
        assert_eq!(arbiter.debug_registers(0).dr7, 1 << 2);
        let (_, slot) = arbiter
            .add_hardware(0x3000, 1, HardwareAccess::Execute)
            .unwrap();
        assert_eq!(slot, 0);
        assert_eq!(
            arbiter.remove(first),
            Err(DynError::UnknownBreakpoint(first))
        );
    }

    #[test]
    fn hardware_requests_are_validated() {
        let mut arbiter = Arbiter::new();
        for (va, len, access) in [
            (0x1000, 3, HardwareAccess::Write),
            (0x1000, 0, HardwareAccess::Write),
            (0x1000, 2, HardwareAccess::Execute),
            (0x1002, 4, HardwareAccess::ReadWrite),
            (0x1001, 8, HardwareAccess::Write),
        ] {
            assert!(
                matches!(
                    arbiter.add_hardware(va, len, access),
                    Err(DynError::InvalidBreakpoint(_))
                ),
                "{va:#x} {len} {access:?}"
            );
        }
        assert!(!arbiter.has_hardware());
        assert!(
            arbiter
                .add_hardware(0x1001, 1, HardwareAccess::Execute)
                .is_ok()
        );
    }

    #[test]
    fn dr6_hits_only_count_for_occupied_slots() {
        let mut arbiter = Arbiter::new();
        arbiter
            .add_hardware(0x1000, 1, HardwareAccess::Execute)
            .unwrap();
        arbiter
            .add_hardware(0x2000, 1, HardwareAccess::Execute)
            .unwrap();
        assert_eq!(arbiter.hardware_hit(0b0010), Some(1));
        assert_eq!(arbiter.hardware_hit(0b0011 | DR6_SINGLE_STEP), Some(0));
        assert_eq!(arbiter.hardware_hit(0b1000), None);
        assert_eq!(arbiter.hardware_hit(DR6_SINGLE_STEP), None);
    }

    #[test]
    fn reads_show_shadow_bytes_under_every_breakpoint_in_range() {
        let mut arbiter = Arbiter::new();
        arbiter.add_software(0x1002, 0x55, Owner::User).unwrap();
        arbiter.add_software(0x1005, 0x48, Owner::RunTo).unwrap();
        arbiter.add_software(0x1008, 0x90, Owner::User).unwrap();
        // Memory as the target holds it: int3 at the three addresses.
        let mut buf = [1, 2, INT3, 4, 5, INT3, 7, 8];
        arbiter.shadow_read(0x1000, &mut buf);
        assert_eq!(buf, [1, 2, 0x55, 4, 5, 0x48, 7, 8]);
        // A read that starts on a breakpoint.
        let mut buf = [INT3, 9];
        arbiter.shadow_read(0x1005, &mut buf);
        assert_eq!(buf, [0x48, 9]);
        // A read at the top of the address space does not wrap.
        let mut buf = [INT3; 4];
        arbiter.shadow_read(u64::MAX - 1, &mut buf);
        assert_eq!(buf, [INT3; 4]);
    }

    #[test]
    fn writes_keep_the_int3_and_move_the_new_byte_into_the_shadow() {
        let mut arbiter = Arbiter::new();
        arbiter.add_software(0x2001, 0xAA, Owner::User).unwrap();
        arbiter.add_software(0x2003, 0xBB, Owner::User).unwrap();
        let bytes = [0x10, 0x11, 0x12, 0x13];
        assert_eq!(
            arbiter.overlay_write(0x2000, &bytes),
            vec![0x10, INT3, 0x12, INT3]
        );
        // Only the first three bytes reached the target.
        arbiter.commit_write(0x2000, &bytes, 3);
        assert_eq!(arbiter.software_at(0x2001).unwrap().shadow, 0x11);
        assert_eq!(arbiter.software_at(0x2003).unwrap().shadow, 0xBB);
        let mut view = [0x10, INT3, 0x12, INT3];
        arbiter.shadow_read(0x2000, &mut view);
        assert_eq!(view, [0x10, 0x11, 0x12, 0xBB]);
    }

    #[test]
    fn software_breakpoints_are_unique_per_address_and_retired_on_removal() {
        let mut arbiter = Arbiter::new();
        let id = arbiter.add_software(0x3000, 0x90, Owner::User).unwrap();
        assert_eq!(
            arbiter.add_software(0x3000, 0x90, Owner::RunTo),
            Err(DynError::DuplicateBreakpoint { va: 0x3000 })
        );
        let temporary = arbiter
            .add_software(0x3010, 0x90, Owner::StepOver { tid: 4 })
            .unwrap();
        assert_eq!(arbiter.temporaries(), vec![temporary]);
        assert!(!arbiter.was_retired(0x3000));
        let Ok(Removed::Software(bp)) = arbiter.remove(id) else {
            panic!("software breakpoint expected");
        };
        assert_eq!((bp.va, bp.shadow), (0x3000, 0x90));
        assert!(arbiter.was_retired(0x3000));
        assert!(arbiter.software_at(0x3000).is_none());
        // Planting again clears the retired mark; ids are not reused.
        let again = arbiter.add_software(0x3000, 0x90, Owner::User).unwrap();
        assert!(!arbiter.was_retired(0x3000));
        assert!(again > temporary);
    }

    #[test]
    fn an_internal_loader_rearm_is_handed_over_to_and_back_from_the_caller() {
        let mut arbiter = Arbiter::new();
        assert_eq!(arbiter.add_loader_rearm(0x4000, 0x48), Ok(true));
        assert_eq!(arbiter.loader_rearm(), Some(0x4000));
        // A second request plants nothing.
        assert_eq!(arbiter.add_loader_rearm(0x5000, 0x90), Ok(false));
        assert_eq!(arbiter.loader_rearm(), Some(0x4000));
        // Internal breakpoints are neither temporaries nor duplicates.
        assert!(arbiter.temporaries().is_empty());
        let user = arbiter.add_software(0x4000, 0xCC, Owner::User).unwrap();
        let bp = *arbiter.software_at(0x4000).unwrap();
        assert_eq!((bp.id, bp.owner, bp.shadow), (user, Owner::User, 0x48));
        // Removing the caller's breakpoint keeps the int3 for the re-arm.
        assert_eq!(arbiter.remove(user), Ok(Removed::Demoted));
        assert_eq!(arbiter.software_at(0x4000).unwrap().owner, Owner::Internal);
        assert_eq!(arbiter.remove(user), Err(DynError::UnknownBreakpoint(user)));
        // The first hit ends it and removes the engine-only breakpoint.
        assert_eq!(arbiter.finish_loader_rearm(0x5000), LoaderRearm::NotPending);
        let LoaderRearm::Removed(bp) = arbiter.finish_loader_rearm(0x4000) else {
            panic!("the internal breakpoint is removed");
        };
        assert_eq!((bp.va, bp.shadow), (0x4000, 0x48));
        assert!(arbiter.software_at(0x4000).is_none());
        assert_eq!(arbiter.finish_loader_rearm(0x4000), LoaderRearm::NotPending);
    }

    #[test]
    fn a_loader_rearm_shares_a_caller_breakpoint_and_leaves_it() {
        let mut arbiter = Arbiter::new();
        let user = arbiter.add_software(0x4000, 0x48, Owner::User).unwrap();
        assert_eq!(arbiter.add_loader_rearm(0x4000, 0xCC), Ok(false));
        assert_eq!(arbiter.loader_rearm(), Some(0x4000));
        assert_eq!(arbiter.finish_loader_rearm(0x4000), LoaderRearm::Shared);
        assert_eq!(arbiter.software_at(0x4000).unwrap().id, user);
        assert!(matches!(arbiter.remove(user), Ok(Removed::Software(_))));
    }

    #[test]
    fn the_loader_phase_is_known_only_while_the_entry_is_watched() {
        use LoaderPhase::*;
        // At and before the Initial stop the main thread is in the loader.
        assert!(Loading.needs_rearm());
        // Leaving it with an int3 at the entry keeps that knowledge until the
        // int3 is reached; leaving it with nothing there loses it.
        assert_eq!(Loading.leave_initial(true), Watched);
        assert_eq!(Loading.leave_initial(false), Unknown);
        assert!(Watched.needs_rearm());
        assert!(!Unknown.needs_rearm());
        assert!(!Done.needs_rearm());
        // Removing the watching int3 unhit loses it too.
        assert_eq!(Watched.entry_unarmed(), Unknown);
        assert_eq!(Loading.entry_unarmed(), Loading);
        assert_eq!(Done.entry_unarmed(), Done);
        // Only the first resume from the Initial stop changes the phase.
        for phase in [Watched, Done, Unknown] {
            assert_eq!(phase.leave_initial(true), phase);
            assert_eq!(phase.leave_initial(false), phase);
        }
    }

    #[test]
    fn the_retired_list_is_bounded() {
        let mut arbiter = Arbiter::new();
        for index in 0..(MAX_RETIRED as u64 + 10) {
            let id = arbiter.add_software(index, 0, Owner::User).unwrap();
            arbiter.remove(id).unwrap();
        }
        assert!(!arbiter.was_retired(0));
        assert!(arbiter.was_retired(MAX_RETIRED as u64 + 9));
        assert_eq!(arbiter.retired.len(), MAX_RETIRED);
    }

    #[test]
    fn the_instrumentation_log_counts_what_it_drops() {
        let mut log = InstLog::default();
        for seq in 0..(MAX_INSTRUMENTATION as u64 + 3) {
            log.push(InstRecord {
                seq,
                va: 0,
                len: 1,
                kind: InstKind::Int3Planted,
            });
        }
        assert_eq!(log.records().len(), MAX_INSTRUMENTATION);
        assert_eq!(log.dropped(), 3);
    }
}
