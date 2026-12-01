//! Kernel-driver inventory (suite plan T20 §4.7).
//!
//! This package holds the x64 structure table ([`layout`]) and the mapping
//! from `DriverEntry`'s argument stores ([`super::arg_stores`]) to
//! `DRIVER_OBJECT` code-pointer slots. Later packages add the dispatch,
//! device, IOCTL, KMDF, and minifilter modules beside `layout`. Results here
//! are module-local types; M5 maps them into `aletheia-surface` report
//! entries and diagnostics.
//!
//! A slot store means "`DriverEntry` (or a local callee it forwards
//! `DriverObject` to) stores this code pointer into this slot on some path",
//! proved by dataflow; it does not claim the slot's final value. A slot
//! written more than once lists every store. Anything the static recovery
//! could not resolve that may touch a slot, and every stop of the recovery,
//! becomes [`KernelDiagnostic::DispatchStoreUnresolved`], and the result is
//! then not complete. No `CTL_CODE` decoder lives here: M6 uses T18's
//! `annotate::ioctl::decode`.

pub mod layout;

use super::arg_stores::{
    self, ArgStore, Budget, CallStep, Condition, Diagnostic, Program, Recovery, Request,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::{Gpr, Source};
use layout::{DriverSlot, driver_slot, overlaps_driver_slots};
use serde::{Deserialize, Serialize};

/// A constant code pointer stored into one `DRIVER_OBJECT` slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotStore {
    pub slot: DriverSlot,
    pub function_va: u64,
    pub store: Source,
    pub handler_va: u64,
    pub condition: Condition,
    pub path: Vec<CallStep>,
}

/// Why a constant store through `DriverObject` names no slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotRejection {
    /// The constant does not point into executable code.
    NotCode,
    /// The offset is not a code-pointer slot (for example `MajorFunction`
    /// index 0x1C, past `IRP_MJ_MAXIMUM_FUNCTION`).
    NoSlot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedSlotStore {
    pub function_va: u64,
    pub store: Source,
    pub offset: i64,
    pub value: u64,
    pub reason: SlotRejection,
}

/// Module-local diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KernelDiagnostic {
    /// The static recovery cannot account for every slot store; `cause` is
    /// the argument-store diagnostic behind it (an indexed or loop fill, a
    /// vector store, an unlifted `rep stos`, a stop).
    DispatchStoreUnresolved {
        /// The instruction concerned, when there is one.
        site: Option<Source>,
        cause: Diagnostic,
    },
}

/// `DriverEntry`'s slot stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchStores {
    pub layout_version: u32,
    pub slots: Vec<SlotStore>,
    pub rejected: Vec<RejectedSlotStore>,
    pub diagnostics: Vec<KernelDiagnostic>,
    /// No [`KernelDiagnostic`]: no unresolved write that may touch a slot,
    /// no stored copy of `DriverObject`, and no recovery stop. Unresolved
    /// writes to other `DRIVER_OBJECT` fields do not count.
    pub complete: bool,
}

/// Recover `DriverEntry`'s slot stores: track RCX (`DriverObject`) from
/// `driver_entry_va` through local calls and map each store to its slot.
pub fn driver_entry_stores(
    program: &mut dyn Program,
    driver_entry_va: u64,
    limits: arg_stores::Limits,
    cancel: Cancellation<'_>,
) -> Result<DispatchStores, Cancelled> {
    let recovery = arg_stores::recover(
        program,
        &Request {
            entry_va: driver_entry_va,
            register: Gpr::Rcx,
            limits,
        },
        cancel,
    )?;
    Ok(dispatch_stores(&recovery))
}

/// Map an argument-store recovery over `DriverObject` to slots.
pub fn dispatch_stores(recovery: &Recovery) -> DispatchStores {
    let mut slots = Vec::new();
    let mut rejected = Vec::new();
    for store in &recovery.stores {
        let ArgStore {
            function_va,
            store: source,
            offset,
            value,
            condition,
            path,
            ..
        } = store;
        match driver_slot(*offset) {
            Some(slot) => slots.push(SlotStore {
                slot,
                function_va: *function_va,
                store: *source,
                handler_va: *value,
                condition: *condition,
                path: path.clone(),
            }),
            None => rejected.push(RejectedSlotStore {
                function_va: *function_va,
                store: *source,
                offset: *offset,
                value: *value,
                reason: SlotRejection::NoSlot,
            }),
        }
    }
    for store in &recovery.rejected {
        rejected.push(RejectedSlotStore {
            function_va: store.function_va,
            store: store.store,
            offset: store.offset,
            value: store.value,
            reason: SlotRejection::NotCode,
        });
    }
    let diagnostics: Vec<_> = recovery
        .diagnostics
        .iter()
        .filter_map(|diagnostic| {
            let site = match diagnostic {
                Diagnostic::StoreUnresolved {
                    store,
                    offset,
                    bytes,
                    ..
                } => {
                    // A resolved offset that misses every slot is another
                    // DRIVER_OBJECT field.
                    if offset.is_some_and(|offset| !overlaps_driver_slots(offset, *bytes)) {
                        return None;
                    }
                    Some(*store)
                }
                Diagnostic::BaseStored { store, .. } => Some(*store),
                Diagnostic::DepthLimit { site, .. } => Some(*site),
                Diagnostic::FunctionUnavailable { site, .. } => *site,
                Diagnostic::BudgetHit {
                    which: Budget::ConditionChecks,
                } => return None,
                Diagnostic::FunctionIncomplete { .. }
                | Diagnostic::FunctionOverlapping { .. }
                | Diagnostic::BudgetHit { .. } => None,
            };
            Some(KernelDiagnostic::DispatchStoreUnresolved {
                site,
                cause: diagnostic.clone(),
            })
        })
        .collect();
    DispatchStores {
        layout_version: layout::LAYOUT_VERSION,
        // Every recovery diagnostic that makes the recovery partial is
        // either mapped above or provably misses the slots, so the mapped
        // list alone decides; `recovery.complete` would also count writes
        // to other fields, with no diagnostic left to say why.
        complete: diagnostics.is_empty(),
        slots,
        rejected,
        diagnostics,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::surface::arg_stores::tests::{
        ENTRY, TestProgram, call, code, lea_rip, spilled_entry,
    };
    use crate::surface::arg_stores::{Limits, Unresolved};

    const CREATE: u64 = 0x40_2000;
    const CLOSE: u64 = 0x40_2100;
    const DEVICE_CONTROL: u64 = 0x40_2200;
    const UNLOAD: u64 = 0x40_2300;
    const RET: [u8; 1] = [0xC3];

    fn run(program: &mut TestProgram) -> DispatchStores {
        driver_entry_stores(program, ENTRY, Limits::default(), Cancellation::NEVER).unwrap()
    }

    /// `mov [rbx + disp32], rax`.
    fn store_rbx(offset: u32) -> Vec<u8> {
        let mut bytes = vec![0x48, 0x89, 0x83];
        bytes.extend_from_slice(&offset.to_le_bytes());
        bytes
    }

    /// The x64 MSVC `/O2` shape: keep `DriverObject` in RBX, materialize each
    /// handler with a RIP-relative `lea`, and store it.
    fn driver_entry(stores: &[(u64, u32)]) -> Vec<u8> {
        let mut bytes = vec![0x48, 0x8B, 0xD9]; // mov rbx, rcx
        for &(handler, offset) in stores {
            let va = ENTRY + bytes.len() as u64;
            bytes.extend(lea_rip(va, 0, handler));
            bytes.extend(store_rbx(offset));
        }
        bytes.extend(RET);
        bytes
    }

    fn slots(result: &DispatchStores) -> Vec<(DriverSlot, u64)> {
        result
            .slots
            .iter()
            .map(|store| (store.slot, store.handler_va))
            .collect()
    }

    #[test]
    fn wdm_driver_entry_fills_create_close_device_control_and_unload() {
        let entry = driver_entry(&[
            (CREATE, 0x70),
            (CLOSE, 0x80),
            (DEVICE_CONTROL, 0xE0),
            (UNLOAD, 0x68),
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let result = run(&mut program);
        assert_eq!(
            slots(&result),
            [
                (DriverSlot::MajorFunction { major: 0 }, CREATE),
                (DriverSlot::MajorFunction { major: 2 }, CLOSE),
                (DriverSlot::MajorFunction { major: 14 }, DEVICE_CONTROL),
                (DriverSlot::DriverUnload, UNLOAD),
            ]
        );
        assert_eq!(
            result.slots[2].slot.major_name(),
            Some("IRP_MJ_DEVICE_CONTROL")
        );
        assert!(result.complete, "{:?}", result.diagnostics);
        assert_eq!(result.layout_version, layout::LAYOUT_VERSION);
    }

    #[test]
    fn slot_index_0x1c_and_a_non_code_constant_are_rejected() {
        // MajorFunction[0x1C] would be at 0x70 + 0x1C * 8 = 0x150, past the
        // array; FastIoDispatch (0x50) is not a code slot either.
        let mut entry = driver_entry(&[(DEVICE_CONTROL, 0x150), (CREATE, 0x50)]);
        entry.pop();
        // mov qword [rbx + 0x68], 0x1234; ret
        entry.extend([0x48, 0xC7, 0x43, 0x68, 0x34, 0x12, 0x00, 0x00]);
        entry.extend(RET);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let result = run(&mut program);
        assert!(result.slots.is_empty());
        let rejected: Vec<_> = result
            .rejected
            .iter()
            .map(|store| (store.offset, store.value, store.reason))
            .collect();
        assert_eq!(
            rejected,
            [
                (0x150, DEVICE_CONTROL, SlotRejection::NoSlot),
                (0x50, CREATE, SlotRejection::NoSlot),
                (0x68, 0x1234, SlotRejection::NotCode),
            ]
        );
        assert!(result.complete);
    }

    #[test]
    fn an_indexed_default_fill_gives_dispatch_store_unresolved() {
        // lea rdx, [rip + CREATE]; xor eax, eax;
        // loop: mov [rcx + rax*8 + 0x70], rdx; add eax, 1; cmp eax, 0x1c; jb loop;
        // lea rax, [rip + DEVICE_CONTROL]; mov [rcx + 0xE0], rax; ret
        let tail_lea = ENTRY + 22;
        let entry = code(&[
            &lea_rip(ENTRY, 2, CREATE),
            &[0x33, 0xC0],
            &[0x48, 0x89, 0x54, 0xC1, 0x70],
            &[0x83, 0xC0, 0x01],
            &[0x83, 0xF8, 0x1C],
            &[0x72, 0xF3],
            &lea_rip(tail_lea, 0, DEVICE_CONTROL),
            &[0x48, 0x89, 0x81, 0xE0, 0x00, 0x00, 0x00],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let result = run(&mut program);
        // The explicit store after the fill is still listed.
        assert_eq!(
            slots(&result),
            [(DriverSlot::MajorFunction { major: 14 }, DEVICE_CONTROL)]
        );
        assert!(!result.complete);
        assert!(
            matches!(
                result.diagnostics.as_slice(),
                [KernelDiagnostic::DispatchStoreUnresolved {
                    site: Some(site),
                    cause: Diagnostic::StoreUnresolved {
                        reason: Unresolved::IndexedAddress,
                        ..
                    },
                }] if site.va == ENTRY + 9
            ),
            "{:?}",
            result.diagnostics
        );
    }

    #[test]
    fn unresolved_writes_outside_the_slots_are_not_dispatch_diagnostics() {
        // mov dword [rcx + 0x10], 1 (Flags); mov rax, [rdx]; mov [rcx + 0x68], rax; ret
        let entry = code(&[
            &[0xC7, 0x41, 0x10, 0x01, 0x00, 0x00, 0x00],
            &[0x48, 0x8B, 0x02],
            &[0x48, 0x89, 0x41, 0x68],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let result = run(&mut program);
        assert!(matches!(
            result.diagnostics.as_slice(),
            [KernelDiagnostic::DispatchStoreUnresolved {
                cause: Diagnostic::StoreUnresolved {
                    offset: Some(0x68),
                    reason: Unresolved::ValueNotConstant,
                    ..
                },
                ..
            }]
        ));
        assert!(!result.complete);

        // An unresolved write that misses every slot leaves the result
        // complete: there is no dispatch diagnostic to explain a partial one.
        // mov dword [rcx + 0x10], 1 (Flags); lea rax, [rip + UNLOAD];
        // mov [rcx + 0x68], rax; ret
        let entry = code(&[
            &[0xC7, 0x41, 0x10, 0x01, 0x00, 0x00, 0x00],
            &lea_rip(ENTRY + 7, 0, UNLOAD),
            &[0x48, 0x89, 0x41, 0x68],
            &RET,
        ]);
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let result = run(&mut program);
        assert_eq!(slots(&result), [(DriverSlot::DriverUnload, UNLOAD)]);
        assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
        assert!(result.complete);
    }

    #[test]
    fn a_spilled_driver_object_is_dispatch_store_unresolved() {
        let entry = spilled_entry();
        let mut program = TestProgram::new(&[(ENTRY, &entry)]);
        let result = run(&mut program);
        assert!(result.slots.is_empty());
        assert!(!result.complete);
        assert!(
            matches!(
                result.diagnostics.as_slice(),
                [KernelDiagnostic::DispatchStoreUnresolved {
                    site: Some(site),
                    cause: Diagnostic::BaseStored { .. },
                }] if site.va == ENTRY
            ),
            "{:?}",
            result.diagnostics
        );
    }

    #[test]
    fn a_depth_two_helper_fills_slots() {
        // entry: mov rbx, rcx; call init; ret
        // init: call fill; ret
        // fill: (stores through rcx) ret
        let init = 0x40_1400;
        let fill = 0x40_1800;
        let entry = code(&[&[0x48, 0x8B, 0xD9], &call(ENTRY + 3, init), &RET]);
        let init_code = code(&[&call(init, fill), &RET]);
        let fill_code = code(&[
            &lea_rip(fill, 0, UNLOAD),
            &[0x48, 0x89, 0x41, 0x68],
            &lea_rip(fill + 11, 0, DEVICE_CONTROL),
            &[0x48, 0x89, 0x81, 0xE0, 0x00, 0x00, 0x00],
            &RET,
        ]);
        let mut program =
            TestProgram::new(&[(ENTRY, &entry), (init, &init_code), (fill, &fill_code)]);
        let result = run(&mut program);
        assert_eq!(
            slots(&result),
            [
                (DriverSlot::DriverUnload, UNLOAD),
                (DriverSlot::MajorFunction { major: 14 }, DEVICE_CONTROL),
            ]
        );
        assert!(result.slots.iter().all(|store| store.path.len() == 2));
        assert!(result.complete);
    }
}
