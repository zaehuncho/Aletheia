//! x64 kernel structure offsets that the driver inventory reads (suite plan
//! T20 §4.7 "Layout table").
//!
//! The table holds only the fields T20 needs, each row with its public
//! source. The full WDK type library is T20-M11's. Every row was checked
//! against the WDK 10.0.26100.0 headers (`km/wdm.h`, SHA-256
//! `c6a2a650c9799791accc407800861f672aea75ff0f1f60e2d3bf62d836275732`) by a
//! compile-only `static_assert(offsetof(...))` file built with
//! `cl /c /kernel /Zs` for x64; the M5 facts fixture repeats that check under
//! `ALETHEIA_TEST_WDK`. Any change to a row bumps [`LAYOUT_VERSION`].
//!
//! `DRIVER_OBJECT` ends in `MajorFunction[IRP_MJ_MAXIMUM_FUNCTION + 1]`, 28
//! pointers from 0x70, so slot `n` is at `0x70 + 8 * n` and the structure is
//! 0x150 bytes. [`driver_slot`] maps a store offset to the code-pointer slot
//! that a driver fills in `DriverEntry`.

use serde::{Deserialize, Serialize};

/// Version of this table, reported in the surface report's `tables`.
pub const LAYOUT_VERSION: u32 = 1;

/// `IRP_MJ_MAXIMUM_FUNCTION` (wdm.h): the highest major function code.
pub const IRP_MJ_MAXIMUM_FUNCTION: u8 = 0x1B;
/// Entries in `DRIVER_OBJECT.MajorFunction`.
pub const MAJOR_FUNCTION_COUNT: u8 = IRP_MJ_MAXIMUM_FUNCTION + 1;
/// x64 pointer size.
pub const POINTER_BYTES: u32 = 8;
/// x64 `sizeof(DRIVER_OBJECT)`.
pub const DRIVER_OBJECT_SIZE: u32 = 0x150;
/// x64 `sizeof(IO_STACK_LOCATION)`.
pub const IO_STACK_LOCATION_SIZE: u32 = 0x48;

/// The header and structure a row was read from.
const WDM_H: &str = "WDK 10.0.26100.0 km/wdm.h";

/// Where a layout row comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Citation {
    /// The public header or specification.
    pub document: &'static str,
    /// The declaration inside it.
    pub declaration: &'static str,
}

/// One x64 structure field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Field {
    pub structure: &'static str,
    /// The C member path, for example `Parameters.DeviceIoControl.IoControlCode`.
    pub member: &'static str,
    pub offset: u32,
    /// Size in bytes; an array row gives the whole array.
    pub size: u32,
    pub source: Citation,
}

const fn field(
    structure: &'static str,
    member: &'static str,
    offset: u32,
    size: u32,
    declaration: &'static str,
) -> Field {
    Field {
        structure,
        member,
        offset,
        size,
        source: Citation {
            document: WDM_H,
            declaration,
        },
    }
}

pub const DRIVER_OBJECT_DRIVER_EXTENSION: Field = field(
    "DRIVER_OBJECT",
    "DriverExtension",
    0x30,
    8,
    "typedef struct _DRIVER_OBJECT",
);
pub const DRIVER_OBJECT_FAST_IO_DISPATCH: Field = field(
    "DRIVER_OBJECT",
    "FastIoDispatch",
    0x50,
    8,
    "typedef struct _DRIVER_OBJECT",
);
pub const DRIVER_OBJECT_DRIVER_INIT: Field = field(
    "DRIVER_OBJECT",
    "DriverInit",
    0x58,
    8,
    "typedef struct _DRIVER_OBJECT",
);
pub const DRIVER_OBJECT_DRIVER_START_IO: Field = field(
    "DRIVER_OBJECT",
    "DriverStartIo",
    0x60,
    8,
    "typedef struct _DRIVER_OBJECT",
);
pub const DRIVER_OBJECT_DRIVER_UNLOAD: Field = field(
    "DRIVER_OBJECT",
    "DriverUnload",
    0x68,
    8,
    "typedef struct _DRIVER_OBJECT",
);
pub const DRIVER_OBJECT_MAJOR_FUNCTION: Field = field(
    "DRIVER_OBJECT",
    "MajorFunction",
    0x70,
    MAJOR_FUNCTION_COUNT as u32 * POINTER_BYTES,
    "typedef struct _DRIVER_OBJECT; #define IRP_MJ_MAXIMUM_FUNCTION 0x1b",
);
pub const DRIVER_EXTENSION_ADD_DEVICE: Field = field(
    "DRIVER_EXTENSION",
    "AddDevice",
    0x08,
    8,
    "typedef struct _DRIVER_EXTENSION",
);
pub const IRP_MDL_ADDRESS: Field = field("IRP", "MdlAddress", 0x08, 8, "typedef struct _IRP");
pub const IRP_SYSTEM_BUFFER: Field = field(
    "IRP",
    "AssociatedIrp.SystemBuffer",
    0x18,
    8,
    "typedef struct _IRP",
);
pub const IRP_IO_STATUS: Field = field(
    "IRP",
    "IoStatus",
    0x30,
    16,
    "typedef struct _IRP; typedef struct _IO_STATUS_BLOCK",
);
pub const IRP_IO_STATUS_INFORMATION: Field = field(
    "IRP",
    "IoStatus.Information",
    0x38,
    8,
    "typedef struct _IRP; typedef struct _IO_STATUS_BLOCK",
);
pub const IRP_REQUESTOR_MODE: Field = field("IRP", "RequestorMode", 0x40, 1, "typedef struct _IRP");
pub const IRP_USER_BUFFER: Field = field("IRP", "UserBuffer", 0x70, 8, "typedef struct _IRP");
pub const IRP_CURRENT_STACK_LOCATION: Field = field(
    "IRP",
    "Tail.Overlay.CurrentStackLocation",
    0xB8,
    8,
    "typedef struct _IRP; typedef struct _KDEVICE_QUEUE_ENTRY",
);
pub const IO_STACK_LOCATION_MAJOR_FUNCTION: Field = field(
    "IO_STACK_LOCATION",
    "MajorFunction",
    0x00,
    1,
    "typedef struct _IO_STACK_LOCATION",
);
pub const IO_STACK_LOCATION_MINOR_FUNCTION: Field = field(
    "IO_STACK_LOCATION",
    "MinorFunction",
    0x01,
    1,
    "typedef struct _IO_STACK_LOCATION",
);
pub const IOCTL_OUTPUT_BUFFER_LENGTH: Field = field(
    "IO_STACK_LOCATION",
    "Parameters.DeviceIoControl.OutputBufferLength",
    0x08,
    4,
    "typedef struct _IO_STACK_LOCATION; #define POINTER_ALIGNMENT DECLSPEC_ALIGN(8)",
);
pub const IOCTL_INPUT_BUFFER_LENGTH: Field = field(
    "IO_STACK_LOCATION",
    "Parameters.DeviceIoControl.InputBufferLength",
    0x10,
    4,
    "typedef struct _IO_STACK_LOCATION; #define POINTER_ALIGNMENT DECLSPEC_ALIGN(8)",
);
pub const IOCTL_IO_CONTROL_CODE: Field = field(
    "IO_STACK_LOCATION",
    "Parameters.DeviceIoControl.IoControlCode",
    0x18,
    4,
    "typedef struct _IO_STACK_LOCATION; #define POINTER_ALIGNMENT DECLSPEC_ALIGN(8)",
);
pub const IOCTL_TYPE3_INPUT_BUFFER: Field = field(
    "IO_STACK_LOCATION",
    "Parameters.DeviceIoControl.Type3InputBuffer",
    0x20,
    8,
    "typedef struct _IO_STACK_LOCATION; #define POINTER_ALIGNMENT DECLSPEC_ALIGN(8)",
);

/// Every row, in structure order.
pub const FIELDS: [Field; 20] = [
    DRIVER_OBJECT_DRIVER_EXTENSION,
    DRIVER_OBJECT_FAST_IO_DISPATCH,
    DRIVER_OBJECT_DRIVER_INIT,
    DRIVER_OBJECT_DRIVER_START_IO,
    DRIVER_OBJECT_DRIVER_UNLOAD,
    DRIVER_OBJECT_MAJOR_FUNCTION,
    DRIVER_EXTENSION_ADD_DEVICE,
    IRP_MDL_ADDRESS,
    IRP_SYSTEM_BUFFER,
    IRP_IO_STATUS,
    IRP_IO_STATUS_INFORMATION,
    IRP_REQUESTOR_MODE,
    IRP_USER_BUFFER,
    IRP_CURRENT_STACK_LOCATION,
    IO_STACK_LOCATION_MAJOR_FUNCTION,
    IO_STACK_LOCATION_MINOR_FUNCTION,
    IOCTL_OUTPUT_BUFFER_LENGTH,
    IOCTL_INPUT_BUFFER_LENGTH,
    IOCTL_IO_CONTROL_CODE,
    IOCTL_TYPE3_INPUT_BUFFER,
];

/// `IRP_MJ_*` names by major function code (wdm.h `#define IRP_MJ_*`).
pub const MAJOR_FUNCTION_NAMES: [&str; MAJOR_FUNCTION_COUNT as usize] = [
    "IRP_MJ_CREATE",
    "IRP_MJ_CREATE_NAMED_PIPE",
    "IRP_MJ_CLOSE",
    "IRP_MJ_READ",
    "IRP_MJ_WRITE",
    "IRP_MJ_QUERY_INFORMATION",
    "IRP_MJ_SET_INFORMATION",
    "IRP_MJ_QUERY_EA",
    "IRP_MJ_SET_EA",
    "IRP_MJ_FLUSH_BUFFERS",
    "IRP_MJ_QUERY_VOLUME_INFORMATION",
    "IRP_MJ_SET_VOLUME_INFORMATION",
    "IRP_MJ_DIRECTORY_CONTROL",
    "IRP_MJ_FILE_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL",
    "IRP_MJ_SHUTDOWN",
    "IRP_MJ_LOCK_CONTROL",
    "IRP_MJ_CLEANUP",
    "IRP_MJ_CREATE_MAILSLOT",
    "IRP_MJ_QUERY_SECURITY",
    "IRP_MJ_SET_SECURITY",
    "IRP_MJ_POWER",
    "IRP_MJ_SYSTEM_CONTROL",
    "IRP_MJ_DEVICE_CHANGE",
    "IRP_MJ_QUERY_QUOTA",
    "IRP_MJ_SET_QUOTA",
    "IRP_MJ_PNP",
];

/// A `DRIVER_OBJECT` code-pointer slot that `DriverEntry` fills.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "slot", rename_all = "snake_case")]
pub enum DriverSlot {
    DriverStartIo,
    DriverUnload,
    /// `MajorFunction[major]`, `major` in 0..=`IRP_MJ_MAXIMUM_FUNCTION`.
    MajorFunction {
        major: u8,
    },
}

impl DriverSlot {
    /// The slot's x64 offset in `DRIVER_OBJECT`, or `None` for a major
    /// function code past `IRP_MJ_MAXIMUM_FUNCTION`.
    pub const fn offset(self) -> Option<u32> {
        match self {
            Self::DriverStartIo => Some(DRIVER_OBJECT_DRIVER_START_IO.offset),
            Self::DriverUnload => Some(DRIVER_OBJECT_DRIVER_UNLOAD.offset),
            Self::MajorFunction { major } if major < MAJOR_FUNCTION_COUNT => {
                Some(DRIVER_OBJECT_MAJOR_FUNCTION.offset + major as u32 * POINTER_BYTES)
            }
            Self::MajorFunction { .. } => None,
        }
    }

    /// The `IRP_MJ_*` name of a major function slot.
    pub fn major_name(self) -> Option<&'static str> {
        match self {
            Self::MajorFunction { major } => MAJOR_FUNCTION_NAMES.get(usize::from(major)).copied(),
            _ => None,
        }
    }
}

/// The code-pointer slot stored at `offset` in `DRIVER_OBJECT`. Only an
/// aligned 8-byte store at a slot's start names it; `MajorFunction[28]`
/// (offset 0x150) is past the array and is not a slot.
pub const fn driver_slot(offset: i64) -> Option<DriverSlot> {
    let start = DRIVER_OBJECT_MAJOR_FUNCTION.offset as i64;
    if offset == DRIVER_OBJECT_DRIVER_START_IO.offset as i64 {
        return Some(DriverSlot::DriverStartIo);
    }
    if offset == DRIVER_OBJECT_DRIVER_UNLOAD.offset as i64 {
        return Some(DriverSlot::DriverUnload);
    }
    let relative = match offset.checked_sub(start) {
        Some(relative) if relative >= 0 && relative % POINTER_BYTES as i64 == 0 => relative,
        _ => return None,
    };
    let major = relative / POINTER_BYTES as i64;
    if major >= MAJOR_FUNCTION_COUNT as i64 {
        return None;
    }
    Some(DriverSlot::MajorFunction { major: major as u8 })
}

/// Whether a write of `bytes` bytes at `offset` overlaps any code-pointer
/// slot (`DriverStartIo` through the end of `MajorFunction`).
pub fn overlaps_driver_slots(offset: i64, bytes: u32) -> bool {
    let start = i64::from(DRIVER_OBJECT_DRIVER_START_IO.offset);
    let end = i64::from(DRIVER_OBJECT_SIZE);
    let write_end = offset.saturating_add(i64::from(bytes.max(1)));
    offset < end && write_end > start
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A C member for the natural-alignment layout used by MSVC x64.
    #[derive(Clone)]
    enum Member {
        Scalar(&'static str, u32),
        Array(&'static str, u32, u32),
        Struct(&'static str, Vec<Member>),
        Union(&'static str, Vec<Member>),
        /// `DECLSPEC_ALIGN(n)` on one member.
        Aligned(u32, Box<Member>),
    }
    use Member::*;

    fn size_align(member: &Member) -> (u32, u32) {
        match member {
            Scalar(_, size) => (*size, *size),
            Array(_, size, count) => (size * count, *size),
            Struct(_, members) => {
                let mut offset = 0u32;
                let mut align = 1u32;
                for member in members {
                    let (size, member_align) = size_align(member);
                    offset = offset.next_multiple_of(member_align) + size;
                    align = align.max(member_align);
                }
                (offset.next_multiple_of(align), align)
            }
            Union(_, members) => {
                let (size, align) = members
                    .iter()
                    .map(size_align)
                    .fold((0, 1), |a, b| (a.0.max(b.0), a.1.max(b.1)));
                (size.next_multiple_of(align), align)
            }
            Aligned(align, member) => {
                let (size, inner) = size_align(member);
                let align = (*align).max(inner);
                (size.next_multiple_of(align), align)
            }
        }
    }

    fn name(member: &Member) -> &'static str {
        match member {
            Scalar(name, _) | Array(name, ..) | Struct(name, _) | Union(name, _) => name,
            Aligned(_, member) => name(member),
        }
    }

    /// Every member path with its offset and size, derived from the
    /// declaration.
    fn offsets(prefix: &str, base: u32, member: &Member, out: &mut BTreeMap<String, (u32, u32)>) {
        let path = match (prefix, name(member)) {
            (prefix, "") => prefix.to_owned(),
            ("", name) => name.to_owned(),
            (prefix, name) => format!("{prefix}.{name}"),
        };
        // An anonymous member shares its parent's path; only named members
        // are rows.
        if !name(member).is_empty() && !matches!(member, Aligned(..)) {
            out.insert(path.clone(), (base, size_align(member).0));
        }
        match member {
            Struct(_, members) => {
                let mut offset = 0u32;
                for child in members {
                    let (size, align) = size_align(child);
                    offset = offset.next_multiple_of(align);
                    offsets(&path, base + offset, child, out);
                    offset += size;
                }
            }
            Union(_, members) => {
                for child in members {
                    offsets(&path, base, child, out);
                }
            }
            Aligned(_, child) => offsets(prefix, base, child, out),
            _ => {}
        }
    }

    const P: u32 = 8;

    fn list_entry(name: &'static str) -> Member {
        Struct(name, vec![Scalar("Flink", P), Scalar("Blink", P)])
    }

    fn unicode_string(name: &'static str) -> Member {
        Struct(
            name,
            vec![
                Scalar("Length", 2),
                Scalar("MaximumLength", 2),
                Scalar("Buffer", P),
            ],
        )
    }

    /// Transcribed member by member from the wdm.h declarations named in
    /// each row's citation.
    fn declarations() -> BTreeMap<&'static str, Member> {
        let driver_object = Struct(
            "",
            vec![
                Scalar("Type", 2),
                Scalar("Size", 2),
                Scalar("DeviceObject", P),
                Scalar("Flags", 4),
                Scalar("DriverStart", P),
                Scalar("DriverSize", 4),
                Scalar("DriverSection", P),
                Scalar("DriverExtension", P),
                unicode_string("DriverName"),
                Scalar("HardwareDatabase", P),
                Scalar("FastIoDispatch", P),
                Scalar("DriverInit", P),
                Scalar("DriverStartIo", P),
                Scalar("DriverUnload", P),
                Array("MajorFunction", P, 28),
            ],
        );
        let driver_extension = Struct(
            "",
            vec![
                Scalar("DriverObject", P),
                Scalar("AddDevice", P),
                Scalar("Count", 4),
                unicode_string("ServiceKeyName"),
            ],
        );
        let io_status_block = Struct(
            "IoStatus",
            vec![
                Union("", vec![Scalar("Status", 4), Scalar("Pointer", P)]),
                Scalar("Information", P),
            ],
        );
        let device_queue_entry = Struct(
            "DeviceQueueEntry",
            vec![
                list_entry("DeviceListEntry"),
                Scalar("SortKey", 4),
                Scalar("Inserted", 1),
            ],
        );
        let tail_overlay = Struct(
            "Overlay",
            vec![
                Union(
                    "",
                    vec![
                        device_queue_entry,
                        Struct("", vec![Array("DriverContext", P, 4)]),
                    ],
                ),
                Scalar("Thread", P),
                Scalar("AuxiliaryBuffer", P),
                Struct(
                    "",
                    vec![
                        list_entry("ListEntry"),
                        Union(
                            "",
                            vec![Scalar("CurrentStackLocation", P), Scalar("PacketType", 4)],
                        ),
                    ],
                ),
                Scalar("OriginalFileObject", P),
            ],
        );
        let irp = Aligned(
            16,
            Box::new(Struct(
                "",
                vec![
                    Scalar("Type", 2),
                    Scalar("Size", 2),
                    Scalar("MdlAddress", P),
                    Scalar("Flags", 4),
                    Union(
                        "AssociatedIrp",
                        vec![
                            Scalar("MasterIrp", P),
                            Scalar("IrpCount", 4),
                            Scalar("SystemBuffer", P),
                        ],
                    ),
                    list_entry("ThreadListEntry"),
                    io_status_block,
                    Scalar("RequestorMode", 1),
                    Scalar("PendingReturned", 1),
                    Scalar("StackCount", 1),
                    Scalar("CurrentLocation", 1),
                    Scalar("Cancel", 1),
                    Scalar("CancelIrql", 1),
                    Scalar("ApcEnvironment", 1),
                    Scalar("AllocationFlags", 1),
                    Union("", vec![Scalar("UserIosb", P), Scalar("IoRingContext", P)]),
                    Scalar("UserEvent", P),
                    Union(
                        "Overlay",
                        vec![
                            Struct(
                                "AsynchronousParameters",
                                vec![Scalar("UserApcRoutine", P), Scalar("UserApcContext", P)],
                            ),
                            Scalar("AllocationSize", 8),
                        ],
                    ),
                    Scalar("CancelRoutine", P),
                    Scalar("UserBuffer", P),
                    Union("Tail", vec![tail_overlay, Scalar("CompletionKey", P)]),
                ],
            )),
        );
        // Only the DeviceIoControl arm of `Parameters` is needed for the
        // rows; the union is at least that large and pointer aligned.
        let io_stack_location = Struct(
            "",
            vec![
                Scalar("MajorFunction", 1),
                Scalar("MinorFunction", 1),
                Scalar("Flags", 1),
                Scalar("Control", 1),
                Union(
                    "Parameters",
                    vec![Struct(
                        "DeviceIoControl",
                        vec![
                            Scalar("OutputBufferLength", 4),
                            Aligned(8, Box::new(Scalar("InputBufferLength", 4))),
                            Aligned(8, Box::new(Scalar("IoControlCode", 4))),
                            Scalar("Type3InputBuffer", P),
                        ],
                    )],
                ),
            ],
        );
        BTreeMap::from([
            ("DRIVER_OBJECT", driver_object),
            ("DRIVER_EXTENSION", driver_extension),
            ("IRP", irp),
            ("IO_STACK_LOCATION", io_stack_location),
        ])
    }

    #[test]
    fn every_row_matches_the_field_derived_from_its_declaration() {
        let declarations = declarations();
        for row in FIELDS {
            let declaration = &declarations[row.structure];
            let mut derived = BTreeMap::new();
            offsets("", 0, declaration, &mut derived);
            let &(offset, size) = derived
                .get(row.member)
                .unwrap_or_else(|| panic!("{}.{} not declared", row.structure, row.member));
            assert_eq!(
                offset, row.offset,
                "{}.{} offset differs from the declaration",
                row.structure, row.member
            );
            assert_eq!(
                size, row.size,
                "{}.{} size differs from the declaration",
                row.structure, row.member
            );
            assert_eq!(row.source.document, WDM_H);
            assert!(!row.source.declaration.is_empty());
        }
        let (driver_object, _) = size_align(&declarations["DRIVER_OBJECT"]);
        assert_eq!(driver_object, DRIVER_OBJECT_SIZE);
        let (stack_parameters, _) = size_align(&declarations["IO_STACK_LOCATION"]);
        // The full union is larger (0x48 with every arm); the IOCTL arm
        // alone ends at 0x28.
        assert_eq!(stack_parameters, 0x28);
        assert!(IO_STACK_LOCATION_SIZE >= stack_parameters);
    }

    #[test]
    fn major_function_slots_follow_the_array() {
        // IRP_MJ_DEVICE_CONTROL is 0x0e; its slot is at 0x70 + 14 * 8.
        let device_control = DriverSlot::MajorFunction { major: 14 };
        assert_eq!(device_control.offset(), Some(0xE0));
        assert_eq!(driver_slot(0xE0), Some(device_control));
        assert_eq!(device_control.major_name(), Some("IRP_MJ_DEVICE_CONTROL"));
        assert_eq!(
            driver_slot(0x70),
            Some(DriverSlot::MajorFunction { major: 0 })
        );
        assert_eq!(
            DriverSlot::MajorFunction { major: 0 }.major_name(),
            Some("IRP_MJ_CREATE")
        );
        assert_eq!(
            driver_slot(0x148),
            Some(DriverSlot::MajorFunction { major: 0x1B })
        );
        assert_eq!(
            DriverSlot::MajorFunction { major: 0x1B }.major_name(),
            Some("IRP_MJ_PNP")
        );
        // Slot index 0x1C is past IRP_MJ_MAXIMUM_FUNCTION.
        assert_eq!(driver_slot(0x150), None);
        assert_eq!(DriverSlot::MajorFunction { major: 0x1C }.offset(), None);
        assert_eq!(driver_slot(0x60), Some(DriverSlot::DriverStartIo));
        assert_eq!(driver_slot(0x68), Some(DriverSlot::DriverUnload));
        for offset in [
            -8,
            0,
            0x30,
            0x50,
            0x58,
            0x74,
            0xE4,
            0x158,
            i64::MAX,
            i64::MIN,
        ] {
            assert_eq!(driver_slot(offset), None, "offset {offset:#x}");
        }
        for major in 0..MAJOR_FUNCTION_COUNT {
            let slot = DriverSlot::MajorFunction { major };
            let offset = slot.offset().unwrap();
            assert_eq!(driver_slot(i64::from(offset)), Some(slot));
            assert_eq!(
                slot.major_name(),
                Some(MAJOR_FUNCTION_NAMES[major as usize])
            );
        }
    }

    #[test]
    fn slot_overlap_covers_start_io_through_the_array_end() {
        assert!(overlaps_driver_slots(0x60, 8));
        assert!(overlaps_driver_slots(0x148, 8));
        assert!(overlaps_driver_slots(0x5C, 8));
        assert!(overlaps_driver_slots(0x70, 16));
        assert!(!overlaps_driver_slots(0x58, 8));
        assert!(!overlaps_driver_slots(0x150, 8));
        assert!(!overlaps_driver_slots(0x10, 4));
        assert!(!overlaps_driver_slots(i64::MAX, 8));
        assert!(!overlaps_driver_slots(i64::MIN, 8));
    }
}
