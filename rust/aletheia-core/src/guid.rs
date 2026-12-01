//! One 16-byte GUID type shared by the tracks that read GUIDs from images
//! (suite plan contract C40: COM class and interface ids, RPC interface and
//! transfer-syntax ids, UEFI protocol and variable GUIDs).
//!
//! [`Guid`] keeps the bytes exactly as a Windows `GUID` structure lays them out
//! in memory: `Data1` as a little-endian `u32`, `Data2` and `Data3` as
//! little-endian `u16`s, then the eight `Data4` bytes in order. It displays in
//! the registry form `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (lower case, no
//! braces), which reverses the byte order of the first three fields only (the
//! "mixed-endian" form). Serde uses that same string form.
//!
//! The private formatters in `pe/metadata/clr/listing.rs` and `pe/codeview.rs`
//! predate this type; moving them onto it is a later `pe/**` change.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// A GUID in its in-memory byte layout.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Guid([u8; 16]);

/// A string that is not a GUID in the registry form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Expected a GUID of the form xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx, optionally in braces.")]
pub struct ParseGuidError;

impl Guid {
    /// The all-zero GUID (`GUID_NULL`).
    pub const NIL: Self = Self([0; 16]);

    /// Wrap bytes read from memory or a file, in `GUID` structure order.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The first 16 bytes of `bytes` as a `GUID` structure, or `None` when
    /// fewer than 16 bytes remain.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes
            .get(..16)
            .and_then(|head| <[u8; 16]>::try_from(head).ok())
            .map(Self)
    }

    /// Build a GUID from its four fields, as C source writes
    /// `{ 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, ... } }`.
    pub const fn from_fields(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        let a = data1.to_le_bytes();
        let b = data2.to_le_bytes();
        let c = data3.to_le_bytes();
        Self([
            a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], data4[0], data4[1], data4[2], data4[3],
            data4[4], data4[5], data4[6], data4[7],
        ])
    }

    /// The bytes in `GUID` structure order, as they appear in an image.
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0
    }

    pub const fn data1(self) -> u32 {
        u32::from_le_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    pub const fn data2(self) -> u16 {
        u16::from_le_bytes([self.0[4], self.0[5]])
    }

    pub const fn data3(self) -> u16 {
        u16::from_le_bytes([self.0[6], self.0[7]])
    }

    pub const fn data4(self) -> [u8; 8] {
        [
            self.0[8], self.0[9], self.0[10], self.0[11], self.0[12], self.0[13], self.0[14],
            self.0[15],
        ]
    }

    pub fn is_nil(self) -> bool {
        self == Self::NIL
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d4 = self.data4();
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1(),
            self.data2(),
            self.data3(),
            d4[0],
            d4[1],
            d4[2],
            d4[3],
            d4[4],
            d4[5],
            d4[6],
            d4[7]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

impl FromStr for Guid {
    type Err = ParseGuidError;

    /// Accepts the registry form in either case, with or without braces.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.as_bytes();
        let text = match text {
            [b'{', inner @ .., b'}'] => inner,
            _ => text,
        };
        if text.len() != 36 {
            return Err(ParseGuidError);
        }
        let mut nibbles = [0u8; 32];
        let mut count = 0;
        for (index, &byte) in text.iter().enumerate() {
            if matches!(index, 8 | 13 | 18 | 23) {
                if byte != b'-' {
                    return Err(ParseGuidError);
                }
                continue;
            }
            nibbles[count] = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(ParseGuidError),
            };
            count += 1;
        }
        // `count` is 32: 36 characters less the four hyphens checked above.
        let mut display = [0u8; 16];
        for (index, [high, low]) in nibbles.as_chunks::<2>().0.iter().enumerate() {
            display[index] = high << 4 | low;
        }
        let field = |range: std::ops::Range<usize>| {
            display[range]
                .iter()
                .fold(0u64, |value, &byte| value << 8 | u64::from(byte))
        };
        let mut data4 = [0u8; 8];
        data4.copy_from_slice(&display[8..]);
        Ok(Self::from_fields(
            field(0..4) as u32,
            field(4..6) as u16,
            field(6..8) as u16,
            data4,
        ))
    }
}

impl Serialize for Guid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Guid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The NDR 2.0 transfer syntax as it appears in an image:
    /// `8a885d04-1ceb-11c9-9fe8-08002b104860`.
    const NDR_BYTES: [u8; 16] = [
        0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48,
        0x60,
    ];

    #[test]
    fn displays_the_mixed_endian_registry_form() {
        let guid = Guid::from_bytes(NDR_BYTES);
        assert_eq!(guid.to_string(), "8a885d04-1ceb-11c9-9fe8-08002b104860");
        assert_eq!(
            (guid.data1(), guid.data2(), guid.data3()),
            (0x8a88_5d04, 0x1ceb, 0x11c9)
        );
        assert_eq!(
            guid.data4(),
            [0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60]
        );
        assert_eq!(
            Guid::from_fields(
                0x8a88_5d04,
                0x1ceb,
                0x11c9,
                [0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60]
            ),
            guid
        );
        assert_eq!(
            format!("{guid:?}"),
            "Guid(8a885d04-1ceb-11c9-9fe8-08002b104860)"
        );
    }

    #[test]
    fn parses_both_cases_and_braces_and_round_trips() {
        let guid = Guid::from_bytes(NDR_BYTES);
        for text in [
            "8a885d04-1ceb-11c9-9fe8-08002b104860",
            "8A885D04-1CEB-11C9-9FE8-08002B104860",
            "{8a885d04-1ceb-11c9-9fe8-08002b104860}",
        ] {
            assert_eq!(text.parse::<Guid>(), Ok(guid), "{text}");
        }
        assert_eq!(guid.to_string().parse::<Guid>(), Ok(guid));
        let json = serde_json::to_string(&guid).unwrap();
        assert_eq!(json, "\"8a885d04-1ceb-11c9-9fe8-08002b104860\"");
        assert_eq!(serde_json::from_str::<Guid>(&json).unwrap(), guid);
    }

    #[test]
    fn rejects_malformed_text() {
        for text in [
            "",
            "8a885d04-1ceb-11c9-9fe8-08002b10486",
            "8a885d04-1ceb-11c9-9fe8-08002b1048600",
            "8a885d041ceb-11c9-9fe8-08002b104860-",
            "8a885d04-1ceb-11c9-9fe8_08002b104860",
            "8a885d04-1ceb-11c9-9fe8-08002b10486g",
            "{8a885d04-1ceb-11c9-9fe8-08002b104860",
            "+a885d04-1ceb-11c9-9fe8-08002b104860",
            "8a885d04-1ceb-11c9-9fe8-08002b1048\u{e9}",
        ] {
            assert_eq!(text.parse::<Guid>(), Err(ParseGuidError), "{text:?}");
        }
        assert!(serde_json::from_str::<Guid>("\"not a guid\"").is_err());
        assert!(serde_json::from_str::<Guid>("17").is_err());
    }

    #[test]
    fn slices_need_sixteen_bytes() {
        assert_eq!(Guid::from_slice(&NDR_BYTES[..15]), None);
        let mut longer = NDR_BYTES.to_vec();
        longer.push(0xff);
        assert_eq!(Guid::from_slice(&longer), Some(Guid::from_bytes(NDR_BYTES)));
        assert!(Guid::NIL.is_nil() && !Guid::from_bytes(NDR_BYTES).is_nil());
        assert_eq!(
            Guid::NIL.to_string(),
            "00000000-0000-0000-0000-000000000000"
        );
    }
}
