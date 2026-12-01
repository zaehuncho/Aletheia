//! Window-message ranges (suite plan T18 §4.8).
//!
//! The five ranges are documented on the Microsoft Learn `WM_USER` page
//! (<https://learn.microsoft.com/en-us/windows/win32/winmsg/wm-user>):
//! 0 to `WM_USER - 1` are the system's, `WM_USER` to 0x7FFF are private to a
//! window class, `WM_APP` (0x8000) to 0xBFFF are the application's, 0xC000
//! to 0xFFFF are string messages that `RegisterWindowMessage` assigns at run
//! time, and anything above 0xFFFF is reserved by the system. `WM_USER`
//! (0x0400) and `WM_APP` (0x8000) are defined in Windows Kits 10.0.26100.0
//! `um/winuser.h`; `provenance.json` records both sources.
//!
//! Names of system messages (`WM_SETTEXT`) arrive with T18-M11's
//! `constants.tsv`. `WM_USER+n` and `WM_APP+n` stay numeric there too unless
//! a constant class string reaches the call, and a registered message links
//! to its `RegisterWindowMessage` string once T18 traces it; neither is
//! decided here.

use serde::{Deserialize, Serialize};

/// `WM_USER` (winuser.h).
pub const WM_USER: u32 = 0x0400;
/// `WM_APP` (winuser.h).
pub const WM_APP: u32 = 0x8000;
/// First message number `RegisterWindowMessage` assigns.
pub const FIRST_REGISTERED: u32 = 0xC000;
/// Last message number in the documented ranges.
pub const LAST_MESSAGE: u32 = 0xFFFF;

/// Which documented range a message number is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Range {
    /// 0 to `WM_USER - 1`: defined by the system.
    System,
    /// `WM_USER` to 0x7FFF: private to a window class; predefined controls
    /// such as `BUTTON` and `EDIT` use it, so the meaning depends on the class.
    Class,
    /// `WM_APP` to 0xBFFF: private to the application.
    Application,
    /// 0xC000 to 0xFFFF: assigned at run time by `RegisterWindowMessage`.
    Registered,
    /// Above 0xFFFF: reserved by the system.
    Reserved,
}

/// A classified message number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowMessage {
    pub value: u32,
    pub range: Range,
}

impl WindowMessage {
    /// Display text: `WM_USER+0x10`, `WM_APP+0x1`, `registered message
    /// 0xC123`, `reserved message 0x10000`, or `message 0xC` for a system
    /// message (named once `constants.tsv` lands).
    pub fn text(&self) -> String {
        let value = self.value;
        match self.range {
            Range::System => format!("message {value:#X}"),
            Range::Class => format!("WM_USER+{:#x}", value - WM_USER),
            Range::Application => format!("WM_APP+{:#x}", value - WM_APP),
            Range::Registered => format!("registered message {value:#X}"),
            Range::Reserved => format!("reserved message {value:#X}"),
        }
    }
}

/// The documented range of message number `value`.
pub const fn classify(value: u32) -> WindowMessage {
    let range = if value < WM_USER {
        Range::System
    } else if value < WM_APP {
        Range::Class
    } else if value < FIRST_REGISTERED {
        Range::Application
    } else if value <= LAST_MESSAGE {
        Range::Registered
    } else {
        Range::Reserved
    };
    WindowMessage { value, range }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_have_exact_boundaries() {
        for (value, range) in [
            (0, Range::System),
            (0x000C, Range::System),
            (0x03FF, Range::System),
            (0x0400, Range::Class),
            (0x7FFF, Range::Class),
            (0x8000, Range::Application),
            (0xBFFF, Range::Application),
            (0xC000, Range::Registered),
            (0xFFFF, Range::Registered),
            (0x1_0000, Range::Reserved),
            (u32::MAX, Range::Reserved),
        ] {
            assert_eq!(classify(value).range, range, "{value:#x}");
        }
    }

    #[test]
    fn text_is_relative_to_the_range_base() {
        assert_eq!(classify(0x000C).text(), "message 0xC");
        assert_eq!(classify(0x0400).text(), "WM_USER+0x0");
        assert_eq!(classify(0x0410).text(), "WM_USER+0x10");
        assert_eq!(classify(0x8001).text(), "WM_APP+0x1");
        assert_eq!(classify(0xC123).text(), "registered message 0xC123");
        assert_eq!(classify(0x1_0000).text(), "reserved message 0x10000");
    }

    /// Checks `WM_USER` and `WM_APP` against `um/winuser.h`:
    /// `cargo test -p aletheia-core annotate -- --ignored`.
    #[test]
    #[ignore = "reads the Windows Kits headers installed on this machine"]
    fn message_bases_match_windows_kits_header() {
        let Some(root) = super::super::tests::kits_root() else {
            return;
        };
        let defines = super::super::tests::defines(&root.join("um/winuser.h"));
        let value = |name: &str| {
            defines
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| *v)
                .unwrap_or_else(|| panic!("{name} not defined"))
        };
        assert_eq!(value("WM_USER"), u64::from(WM_USER));
        assert_eq!(value("WM_APP"), u64::from(WM_APP));
    }
}
