//! Attach confirmed stack-string observations to the exact consuming call.

use super::tokens::LiteralLink;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::{
    ast::{ExprKind, NativeIntrinsic, StringEncoding},
    present,
};
use crate::ir::{
    Source,
    strings::{Encoding, RecoveredString, Report},
};
use std::collections::{BTreeMap, btree_map::Entry};

#[derive(Default)]
pub(super) struct CallStrings(BTreeMap<u64, (Source, Vec<LiteralLink>)>);

impl CallStrings {
    pub(super) fn collect(
        report: Option<&Report>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let Some(report) = report.filter(|report| report.skipped.is_none()) else {
            return Ok(Self::default());
        };
        let mut common = BTreeMap::<u64, (Source, Vec<&RecoveredString>)>::new();
        let first = report.call.map(|call| (call, report.strings.as_slice()));
        let later = report
            .additional_calls
            .iter()
            .map(|visit| (visit.call, visit.strings.as_slice()));
        for (call, strings) in first.into_iter().chain(later) {
            cancel.check()?;
            match common.entry(call.va) {
                Entry::Vacant(entry) => {
                    entry.insert((call, strings.iter().collect()));
                }
                Entry::Occupied(mut entry) => {
                    let (source, previous) = entry.get_mut();
                    previous.retain(|string| *source == call && strings.contains(string));
                }
            }
        }
        let mut links = BTreeMap::new();
        for (va, (source, strings)) in common {
            cancel.check()?;
            let annotations: Vec<_> = strings.into_iter().filter_map(literal).collect();
            if !annotations.is_empty() {
                links.insert(va, (source, annotations));
            }
        }
        Ok(Self(links))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn links(&self, expr: &ExprKind) -> &[LiteralLink] {
        let ExprKind::Intrinsic {
            native: Some(NativeIntrinsic::Call { source, .. }),
            ..
        } = expr
        else {
            return &[];
        };
        self.0
            .get(&source.va)
            .filter(|(observed, _)| observed == source)
            .map_or(&[], |(_, links)| links.as_slice())
    }
}

fn literal(string: &RecoveredString) -> Option<LiteralLink> {
    let va = string.writes.first()?.va;
    let encoding = match string.encoding {
        Encoding::Ascii => StringEncoding::Ascii,
        Encoding::Utf16Le => StringEncoding::Utf16Le,
    };
    let text = present::comment_text(&present::c_string_literal(&string.text, encoding));
    Some(LiteralLink {
        va,
        comment: format!(
            "/* modeled arg{} = {text} (entry RSP {:+}) */",
            string.argument, string.offset_from_entry_rsp
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::strings::CallObservation;

    fn source(va: u64) -> Source {
        Source {
            va,
            rva: Some(va as u32),
            byte_len: 5,
        }
    }

    fn observed(argument: u8, text: &str) -> RecoveredString {
        RecoveredString {
            text: text.to_owned(),
            encoding: Encoding::Ascii,
            argument,
            offset_from_entry_rsp: -32,
            byte_len: text.len() as u16,
            writes: vec![source(0x1200)],
            helper_writes: BTreeMap::new(),
        }
    }

    #[test]
    fn repeated_call_annotations_only_use_common_evidence() {
        let call = source(0x1100);
        let mut report = Report {
            call: Some(call),
            steps: 8,
            strings: vec![
                observed(1, "stable"),
                observed(2, "first"),
                observed(3, "missing"),
            ],
            additional_calls: vec![CallObservation {
                call,
                function_va: 0x1000,
                steps: 72,
                strings: vec![observed(1, "stable"), observed(2, "second")],
            }],
            stopped: None,
            skipped: None,
        };
        let strings = CallStrings::collect(Some(&report), Cancellation::NEVER).unwrap();
        let (_, links) = &strings.0[&call.va];
        let [link] = links.as_slice() else {
            panic!("expected one consistent argument")
        };
        assert_eq!(link.va, 0x1200);
        assert!(link.comment.contains("modeled arg1 = \"stable\""));

        report.additional_calls[0].strings.clear();
        assert!(
            CallStrings::collect(Some(&report), Cancellation::NEVER)
                .unwrap()
                .is_empty()
        );
    }
}
