use super::*;
use crate::analysis::AnalysisSnapshot;
use crate::identify::catalog::{
    AMD64, I386, RelocationKind, TargetClass,
    tests::{collection, v1, v2},
};
use crate::library_functions::{Basis, inspect_with_sets};
use crate::test_pe_builder::{BuiltPe, CODE, PeBuilder};
use serde_json::json;

const CANCEL: Cancellation<'static> = Cancellation::NEVER;

fn fixture(machine: u16, bodies: &[&[u8]]) -> (BuiltPe, Vec<u32>) {
    let mut builder = if machine == I386 {
        PeBuilder::pe32()
    } else {
        PeBuilder::pe32_plus()
    };
    let body_offsets: Vec<_> = (0..bodies.len() as u32).map(|index| index * 0x80).collect();
    let mut code = vec![0xcc; bodies.len() * 0x80];
    for (&offset, body) in body_offsets.iter().zip(bodies) {
        let start = offset as usize;
        code[start..start + body.len()].copy_from_slice(body);
    }
    let section = builder.section(".text", &code, CODE);
    let start = builder.section_rva(section);
    builder.entry(section, 0);
    for (index, &offset) in body_offsets.iter().enumerate() {
        builder.export(&format!("fixture_{index}"), section, offset);
    }
    let image = builder.build();
    (
        image,
        body_offsets
            .into_iter()
            .map(|offset| start + offset)
            .collect(),
    )
}

fn candidate(rva: u32) -> Candidate {
    Candidate {
        rva,
        recorded_end: None,
        next_range: u32::MAX,
        reference_confirmed: false,
    }
}

fn check<'a>(matcher: &Matcher<'a>, image: &BuiltPe, pe: &PeInfo, bounds: Candidate) -> Match<'a> {
    matcher
        .check(&image.bytes, pe, bounds, &mut Budget::default(), CANCEL)
        .unwrap()
}

#[test]
fn schema1_still_checks_full_bodies_and_unwind_bounds() {
    let body: Vec<_> = (0..64u8).collect();
    let (mut image, rvas) = fixture(AMD64, &[&body]);
    let rva = rvas[0];
    let pe = pe::parse_bytes(&image.bytes);
    let known = collection(&[v1(&body, &["known", "known"])]);
    let aliases = collection(&[v1(&body, &["known", "also_known"])]);
    let matcher = Matcher::new(&known, AMD64, CANCEL).unwrap();
    let alias_matcher = Matcher::new(&aliases, AMD64, CANCEL).unwrap();
    assert!(matches!(
        check(
            &matcher,
            &image,
            &pe,
            Candidate {
                recorded_end: Some(rva + 64),
                ..candidate(rva)
            }
        ),
        Match::Unique { .. }
    ));
    let Match::AliasSet(hits) = check(
        &alias_matcher,
        &image,
        &pe,
        Candidate {
            next_range: rva + 64,
            ..candidate(rva)
        },
    ) else {
        panic!("two names for one exact body")
    };
    assert_eq!(hits[0].names().collect::<Vec<_>>(), ["known", "also_known"]);
    assert!(matches!(
        check(
            &matcher,
            &image,
            &pe,
            Candidate {
                recorded_end: Some(rva + 65),
                ..candidate(rva)
            }
        ),
        Match::Missing
    ));
    assert!(matches!(
        check(
            &matcher,
            &image,
            &pe,
            Candidate {
                next_range: rva + 48,
                ..candidate(rva)
            }
        ),
        Match::Missing
    ));
    let snapshot = AnalysisSnapshot::from_bytes(image.bytes.clone());
    let report = inspect_with_sets(&snapshot, &known, CANCEL).unwrap();
    assert_eq!(report.matches.len(), 1);
    assert_eq!(report.matches[0].archive_file_offset, 101);
    let json = serde_json::to_value(&report.matches[0]).unwrap();
    assert!(
        json.get("basis").is_none()
            && json.get("set_id").is_none()
            && json.get("masked_bytes").is_none()
    );
    let report = inspect_with_sets(&snapshot, &aliases, CANCEL).unwrap();
    assert!(report.matches.is_empty());
    assert_eq!(report.ambiguous_candidates, 1);
    assert_eq!(report.alias_sets[0].names, ["also_known", "known"]);
    image.patch(rva + 63, &[0xff]);
    assert!(matches!(
        check(&matcher, &image, &pe, candidate(rva)),
        Match::Missing
    ));
}

#[test]
fn relocated_call_and_rip_data_bodies_match_at_two_pe_addresses() {
    let mut original = vec![0x90; 64];
    original[..29].copy_from_slice(&[
        0xb8, 1, 2, 3, 4, // mov eax, immediate
        0xb9, 5, 6, 7, 8, // mov ecx, immediate
        0xba, 9, 10, 11, 12, // mov edx, immediate
        0x90, 0xe8, 0x20, 0, 0, 0, // call rel32
        0x48, 0x8d, 0x05, 0x3a, 0, 0, 0, // lea rax,[rip+disp32]
        0xc3,
    ]);
    let mut moved = original.clone();
    moved[17..21].copy_from_slice(&(-0x30i32).to_le_bytes());
    moved[24..28].copy_from_slice(&0x70i32.to_le_bytes());
    let (mut image, rvas) = fixture(AMD64, &[&original, &moved]);
    let relocations = [
        Relocation(17, RelocationKind::Rel32, None, TargetClass::Code),
        Relocation(24, RelocationKind::Rel32, None, TargetClass::Data),
    ];
    let sets = collection(&[v2(&original, 16, &relocations, &["known_fixture"])]);
    let snapshot = AnalysisSnapshot::from_bytes(image.bytes.clone());
    let report = inspect_with_sets(&snapshot, &sets, CANCEL).unwrap();
    assert_eq!(report.matches.len(), 2);
    for (index, (matched, body)) in report.matches.iter().zip([original, moved]).enumerate() {
        assert_eq!(matched.body.rva, Some(rvas[index]));
        assert_eq!(matched.body_sha256, format!("{:x}", Sha256::digest(body)));
        assert_eq!(matched.name, "known_fixture");
        assert_eq!(matched.set_id.as_deref(), Some("fixture-x64"));
        assert_eq!(matched.masked_bytes, Some(8));
        assert_eq!(matched.basis, Some(Basis::Exact));
    }
    assert_ne!(report.matches[0].body_sha256, report.matches[1].body_sha256);
    image.patch(rvas[1] + 61, &[0xcc]);
    let snapshot = AnalysisSnapshot::from_bytes(image.bytes);
    let report = inspect_with_sets(&snapshot, &sets, CANCEL).unwrap();
    assert_eq!(report.matches.len(), 1);
    assert_eq!(report.matches[0].body.rva, Some(rvas[0]));
}

#[test]
fn every_prefix_class_selects_a_body_and_masks_can_change_head_bytes() {
    let body: Vec<_> = (0..64u8).collect();
    for (prefix, offset) in [
        (0, Some(2)),
        (8, Some(10)),
        (16, Some(17)),
        (24, Some(29)),
        (32, Some(35)),
    ] {
        let offset = offset.unwrap();
        let relocations = [Relocation(
            offset,
            RelocationKind::Rel32,
            None,
            TargetClass::Unknown,
        )];
        let sets = collection(&[v2(&body, prefix, &relocations, &["known"])]);
        let matcher = Matcher::new(&sets, AMD64, CANCEL).unwrap();
        let (mut image, rvas) = fixture(AMD64, &[&body]);
        let pe = pe::parse_bytes(&image.bytes);
        image.patch(rvas[0] + u32::from(offset), &[0xee, 0xff, 0xcc, 0xaa]);
        assert!(
            matches!(
                matcher
                    .check(
                        &image.bytes,
                        &pe,
                        candidate(rvas[0]),
                        &mut Budget::default(),
                        CANCEL
                    )
                    .unwrap(),
                Match::Unique { .. }
            ),
            "prefix {prefix}"
        );
    }
}

#[test]
fn short_and_x86_matches_follow_machine_and_reference_constraints() {
    let body: Vec<_> = (0..24u8).collect();
    let relocations = [Relocation(
        17,
        RelocationKind::Dir32,
        None,
        TargetClass::Data,
    )];
    let mut document = v2(&body, 16, &relocations, &["known_x86"]);
    document["set"]["machine"] = json!(I386);
    let sets = collection(&[document]);
    let matcher = Matcher::new(&sets, I386, CANCEL).unwrap();
    let (image, rvas) = fixture(I386, &[&body]);
    let pe = pe::parse_bytes(&image.bytes);
    let bounds = candidate(rvas[0]);
    assert!(matches!(
        matcher
            .check(&image.bytes, &pe, bounds, &mut Budget::default(), CANCEL)
            .unwrap(),
        Match::Missing
    ));
    let anchored = Candidate {
        reference_confirmed: true,
        ..bounds
    };
    assert!(matches!(
        matcher
            .check(&image.bytes, &pe, anchored, &mut Budget::default(), CANCEL)
            .unwrap(),
        Match::Unique { .. }
    ));
    let wrong_machine = Matcher::new(&sets, AMD64, CANCEL).unwrap();
    assert!(matches!(
        wrong_machine
            .check(&image.bytes, &pe, anchored, &mut Budget::default(), CANCEL)
            .unwrap(),
        Match::Missing
    ));
}

#[test]
fn budgets_prevent_partial_hits_from_becoming_names() {
    let body: Vec<_> = (0..64u8).collect();
    let mut document = v2(&body, 32, &[], &["candidate"]);
    let mut duplicate_head = document["signatures"][0].clone();
    duplicate_head["hash"] = json!("ff".repeat(16));
    document["signatures"]
        .as_array_mut()
        .unwrap()
        .push(duplicate_head);
    let sets = collection(&[document]);
    let (image, rvas) = fixture(AMD64, &[&body]);
    let pe = pe::parse_bytes(&image.bytes);
    let matcher = Matcher::new(&sets, AMD64, CANCEL).unwrap();
    let mut budget = Budget::new(1024, 1);
    assert!(matches!(
        matcher
            .check(&image.bytes, &pe, candidate(rvas[0]), &mut budget, CANCEL)
            .unwrap(),
        Match::Incomplete(IncompleteReason::VerificationBudget)
    ));
    assert_eq!(budget.coverage().verify_budget_hits, 1);
    assert_eq!(budget.coverage().verifications, 1);
    let mut budget = Budget::new(32, 32);
    assert!(matches!(
        matcher
            .check(&image.bytes, &pe, candidate(rvas[0]), &mut budget, CANCEL)
            .unwrap(),
        Match::Incomplete(IncompleteReason::HashBudget)
    ));
    assert_eq!(budget.coverage().hash_budget_hits, 1);
    assert_eq!(budget.coverage().hashed_bytes, 32);
}

#[test]
fn component_collisions_are_not_alias_sets() {
    let body: Vec<_> = (0..64u8).collect();
    let document = v2(&body, 32, &[], &["first"]);
    let mut other = v2(&body, 32, &[], &["other"]);
    other["set"]["id"] = json!("other-set");
    other["set"]["component"] = json!("other-component");
    let sets = collection(&[document.clone(), other.clone()]);
    let (image, _) = fixture(AMD64, &[&body]);
    let snapshot = AnalysisSnapshot::from_bytes(image.bytes);
    let report = inspect_with_sets(&snapshot, &sets, CANCEL).unwrap();
    assert!(report.matches.is_empty() && report.alias_sets.is_empty());
    assert_eq!(report.ambiguous_candidates, 1);
    other["set"]["component"] = json!("fixture");
    let sets = collection(&[document, other]);
    let report = inspect_with_sets(&snapshot, &sets, CANCEL).unwrap();
    assert_eq!(report.alias_sets[0].names, ["first", "other"]);
    assert_eq!(report.alias_sets[0].set_ids, ["fixture-x64", "other-set"]);
    assert_eq!(report.ambiguous_candidates, 1);
    assert!(report.matches.is_empty());
}
