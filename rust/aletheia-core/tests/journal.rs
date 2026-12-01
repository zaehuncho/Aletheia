//! Annotation journal: algebra, conflicts, rejections, caps, and the view
//! (T11-P1), plus the T11-M1 journal side: target checks against a bound
//! sample, the schema-1 Legacy load and downgrade report, the merge-driver
//! merge, and one op per net change on save.

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::journal::kinds::{self, KNOWN, KindSpec};
use aletheia_core::journal::{
    self, ActorId, AnnotationKey, Error, LabelKind, MAX_OPS, Merged, Op, OpId, Origin, Reason,
    Target, Value,
};
use aletheia_core::project::{Bookmark, FunctionComment, FunctionName, Project};
use std::collections::BTreeSet;
use std::path::PathBuf;

const NEVER: Cancellation<'static> = Cancellation::NEVER;
const A: ActorId = ActorId([0xaa; 16]);
const B: ActorId = ActorId([0xbb; 16]);
const C: ActorId = ActorId([0xcc; 16]);

fn id(actor: ActorId, seq: u32) -> OpId {
    OpId { actor, seq }
}

fn op(
    actor: ActorId,
    seq: u32,
    lamport: u64,
    parents: &[OpId],
    key: AnnotationKey,
    value: Option<Value>,
) -> Op {
    Op {
        id: id(actor, seq),
        lamport,
        parents: parents.to_vec(),
        key,
        value,
        origin: Origin::Manual,
        confidence: None,
        wall_time: None,
        signature: None,
    }
}

fn name_key(rva: u32) -> AnnotationKey {
    AnnotationKey::FunctionName { rva }
}

fn name(text: &str) -> Option<Value> {
    Some(Value::Name { name: text.into() })
}

fn comment(text: &str) -> Option<Value> {
    Some(Value::Comment { text: text.into() })
}

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/journal")
        .join(name)
}

/// Fixture text with line endings normalized, so a CRLF checkout still compares.
fn fixture_text(name: &str) -> String {
    std::fs::read_to_string(fixture_path(name))
        .unwrap()
        .replace("\r\n", "\n")
}

fn fixture(name: &str) -> Vec<Op> {
    journal::parse_journal(fixture_text(name).as_bytes()).unwrap()
}

fn load(ops: &[Op]) -> Merged {
    journal::load(ops, KNOWN, NEVER).unwrap()
}

fn merge(a: &[Op], b: &[Op]) -> Merged {
    journal::merge(a, b, KNOWN, NEVER).unwrap()
}

fn bytes(merged: &Merged) -> Vec<u8> {
    merged.to_bytes().unwrap()
}

fn rejected(merged: &Merged) -> Vec<(OpId, Reason)> {
    merged
        .report
        .rejected
        .iter()
        .map(|r| (r.id, r.reason))
        .collect()
}

fn inactive(merged: &Merged) -> Vec<(OpId, Reason)> {
    merged
        .report
        .inactive
        .iter()
        .map(|r| (r.id, r.reason))
        .collect()
}

// ---------------------------------------------------------------- algebra

/// SplitMix64: deterministic, dependency-free.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

fn random_key(rng: &mut Rng) -> AnnotationKey {
    match rng.below(7) {
        0..=2 => name_key(0x1000 + 0x10 * rng.below(3) as u32),
        3 => AnnotationKey::FunctionComment {
            rva: 0x1000 + 0x10 * rng.below(2) as u32,
        },
        4 => AnnotationKey::Bookmark {
            bookmark: Bookmark::Code {
                entry_rva: 0x1000,
                instruction_rva: None,
            },
        },
        5 => AnnotationKey::SampleLabel {
            label: LabelKind::Tag,
        },
        _ => AnnotationKey::Ext {
            ext: "future.note".into(),
            target: Target::Rva { rva: 0x1000 },
        },
    }
}

fn random_value(rng: &mut Rng, key: &AnnotationKey) -> Option<Value> {
    if rng.chance(12) {
        return None;
    }
    let pick = ["alpha", "beta", "gamma"][rng.below(3) as usize];
    Some(match key {
        AnnotationKey::FunctionName { .. } => Value::Name { name: pick.into() },
        AnnotationKey::FunctionComment { .. } => Value::Comment {
            text: format!("{pick} comment"),
        },
        AnnotationKey::Bookmark { .. } => Value::Bookmark,
        AnnotationKey::SampleLabel { .. } => Value::Labels {
            names: vec![pick.into()],
        },
        _ => Value::Ext(serde_json::json!({"text": pick, "n": rng.below(2)})),
    })
}

/// Replicas exchange ops like analysts trading files. Returns every op made,
/// plus equivocating second versions that only some replicas see.
fn generate(seed: u64) -> (Vec<Op>, Vec<Op>) {
    let mut rng = Rng(seed);
    let actors: Vec<ActorId> = (0..2 + rng.below(3) as u8)
        .map(|n| ActorId([n + 1; 16]))
        .collect();
    let mut replicas: Vec<Vec<Op>> = vec![Vec::new(); actors.len()];
    let mut seqs = vec![0u32; actors.len()];
    let mut all: Vec<Op> = Vec::new();
    let mut variants = Vec::new();
    for _ in 0..10 + rng.below(40) {
        let who = rng.below(actors.len() as u64) as usize;
        if rng.chance(20) {
            let from = rng.below(actors.len() as u64) as usize;
            let incoming = replicas[from].clone();
            let replica = &mut replicas[who];
            for op in incoming {
                if !replica.iter().any(|known| known.id == op.id) {
                    replica.push(op);
                }
            }
            continue;
        }
        let key = random_key(&mut rng);
        let replica = &replicas[who];
        let on_key: Vec<&Op> = replica.iter().filter(|op| op.key == key).collect();
        let referenced: BTreeSet<OpId> = on_key
            .iter()
            .flat_map(|op| op.parents.iter().copied())
            .collect();
        let mut parents: Vec<OpId> = on_key
            .iter()
            .map(|op| op.id)
            .filter(|id| !referenced.contains(id))
            .collect();
        parents.sort();
        parents.truncate(8);
        let lamport = 1 + replica.iter().map(|op| op.lamport).max().unwrap_or(0);
        seqs[who] += 1;
        let mut made = op(
            actors[who],
            seqs[who],
            lamport,
            &parents,
            key.clone(),
            random_value(&mut rng, &key),
        );
        if rng.chance(5) && matches!(key, AnnotationKey::FunctionName { .. }) {
            made.value = name("not an identifier");
        }
        if rng.chance(4) {
            let mut other = made.clone();
            other.wall_time = Some("2026-11-27T10:00:00Z".into());
            variants.push(other);
        }
        replicas[who].push(made.clone());
        all.push(made);
    }
    (all, variants)
}

fn subset(rng: &mut Rng, all: &[Op], variants: &[Op]) -> Vec<Op> {
    let mut out: Vec<Op> = all.iter().filter(|_| rng.chance(55)).cloned().collect();
    for variant in variants {
        if rng.chance(40) {
            out.retain(|op| op.id != variant.id);
            out.push(variant.clone());
        }
    }
    // Input order must not matter either.
    for i in (1..out.len()).rev() {
        out.swap(i, rng.below(i as u64 + 1) as usize);
    }
    out
}

fn same(left: &Merged, right: &Merged, what: &str) {
    assert_eq!(bytes(left), bytes(right), "{what}: journal bytes");
    assert_eq!(left.view, right.view, "{what}: view");
    assert_eq!(
        left.report.conflicts, right.report.conflicts,
        "{what}: conflicts"
    );
    assert_eq!(
        left.report.inactive, right.report.inactive,
        "{what}: inactive"
    );
    assert_eq!(
        left.report.opaque_kinds, right.report.opaque_kinds,
        "{what}: opaque"
    );
}

#[test]
fn merge_is_commutative_associative_and_idempotent_over_200_seeded_sets() {
    let (mut conflicts, mut inactive, mut equivocations, mut dropped) = (0, 0, 0, 0);
    for seed in 0..200u64 {
        let (all, variants) = generate(seed);
        let mut rng = Rng(seed ^ 0x5eed);
        let a = subset(&mut rng, &all, &variants);
        let b = subset(&mut rng, &all, &variants);
        let c = subset(&mut rng, &all, &variants);

        let ab = merge(&a, &b);
        let ba = merge(&b, &a);
        same(&ab, &ba, &format!("seed {seed} commutative"));
        assert_eq!(rejected(&ab), rejected(&ba), "seed {seed}: rejected");

        let bc = merge(&b, &c);
        let left = merge(&ab.ops, &c);
        let right = merge(&a, &bc.ops);
        same(&left, &right, &format!("seed {seed} associative"));
        let flat = journal::merge_all(&[&a, &b, &c], KNOWN, NEVER).unwrap();
        same(&left, &flat, &format!("seed {seed} flat"));

        same(
            &merge(&a, &a),
            &load(&a),
            &format!("seed {seed} idempotent"),
        );
        same(
            &merge(&ab.ops, &ab.ops),
            &ab,
            &format!("seed {seed} idempotent ab"),
        );
        same(&merge(&ab.ops, &a), &ab, &format!("seed {seed} absorption"));

        // The generator only writes parents its replica held, so in the full
        // set an op dangles only below a dropped (invalid) op; subsets
        // usually hold real dangling ops.
        let full = load(&all);
        let dropped_ids: BTreeSet<OpId> = full.report.rejected.iter().map(|r| r.id).collect();
        for entry in &full.report.inactive {
            let held = full.ops.iter().find(|op| op.id == entry.id).unwrap();
            match entry.reason {
                Reason::DanglingParent => assert!(
                    held.parents.iter().any(|p| dropped_ids.contains(p)),
                    "seed {seed}: {entry:?}"
                ),
                Reason::InactiveParent => {}
                other => panic!("seed {seed}: {other:?}"),
            }
        }
        conflicts += left.report.conflicts.len();
        inactive += ab.report.inactive.len();
        equivocations += ab
            .report
            .rejected
            .iter()
            .filter(|r| r.reason == Reason::Equivocation)
            .count();
        dropped += ab
            .report
            .rejected
            .iter()
            .filter(|r| r.reason == Reason::InvalidName)
            .count();
    }
    // The seeds exercise every path the algebra has to survive.
    assert!(conflicts > 50, "conflicts {conflicts}");
    assert!(inactive > 50, "inactive {inactive}");
    assert!(equivocations > 5, "equivocations {equivocations}");
    assert!(dropped > 5, "dropped {dropped}");
}

// ------------------------------------------------------------- conflicts

#[test]
fn concurrent_renames_conflict_and_disjoint_edits_merge() {
    let a = fixture("a.json");
    let b = fixture("b.json");
    let ab = merge(&a, &b);
    let ba = merge(&b, &a);
    assert_eq!(bytes(&ab), bytes(&ba));
    assert_eq!(
        String::from_utf8(bytes(&ab)).unwrap(),
        fixture_text("merged.expected.json")
    );
    // Fixtures are canonical: loading and writing them changes nothing.
    assert_eq!(
        String::from_utf8(bytes(&load(&a))).unwrap(),
        fixture_text("a.json")
    );
    assert_eq!(bytes(&merge(&a, &a)), bytes(&load(&a)));
    assert_eq!(ab.report.added, 3);
    assert_eq!(ab.report.duplicate, 4);

    // RVA 0x1008: both values with both authors, the larger (lamport, id) shown.
    assert_eq!(ab.report.conflicts.len(), 1);
    let conflict = ab.conflict(&name_key(0x1008)).unwrap();
    let heads: Vec<(ActorId, Option<Value>)> = conflict
        .heads
        .iter()
        .map(|head| (head.actor, head.value.clone()))
        .collect();
    assert_eq!(
        heads,
        vec![(A, name("ReviewedAlpha")), (B, name("check_count"))]
    );
    assert_eq!(conflict.winner, id(B, 2));
    assert_eq!(ab.view.conflicted, vec![name_key(0x1008)]);

    // Equal concurrent names at 0x2000 are not a conflict.
    assert!(ab.conflict(&name_key(0x2000)).is_none());
    assert_eq!(
        ab.view.function_names,
        vec![
            FunctionName {
                rva: 0x1008,
                name: "check_count".into()
            },
            FunctionName {
                rva: 0x2000,
                name: "parse_header".into()
            },
        ]
    );
    // Disjoint comments both survive.
    assert_eq!(
        ab.view.function_comments,
        vec![
            FunctionComment {
                rva: 0x1008,
                text: "Checks the header.".into()
            },
            FunctionComment {
                rva: 0x3000,
                text: "Loop over entries.".into()
            },
        ]
    );
    let actors: Vec<(ActorId, &str)> = ab
        .view
        .actors
        .iter()
        .map(|actor| (actor.id, actor.display_name.as_str()))
        .collect();
    assert_eq!(actors, vec![(A, "analyst-a"), (B, "analyst-b")]);

    // The base alone has nothing to resolve.
    assert!(load(&fixture("base.json")).report.conflicts.is_empty());
}

#[test]
fn the_view_writes_a_valid_schema_1_project() {
    let mut merged = merge(&fixture("a.json"), &fixture("b.json")).ops;
    merged.push(op(
        A,
        7,
        7,
        &[],
        AnnotationKey::Bookmark {
            bookmark: Bookmark::Hex { file_offset: 0x40 },
        },
        Some(Value::Bookmark),
    ));
    merged.push(op(
        A,
        8,
        8,
        &[],
        AnnotationKey::FunctionSignature { rva: 0x2000 },
        Some(Value::Signature {
            return_type: "int32_t".into(),
            parameters: vec![aletheia_core::project::SignatureParameter {
                name: "count".into(),
                ty: "uint32_t".into(),
            }],
        }),
    ));
    let view = load(&merged).view;
    let mut project = Project::new(r"Z:\samples\journal.exe".into(), "ab".repeat(32));
    view.write_v1(&mut project);
    project.validate().unwrap();
    let saved = serde_json::to_vec(&project).unwrap();
    let reopened = Project::from_bytes(&saved).unwrap();
    assert_eq!(reopened.function_names, view.function_names);
    assert_eq!(reopened.function_comments, view.function_comments);
    assert_eq!(reopened.function_signatures, view.function_signatures);
    assert_eq!(
        reopened.bookmarks,
        vec![Bookmark::Hex { file_offset: 0x40 }]
    );
    assert_eq!(reopened.function_signatures[0].rva, 0x2000);
}

#[test]
fn delete_versus_edit_is_a_conflict() {
    let base = op(A, 1, 1, &[], name_key(0x1000), name("alpha"));
    let edit = op(B, 1, 2, &[id(A, 1)], name_key(0x1000), name("beta"));
    let delete = op(A, 2, 3, &[id(A, 1)], name_key(0x1000), None);
    let merged = merge(&[base.clone(), edit], &[base.clone(), delete]);
    let conflict = merged.conflict(&name_key(0x1000)).unwrap();
    assert_eq!(conflict.winner, id(A, 2));
    let values: Vec<Option<Value>> = conflict.heads.iter().map(|h| h.value.clone()).collect();
    assert_eq!(values, vec![name("beta"), None]);
    // The winning deletion hides the name but the key stays flagged.
    assert!(merged.view.function_names.is_empty());
    assert_eq!(merged.view.conflicted, vec![name_key(0x1000)]);

    // An unopposed deletion is not a conflict.
    let alone = load(&[base, op(A, 2, 3, &[id(A, 1)], name_key(0x1000), None)]);
    assert!(alone.report.conflicts.is_empty());
    assert!(alone.view.function_names.is_empty());
}

#[test]
fn resolving_clears_the_conflict_and_is_attributed() {
    let merged = merge(&fixture("a.json"), &fixture("b.json")).ops;
    let key = name_key(0x1008);

    // A resolve that saw only one head leaves the conflict in place.
    let mut partial = merged.clone();
    partial.push(Op {
        origin: Origin::Resolve,
        ..op(C, 1, 7, &[id(A, 4)], key.clone(), name("partial"))
    });
    let partial = load(&partial);
    let heads: Vec<OpId> = partial
        .conflict(&key)
        .unwrap()
        .heads
        .iter()
        .map(|h| h.id)
        .collect();
    assert_eq!(heads, vec![id(B, 2), id(C, 1)]);

    let mut resolved = merged;
    resolved.push(Op {
        origin: Origin::Resolve,
        ..op(
            C,
            1,
            7,
            &[id(A, 4), id(B, 2)],
            key.clone(),
            name("check_count_alpha"),
        )
    });
    let resolved = load(&resolved);
    assert!(resolved.report.conflicts.is_empty());
    assert!(resolved.view.conflicted.is_empty());
    assert_eq!(resolved.view.function_names[0].name, "check_count_alpha");

    let history = resolved.history(&key);
    let entries: Vec<(OpId, bool)> = history.iter().map(|e| (e.op.id, e.head)).collect();
    assert_eq!(
        entries,
        vec![
            (id(A, 2), false),
            (id(A, 4), false),
            (id(B, 2), false),
            (id(C, 1), true)
        ]
    );
    let last = history.last().unwrap().op;
    assert_eq!(last.id.actor, C);
    assert_eq!(last.origin, Origin::Resolve);
    assert!(resolved.history(&name_key(0x9999)).is_empty());
}

#[test]
fn actor_renames_merge_like_any_key_and_only_the_actor_may_write_them() {
    let key = AnnotationKey::Actor { id: A };
    let display = |text: &str| {
        Some(Value::Actor {
            display_name: text.into(),
        })
    };
    let first = op(A, 1, 1, &[], key.clone(), display("analyst-a"));
    let renamed = op(A, 2, 2, &[id(A, 1)], key.clone(), display("Analyst A"));
    let merged = load(&[first.clone(), renamed.clone()]);
    assert_eq!(merged.view.actors[0].display_name, "Analyst A");
    assert!(merged.report.conflicts.is_empty());

    // The same actor renamed on two machines without syncing.
    let elsewhere = op(A, 3, 2, &[id(A, 1)], key.clone(), display("A. Analyst"));
    let both = merge(&[first.clone(), renamed], &[first.clone(), elsewhere]);
    assert_eq!(both.report.conflicts.len(), 1);
    assert_eq!(both.report.conflicts[0].key, key);

    let forged = op(B, 1, 2, &[id(A, 1)], key, display("not me"));
    let merged = load(&[first, forged]);
    assert_eq!(rejected(&merged), vec![(id(B, 1), Reason::ForeignActorKey)]);
    assert_eq!(merged.view.actors[0].display_name, "analyst-a");
}

// ------------------------------------------------- structural rejections

#[test]
fn lamport_order_violations_stay_inactive_with_their_descendants() {
    let root = op(A, 1, 5, &[], name_key(0x1000), name("alpha"));
    let backwards = op(B, 1, 5, &[id(A, 1)], name_key(0x1000), name("beta"));
    let child = op(B, 2, 6, &[id(B, 1)], name_key(0x1000), name("gamma"));
    let merged = load(&[root, backwards, child]);
    assert_eq!(
        inactive(&merged),
        vec![
            (id(B, 1), Reason::LamportOrder),
            (id(B, 2), Reason::InactiveParent)
        ]
    );
    assert_eq!(merged.ops.len(), 3);
    assert_eq!(merged.view.function_names[0].name, "alpha");
    assert!(merged.report.conflicts.is_empty());
}

#[test]
fn dangling_parents_wait_for_the_parent() {
    let parent = op(A, 1, 1, &[], name_key(0x1000), name("alpha"));
    let child = op(B, 1, 2, &[id(A, 1)], name_key(0x1000), name("beta"));
    let waiting = load(std::slice::from_ref(&child));
    assert_eq!(inactive(&waiting), vec![(id(B, 1), Reason::DanglingParent)]);
    assert!(waiting.view.function_names.is_empty());
    assert_eq!(waiting.ops, vec![child.clone()]);

    let arrived = merge(&waiting.ops, &[parent]);
    assert!(arrived.report.inactive.is_empty());
    assert_eq!(arrived.view.function_names[0].name, "beta");

    let cross_key = op(B, 2, 2, &[id(A, 1)], name_key(0x2000), name("gamma"));
    let merged = load(&[op(A, 1, 1, &[], name_key(0x1000), name("alpha")), cross_key]);
    assert_eq!(
        inactive(&merged),
        vec![(id(B, 2), Reason::ParentKeyMismatch)]
    );
}

#[test]
fn equivocation_keeps_one_version_regardless_of_order() {
    let one = op(A, 1, 1, &[], name_key(0x1000), name("alpha"));
    let two = op(A, 1, 1, &[], name_key(0x1000), name("beta"));
    let ab = merge(std::slice::from_ref(&one), std::slice::from_ref(&two));
    let ba = merge(std::slice::from_ref(&two), std::slice::from_ref(&one));
    assert_eq!(bytes(&ab), bytes(&ba));
    assert_eq!(ab.ops.len(), 1);
    assert_eq!(rejected(&ab), vec![(id(A, 1), Reason::Equivocation)]);
    assert_eq!(rejected(&ba), vec![(id(A, 1), Reason::Equivocation)]);
    // `{"name":"alpha"}` sorts before `{"name":"beta"}`.
    assert_eq!(ab.ops[0], one);
    // Identical copies are duplicates, not equivocation.
    let dup = merge(std::slice::from_ref(&one), std::slice::from_ref(&one));
    assert!(dup.report.rejected.is_empty());
    assert_eq!(dup.report.duplicate, 1);
}

#[test]
fn oversize_and_malformed_ops_are_dropped_with_typed_reasons() {
    let key = name_key(0x1000);
    let nine: Vec<OpId> = (1..=9).map(|seq| id(B, seq)).collect();
    let cases = vec![
        (
            op(A, 1, 1, &[], key.clone(), name("bad name")),
            Reason::InvalidName,
        ),
        (
            op(A, 2, 1, &[], key.clone(), name("1st")),
            Reason::InvalidName,
        ),
        (
            op(A, 3, 1, &[], key.clone(), name(&"n".repeat(129))),
            Reason::InvalidName,
        ),
        (
            op(
                A,
                4,
                1,
                &[],
                AnnotationKey::FunctionComment { rva: 1 },
                comment(&"c".repeat(1025)),
            ),
            Reason::InvalidComment,
        ),
        (
            op(A, 5, 20, &nine, key.clone(), name("ok")),
            Reason::TooManyParents,
        ),
        (
            op(A, 6, 1, &[], key.clone(), comment("text")),
            Reason::ValueKindMismatch,
        ),
        (
            op(A, 7, 0, &[], key.clone(), name("ok")),
            Reason::LamportOutOfRange,
        ),
        (
            op(A, 8, 1 << 53, &[], key.clone(), name("ok")),
            Reason::LamportOutOfRange,
        ),
        (
            op(A, 9, 5, &[id(B, 2), id(B, 1)], key.clone(), name("ok")),
            Reason::UnsortedParents,
        ),
        (
            op(A, 10, 5, &[id(B, 1), id(B, 1)], key.clone(), name("ok")),
            Reason::DuplicateParent,
        ),
        (
            op(A, 11, 5, &[id(A, 11)], key.clone(), name("ok")),
            Reason::SelfParent,
        ),
        (
            op(
                A,
                12,
                1,
                &[],
                AnnotationKey::Bookmark {
                    bookmark: Bookmark::Code {
                        entry_rva: 0x1000,
                        instruction_rva: Some(0x1000),
                    },
                },
                Some(Value::Bookmark),
            ),
            Reason::InvalidBookmark,
        ),
        (
            op(
                A,
                13,
                1,
                &[],
                AnnotationKey::SampleLabel {
                    label: LabelKind::Family,
                },
                Some(Value::Labels {
                    names: vec!["b".into(), "a".into()],
                }),
            ),
            Reason::InvalidLabel,
        ),
        (
            op(
                A,
                14,
                1,
                &[],
                AnnotationKey::Ext {
                    ext: "Bad-Kind".into(),
                    target: Target::Rva { rva: 1 },
                },
                Some(Value::Ext(serde_json::json!(1))),
            ),
            Reason::InvalidKind,
        ),
        (
            Op {
                wall_time: Some("yesterday".into()),
                ..op(A, 15, 1, &[], key.clone(), name("ok"))
            },
            Reason::InvalidWallTime,
        ),
        (
            Op {
                origin: Origin::Import {
                    tool: "ghidra".into(),
                    report_sha256: "XYZ".into(),
                },
                ..op(A, 16, 1, &[], key.clone(), name("ok"))
            },
            Reason::InvalidOrigin,
        ),
    ];
    let (ops, expected): (Vec<Op>, Vec<(OpId, Reason)>) = cases
        .into_iter()
        .map(|(case, reason)| {
            let id = case.id;
            (case, (id, reason))
        })
        .unzip();
    let merged = load(&ops);
    assert_eq!(rejected(&merged), expected);
    assert!(merged.ops.is_empty());

    // The boundaries themselves are accepted.
    let fine = load(&[
        op(A, 1, 1, &[], key.clone(), name(&"n".repeat(128))),
        op(
            A,
            2,
            1,
            &[],
            AnnotationKey::FunctionComment { rva: 1 },
            comment(&"c".repeat(1024)),
        ),
        op(A, 3, (1 << 53) - 1, &[], name_key(2), name("ok")),
        Op {
            wall_time: Some("2026-11-27T10:00:00.5+01:00".into()),
            ..op(A, 4, 1, &[], name_key(3), name("ok"))
        },
    ]);
    assert!(fine.report.rejected.is_empty());
    assert_eq!(fine.ops.len(), 4);
    // The largest Lamport value is structurally valid and stored, but with no
    // parent it is a jump and stays inactive.
    assert_eq!(inactive(&fine), vec![(id(A, 3), Reason::LamportJump)]);
}

// ------------------------------------------------------------ kind caps

fn stub_validate(_: &Target, value: &serde_json::Value) -> Result<(), &'static str> {
    if value.is_string() {
        Ok(())
    } else {
        Err("expected a string")
    }
}

static STUB: &[KindSpec] = &[KindSpec {
    kind: "test.stub",
    owner: "T11",
    value_cap: 64 * 1024,
    total_cap: 2 * 64 * 1024,
    view_cap: 3,
    family: None,
    validate: stub_validate,
}];

fn ext(kind: &str, rva: u32, seq: u32, value: serde_json::Value) -> Op {
    op(
        A,
        seq,
        1,
        &[],
        AnnotationKey::Ext {
            ext: kind.into(),
            target: Target::Rva { rva },
        },
        Some(Value::Ext(value)),
    )
}

/// A JSON string whose canonical form is exactly `len` bytes.
fn string_of(len: usize) -> serde_json::Value {
    serde_json::Value::String("x".repeat(len - 2))
}

#[test]
fn a_known_kind_enforces_its_value_total_and_view_caps() {
    let at_cap = ext("test.stub", 1, 1, string_of(64 * 1024));
    let over = ext("test.stub", 2, 2, string_of(64 * 1024 + 1));
    let not_string = ext("test.stub", 3, 3, serde_json::json!({"a": 1}));
    let merged = journal::load(&[at_cap.clone(), over, not_string], STUB, NEVER).unwrap();
    assert_eq!(
        rejected(&merged),
        vec![
            (id(A, 2), Reason::ValueTooLarge),
            (id(A, 3), Reason::InvalidValue("expected a string")),
        ]
    );
    assert_eq!(merged.view.ext.len(), 1);
    assert!(merged.view.ext[0].known);
    assert!(merged.report.opaque_kinds.is_empty());

    // Without the table entry the same kind is opaque.
    let opaque = load(std::slice::from_ref(&at_cap));
    assert!(!opaque.view.ext[0].known);

    let second = ext("test.stub", 4, 4, string_of(64 * 1024));
    assert!(journal::load(&[at_cap.clone(), second.clone()], STUB, NEVER).is_ok());
    let third = ext("test.stub", 5, 5, string_of(3));
    match journal::load(&[at_cap, second, third], STUB, NEVER) {
        Err(Error::KindTotal { kind, bytes, cap }) => {
            assert_eq!(
                (kind.as_str(), bytes, cap),
                ("test.stub", 128 * 1024 + 3, 128 * 1024)
            );
        }
        other => panic!("{other:?}"),
    }

    let small: Vec<Op> = (1..=4)
        .map(|n| ext("test.stub", n, n, string_of(3)))
        .collect();
    assert!(journal::load(&small[..3], STUB, NEVER).is_ok());
    match journal::load(&small, STUB, NEVER) {
        Err(Error::ViewCap { kind, count, cap }) => {
            assert_eq!((kind.as_str(), count, cap), ("test.stub", 4, 3));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn unknown_kinds_round_trip_opaque_under_their_caps() {
    let mut big = serde_json::Map::new();
    big.insert("zeta".into(), serde_json::json!("x".repeat(2000)));
    big.insert(
        "alpha".into(),
        serde_json::json!([1, {"b": true, "a": null}]),
    );
    let small = ext("future.kind", 1, 1, serde_json::Value::Object(big));
    let too_big = ext("future.kind", 2, 2, string_of(65 * 1024));
    let merged = load(&[small.clone(), too_big]);
    assert_eq!(rejected(&merged), vec![(id(A, 2), Reason::OpaqueTooLarge)]);
    assert_eq!(merged.report.opaque_kinds.len(), 1);
    assert_eq!(merged.report.opaque_kinds[0].kind, "future.kind");
    assert_eq!(merged.report.opaque_kinds[0].ops, 1);

    let saved = bytes(&merged);
    let text = String::from_utf8(saved.clone()).unwrap();
    assert!(text.contains(r#""value":{"alpha":[1,{"a":null,"b":true}],"zeta":"xxx"#));
    let reopened = journal::parse_journal(&saved).unwrap();
    assert_eq!(reopened, vec![small]);
    assert_eq!(bytes(&load(&reopened)), saved);

    // 17 opaque values of 63 KiB exceed the 1 MiB opaque total.
    let many: Vec<Op> = (1..=17)
        .map(|n| ext("future.kind", n, n, string_of(63 * 1024)))
        .collect();
    assert!(load(&many[..16]).report.rejected.is_empty());
    match journal::load(&many, KNOWN, NEVER) {
        Err(Error::KindTotal { kind, cap, .. }) => {
            assert_eq!((kind.as_str(), cap), ("opaque", kinds::OPAQUE_TOTAL_CAP));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn built_in_view_caps_are_typed_errors() {
    let names: Vec<Op> = (0..=4096u32)
        .map(|n| op(A, n + 1, 1, &[], name_key(n), name("f")))
        .collect();
    assert!(journal::load(&names[..4096], KNOWN, NEVER).is_ok());
    match journal::load(&names, KNOWN, NEVER) {
        Err(Error::ViewCap { kind, count, cap }) => {
            assert_eq!((kind.as_str(), count, cap), ("function_name", 4097, 4096));
        }
        other => panic!("{other:?}"),
    }
    let flag = std::cell::Cell::new(0);
    let check = || {
        flag.set(flag.get() + 1);
        true
    };
    assert!(matches!(
        journal::load(&names, KNOWN, Cancellation::new(&check)),
        Err(Error::Cancelled(_))
    ));
    assert_eq!(flag.get(), 1);
}

// ------------------------------------------------------ canonical form

#[test]
fn parsing_is_strict_and_writing_is_canonical() {
    let actor = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let line = |body: &str| format!(r#"[{{"id":"{actor}:1","lamport":1,{body}}}]"#);
    let null_value = line(
        r#""parents":[],"key":{"kind":"function_name","rva":16},"value":null,"origin":{"kind":"manual"}"#,
    );
    let no_value = line(r#""key":{"kind":"function_name","rva":16},"origin":{"kind":"manual"}"#);
    let a = journal::parse_journal(null_value.as_bytes()).unwrap();
    let b = journal::parse_journal(no_value.as_bytes()).unwrap();
    assert_eq!(a, b);
    assert_eq!(a[0].value, None);
    assert_eq!(
        String::from_utf8(journal::op_bytes(&a[0]).unwrap()).unwrap(),
        format!(
            r#"{{"id":"{actor}:1","lamport":1,"parents":[],"key":{{"kind":"function_name","rva":16}},"origin":{{"kind":"manual"}}}}"#
        )
    );

    for hostile in [
        line(r#""key":{"kind":"function_name","rva":16},"origin":{"kind":"manual"},"extra":1"#),
        line(r#""key":{"kind":"function_name","rva":16,"x":1},"origin":{"kind":"manual"}"#),
        line(
            r#""key":{"kind":"function_name","rva":16},"value":{"text":"t"},"origin":{"kind":"manual"}"#,
        ),
        line(
            r#""key":{"kind":"function_name","rva":16},"value":{"name":"n","x":1},"origin":{"kind":"manual"}"#,
        ),
        line(
            r#""key":{"kind":"bookmark","bookmark":{"kind":"hex","file_offset":1}},"value":{"x":1},"origin":{"kind":"manual"}"#,
        ),
        line(r#""key":{"kind":"secret","rva":16},"origin":{"kind":"manual"}"#),
        line(r#""key":{"kind":"function_name","rva":-1},"origin":{"kind":"manual"}"#),
        line(r#""key":{"kind":"function_name","rva":16},"origin":{"kind":"later"}"#),
        format!(
            r#"[{{"id":"{actor}:01","lamport":1,"key":{{"kind":"function_name","rva":16}},"origin":{{"kind":"manual"}}}}]"#
        ),
        format!(
            r#"[{{"id":"{actor}:1","lamport":-1,"key":{{"kind":"function_name","rva":16}},"origin":{{"kind":"manual"}}}}]"#
        ),
        "{}".to_string(),
        format!("{no_value} trailing"),
    ] {
        assert!(
            matches!(
                journal::parse_journal(hostile.as_bytes()),
                Err(Error::Json(_))
            ),
            "{hostile}"
        );
    }

    let mut huge = vec![b' '; journal::MAX_JOURNAL_BYTES + 1];
    huge[0] = b'[';
    assert!(matches!(
        journal::parse_journal(&huge),
        Err(Error::TooLarge)
    ));
    assert_eq!(journal::journal_bytes(&[]).unwrap(), b"[]\n");
}

#[test]
fn op_count_is_capped_while_parsing() {
    let actor = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut text = String::from("[");
    for seq in 0..=MAX_OPS {
        if seq > 0 {
            text.push(',');
        }
        text.push_str(&format!(
            r#"{{"id":"{actor}:{seq}","lamport":1,"key":{{"kind":"function_name","rva":1}},"origin":{{"kind":"manual"}}}}"#
        ));
    }
    text.push(']');
    assert!(text.len() < journal::MAX_JOURNAL_BYTES);
    assert!(matches!(
        journal::parse_journal(text.as_bytes()),
        Err(Error::TooManyOps(_))
    ));
}

// ------------------------------------------------------- bound sample (M1)

const TEXT_FLAGS: u32 = 0x6000_0020;
const DATA_FLAGS: u32 = 0xC000_0040;

struct Section {
    name: &'static [u8],
    vaddr: u32,
    vsize: u32,
    raw_size: u32,
    raw_ptr: u32,
    flags: u32,
}

/// An x64 PE with the given section table, `file_len` bytes long. Code bytes
/// are `int3`, data bytes zero.
fn pe_image(sections: &[Section], file_len: usize) -> Vec<u8> {
    let mut raw = vec![0xCC; file_len.max(0x400)];
    raw[..0x400].fill(0);
    raw[..2].copy_from_slice(b"MZ");
    raw[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    raw[0x80..0x84].copy_from_slice(b"PE\0\0");
    raw[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    raw[0x86..0x88].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    raw[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    raw[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes());
    let opt = 0x98;
    raw[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    raw[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    raw[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    raw[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    raw[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    let image_end = sections
        .iter()
        .map(|s| (s.vaddr + s.vsize.max(s.raw_size)).next_multiple_of(0x1000))
        .max()
        .unwrap_or(0x1000);
    raw[opt + 56..opt + 60].copy_from_slice(&image_end.to_le_bytes());
    raw[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    raw[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    for (index, section) in sections.iter().enumerate() {
        let header = opt + 240 + 40 * index;
        raw[header..header + section.name.len()].copy_from_slice(section.name);
        raw[header + 8..header + 12].copy_from_slice(&section.vsize.to_le_bytes());
        raw[header + 12..header + 16].copy_from_slice(&section.vaddr.to_le_bytes());
        raw[header + 16..header + 20].copy_from_slice(&section.raw_size.to_le_bytes());
        raw[header + 20..header + 24].copy_from_slice(&section.raw_ptr.to_le_bytes());
        raw[header + 36..header + 40].copy_from_slice(&section.flags.to_le_bytes());
        if section.flags & 0x20 == 0 {
            let start = (section.raw_ptr as usize).min(raw.len());
            let end = (section.raw_ptr as usize + section.raw_size as usize).min(raw.len());
            raw[start..end].fill(0);
        }
    }
    raw.truncate(file_len);
    raw
}

fn text(vaddr: u32, size: u32, raw_ptr: u32) -> Section {
    Section {
        name: b".text",
        vaddr,
        vsize: size,
        raw_size: size,
        raw_ptr,
        flags: TEXT_FLAGS,
    }
}

fn data(vaddr: u32, vsize: u32, raw_size: u32, raw_ptr: u32) -> Section {
    Section {
        name: b".data",
        vaddr,
        vsize,
        raw_size,
        raw_ptr,
        flags: DATA_FLAGS,
    }
}

/// The M1 sample: file-backed `.text` at RVA 0x1000..0x4000 (holding every
/// fixture RVA: 0x1008, 0x2000, 0x3000) and `.data` at 0x4000..0x5000 with
/// only 0x200 raw bytes, so 0x4200..0x5000 is its virtual tail.
fn synthetic_pe() -> Vec<u8> {
    pe_image(
        &[
            text(0x1000, 0x3000, 0x400),
            data(0x4000, 0x1000, 0x200, 0x3400),
        ],
        0x3600,
    )
}

fn synthetic_ranges() -> journal::SampleRanges {
    journal::SampleRanges::from_snapshot(&AnalysisSnapshot::from_bytes(synthetic_pe()))
}

#[test]
fn sample_ranges_answer_exactly_what_the_snapshot_code_check_answers() {
    let variants: Vec<(&str, Vec<u8>, Option<usize>)> = vec![
        ("normal", synthetic_pe(), Some(2)),
        // The `.text` raw data runs past the end of the file. The parser may drop
        // such a section; either way no RVA is code.
        (
            "truncated",
            pe_image(
                &[
                    text(0x1000, 0x3000, 0x400),
                    data(0x4000, 0x1000, 0x200, 0x3400),
                ],
                0x3300,
            ),
            None,
        ),
        // `.data` comes first in the table and spans the tail of `.text`, so
        // it answers for 0x3000..0x4000.
        (
            "overlap",
            pe_image(
                &[
                    data(0x3000, 0x1000, 0x200, 0x3400),
                    text(0x1000, 0x3000, 0x400),
                ],
                0x3600,
            ),
            Some(2),
        ),
        // A raw size larger than the virtual size still counts as file-backed.
        (
            "raw past vsize",
            pe_image(
                &[Section {
                    vsize: 0x100,
                    ..text(0x1000, 0x400, 0x400)
                }],
                0x800,
            ),
            Some(1),
        ),
    ];
    let mut overlap_code = None;
    for (name, bytes, sections) in variants {
        let snapshot = AnalysisSnapshot::from_bytes(bytes);
        if let Some(sections) = sections {
            assert_eq!(snapshot.pe.sections.len(), sections, "{name}");
        }
        let ranges = journal::SampleRanges::from_snapshot(&snapshot);
        let mut code = 0;
        for rva in 0..0x6000u32 {
            assert_eq!(
                ranges.is_code(rva),
                snapshot.has_file_backed_code_at(rva),
                "{name}: rva {rva:#x}"
            );
            code += usize::from(ranges.is_code(rva));
        }
        match name {
            "normal" => {
                assert_eq!(code, 0x3000);
                assert_eq!(ranges.file_len(), 0x3600);
                assert!(ranges.in_image(0x4fff) && !ranges.in_image(0x5000));
            }
            "truncated" => assert_eq!(code, 0),
            "overlap" => overlap_code = Some(code),
            "raw past vsize" => assert_eq!(code, 0x400),
            _ => unreachable!(),
        }
    }
    // If the parser keeps both overlapping sections, `.data` must win.
    assert_eq!(overlap_code, Some(0x2000));
}

fn opaque_on(target: Target, seq: u32) -> Op {
    op(
        A,
        seq,
        1,
        &[],
        AnnotationKey::Ext {
            ext: "future.note".into(),
            target,
        },
        Some(Value::Ext(serde_json::json!("note"))),
    )
}

fn stub_on(target: Target, seq: u32) -> Op {
    op(
        A,
        seq,
        1,
        &[],
        AnnotationKey::Ext {
            ext: "test.stub".into(),
            target,
        },
        Some(Value::Ext(serde_json::json!("stub"))),
    )
}

#[test]
fn ops_outside_file_backed_code_are_rejected_with_typed_reasons() {
    let ranges = synthetic_ranges();
    let a = fixture("a.json");
    let b = fixture("b.json");

    // Every fixture RVA is file-backed code, so binding changes nothing.
    let bound = journal::merge_all_bound(&[&a, &b], KNOWN, &ranges, NEVER).unwrap();
    assert!(bound.report.rejected.is_empty());
    assert_eq!(
        String::from_utf8(bytes(&bound)).unwrap(),
        fixture_text("merged.expected.json")
    );

    let code_bookmark = |entry_rva, instruction_rva| AnnotationKey::Bookmark {
        bookmark: Bookmark::Code {
            entry_rva,
            instruction_rva,
        },
    };
    let hex = |file_offset| AnnotationKey::Bookmark {
        bookmark: Bookmark::Hex { file_offset },
    };
    let cases = vec![
        // In `.data`: inside the image, but not code.
        (
            op(C, 1, 1, &[], name_key(0x4010), name("data_item")),
            Some(Reason::NotCode),
        ),
        // Outside every section.
        (
            op(
                C,
                2,
                1,
                &[],
                AnnotationKey::FunctionComment { rva: 0x9000 },
                comment("x"),
            ),
            Some(Reason::NotCode),
        ),
        (
            op(C, 3, 1, &[], name_key(0), name("zero")),
            Some(Reason::NotCode),
        ),
        (op(C, 4, 1, &[], name_key(0x3fff), name("last_byte")), None),
        (
            op(
                C,
                5,
                1,
                &[],
                code_bookmark(0x1008, Some(0x4004)),
                Some(Value::Bookmark),
            ),
            Some(Reason::NotCode),
        ),
        (
            op(
                C,
                6,
                1,
                &[],
                code_bookmark(0x1008, Some(0x1010)),
                Some(Value::Bookmark),
            ),
            None,
        ),
        (
            op(C, 7, 1, &[], hex(0x3600), Some(Value::Bookmark)),
            Some(Reason::OutsideFile),
        ),
        (op(C, 8, 1, &[], hex(0x35ff), Some(Value::Bookmark)), None),
        (
            op(
                C,
                9,
                1,
                &[],
                AnnotationKey::FunctionSignature { rva: 0x4300 },
                None,
            ),
            Some(Reason::NotCode),
        ),
        // A code bookmark's entry must be code too, with or without a
        // (code) instruction.
        (
            op(
                C,
                10,
                1,
                &[],
                code_bookmark(0x4010, None),
                Some(Value::Bookmark),
            ),
            Some(Reason::NotCode),
        ),
        (
            op(
                C,
                11,
                1,
                &[],
                code_bookmark(0x4010, Some(0x1010)),
                Some(Value::Bookmark),
            ),
            Some(Reason::NotCode),
        ),
        (
            op(
                C,
                12,
                1,
                &[],
                code_bookmark(0x1000, None),
                Some(Value::Bookmark),
            ),
            None,
        ),
    ];
    let mut ops: Vec<Op> = cases.iter().map(|(op, _)| op.clone()).collect();
    let expected: Vec<(OpId, Reason)> = cases
        .iter()
        .filter_map(|(op, reason)| reason.map(|reason| (op.id, reason)))
        .collect();

    // Extension targets. Function, instruction, and operand RVAs must be
    // code for every kind; `rva` targets and global anchors must be inside a
    // section for a known kind and are not checked for an opaque one.
    let function = |rva| Target::Function { rva, anchor: None };
    let global = |rva| Target::Function {
        rva: 0x1000,
        anchor: Some(aletheia_core::decompile::ast::VarAnchor::Global { rva }),
    };
    let instruction = |function_rva, rva| Target::Instruction {
        function_rva,
        rva,
        role: aletheia_core::decompile::ast::Role::Reads,
    };
    let ext_cases = vec![
        (
            opaque_on(instruction(0x1000, 0x4000), 20),
            Some(Reason::NotCode),
        ),
        (
            opaque_on(instruction(0x4000, 0x1000), 21),
            Some(Reason::NotCode),
        ),
        (
            opaque_on(
                Target::Operand {
                    function_rva: 0x1000,
                    rva: 0x1004,
                    operand: 1,
                },
                22,
            ),
            None,
        ),
        (opaque_on(function(0x9000), 23), Some(Reason::NotCode)),
        (opaque_on(Target::Rva { rva: 0x9000 }, 24), None),
        (
            opaque_on(Target::FileOffset { offset: 0x3600 }, 25),
            Some(Reason::OutsideFile),
        ),
        (
            stub_on(Target::Rva { rva: 0x9000 }, 26),
            Some(Reason::OutsideImage),
        ),
        // `.data`'s virtual tail is inside the image.
        (stub_on(Target::Rva { rva: 0x4800 }, 27), None),
        (stub_on(global(0x9000), 28), Some(Reason::OutsideImage)),
        (stub_on(global(0x4800), 29), None),
        (
            stub_on(Target::FileOffset { offset: 0x4000 }, 30),
            Some(Reason::OutsideFile),
        ),
        (
            stub_on(
                Target::Name {
                    name: "struct a".into(),
                },
                31,
            ),
            None,
        ),
    ];
    let mut ext_ops: Vec<Op> = ext_cases.iter().map(|(op, _)| op.clone()).collect();
    let mut ext_expected: Vec<(OpId, Reason)> = ext_cases
        .iter()
        .filter_map(|(op, reason)| reason.map(|reason| (op.id, reason)))
        .collect();

    let checked = journal::load_bound(&ops, KNOWN, &ranges, NEVER).unwrap();
    assert_eq!(rejected(&checked), expected);
    assert_eq!(checked.ops.len(), cases.len() - expected.len());
    let codes: BTreeSet<&str> = checked
        .report
        .rejected
        .iter()
        .map(|r| r.reason.code())
        .collect();
    assert_eq!(codes, BTreeSet::from(["not_code", "outside_file"]));
    // Unbound, the same ops are structurally fine.
    assert!(load(&ops).report.rejected.is_empty());

    // The stub kind with room in its view for every case.
    let roomy = KindSpec {
        view_cap: 64,
        ..STUB[0]
    };
    let ext_table: Vec<KindSpec> = KNOWN.iter().copied().chain([roomy]).collect();
    let ext_checked = journal::load_bound(&ext_ops, &ext_table, &ranges, NEVER).unwrap();
    ext_expected.sort();
    assert_eq!(rejected(&ext_checked), ext_expected);
    assert!(
        journal::load(&ext_ops, &ext_table, NEVER)
            .unwrap()
            .report
            .rejected
            .is_empty()
    );

    // Binding is a per-op filter, so the algebra still holds.
    ops.append(&mut ext_ops);
    let left = journal::merge_all_bound(&[&ops, &a, &b], &ext_table, &ranges, NEVER).unwrap();
    let right = journal::merge_all_bound(&[&b, &ops, &a], &ext_table, &ranges, NEVER).unwrap();
    same(&left, &right, "bound merge");
    assert_eq!(rejected(&left), rejected(&right));

    // A single new op can be checked before it is written.
    assert_eq!(
        journal::check_target(&name_key(0x4010), KNOWN, &ranges),
        Err(Reason::NotCode)
    );
    assert_eq!(
        journal::check_target(&name_key(0x1008), KNOWN, &ranges),
        Ok(())
    );
}

// --------------------------------------------------------- schema 1 (M1)

fn v1_fixture() -> Project {
    Project::from_bytes(fixture_text("v1.aletheia").as_bytes()).unwrap()
}

#[test]
fn a_schema_1_project_loads_as_legacy_ops() {
    let project = v1_fixture();
    let snapshot = AnalysisSnapshot::from_bytes(synthetic_pe());
    assert_eq!(
        project.sample_sha256,
        snapshot.sha256(NEVER).unwrap(),
        "v1.aletheia must be bound to the in-test synthetic PE"
    );
    project.bind(&snapshot, NEVER).unwrap();
    let ranges = journal::SampleRanges::from_snapshot(&snapshot);

    let merged = journal::load_legacy(
        &project.sample_sha256,
        (&project).into(),
        KNOWN,
        Some(&ranges),
        NEVER,
    )
    .unwrap();
    let actor = journal::legacy_actor(&project.sample_sha256, (&project).into()).unwrap();
    assert!(merged.report.rejected.is_empty() && merged.report.inactive.is_empty());
    assert!(merged.report.conflicts.is_empty());
    // One actor op plus 2 names, 1 comment, 1 signature, 2 bookmarks; the
    // function visit is an observation and is not journaled.
    assert_eq!(merged.ops.len(), 7);
    for op in &merged.ops {
        assert_eq!(op.origin, Origin::Legacy);
        assert_eq!(op.id.actor, actor);
        assert_eq!((op.lamport, op.parents.len()), (1, 0));
    }
    assert_eq!(merged.view.actors.len(), 1);
    assert_eq!(
        (
            merged.view.actors[0].id,
            merged.view.actors[0].display_name.as_str()
        ),
        (actor, journal::LEGACY_DISPLAY_NAME)
    );
    let mut written = Project::new(project.sample_path.clone(), project.sample_sha256.clone());
    merged.view.write_v1_checked(&mut written, false).unwrap();
    assert_eq!(written.function_names, project.function_names);
    assert_eq!(written.function_comments, project.function_comments);
    assert_eq!(written.function_signatures, project.function_signatures);
    assert_eq!(written.bookmarks, project.bookmarks);

    // The same annotations in any order give the same actor and bytes.
    let mut names = project.function_names.clone();
    names.reverse();
    let mut bookmarks = project.bookmarks.clone();
    bookmarks.reverse();
    let shuffled = journal::V1Annotations {
        function_names: &names,
        bookmarks: &bookmarks,
        ..(&project).into()
    };
    let again = journal::legacy_ops(&project.sample_sha256, shuffled).unwrap();
    assert_eq!(journal::journal_bytes(&again).unwrap(), bytes(&merged));

    // A different sample, or any changed annotation, is another actor.
    let other_sample = journal::legacy_actor(&"0".repeat(64), (&project).into()).unwrap();
    assert_ne!(other_sample, actor);
    let mut renamed = project.function_names.clone();
    renamed[0].name = "ReviewedAlpha".into();
    let diverged = journal::V1Annotations {
        function_names: &renamed,
        ..(&project).into()
    };
    let diverged_ops = journal::legacy_ops(&project.sample_sha256, diverged).unwrap();
    assert_ne!(diverged_ops[0].id.actor, actor);

    // Two analysts who upgrade the same file share its ops: their own edits
    // merge with no conflict.
    let rename = merged
        .next_op(A, name_key(0x2000), name("parse_header"), Origin::Manual)
        .unwrap();
    let note = merged
        .next_op(
            B,
            AnnotationKey::FunctionComment { rva: 0x2000 },
            comment("Parses."),
            Origin::Manual,
        )
        .unwrap();
    let left = journal::apply(&merged, &[rename], KNOWN, None, NEVER).unwrap();
    let right = journal::apply(&merged, &[note], KNOWN, None, NEVER).unwrap();
    let both = merge(&left.ops, &right.ops);
    assert!(both.report.conflicts.is_empty());
    assert_eq!(both.ops.len(), 9);
    assert_eq!(both.report.duplicate, 7);
    // Two diverged copies of the file are concurrent edits: 0x1008 conflicts.
    let split = merge(&merged.ops, &diverged_ops);
    assert_eq!(split.report.conflicts.len(), 1);
    assert_eq!(split.report.conflicts[0].key, name_key(0x1008));

    // Hostile schema-1 input is refused with typed errors.
    let doubled = [
        project.function_names[0].clone(),
        project.function_names[0].clone(),
    ];
    let doubled = journal::V1Annotations {
        function_names: &doubled,
        ..(&project).into()
    };
    let upper = "A".repeat(64);
    for (sha, annotations) in [
        (project.sample_sha256.as_str(), doubled),
        ("ABC", (&project).into()),
        (upper.as_str(), (&project).into()),
    ] {
        match journal::legacy_ops(sha, annotations) {
            Err(error @ Error::V1(_)) => assert_eq!(error.code(), "invalid_v1"),
            other => panic!("{other:?}"),
        }
    }
    let many: Vec<FunctionName> = (1..=4097u32)
        .map(|rva| FunctionName {
            rva,
            name: "f".into(),
        })
        .collect();
    let many = journal::V1Annotations {
        function_names: &many,
        ..(&project).into()
    };
    assert!(matches!(
        journal::legacy_ops(&project.sample_sha256, many),
        Err(Error::V1(_))
    ));
}

#[test]
fn the_legacy_actor_hashes_length_prefixed_keys_and_values() {
    use sha2::{Digest, Sha256};
    let project = v1_fixture();
    let sha = project.sample_sha256.as_str();
    let actor = journal::legacy_actor(sha, (&project).into()).unwrap();

    // The documented derivation, computed independently: the domain tag, the
    // sample hash, then each annotation's key and value bytes in key order,
    // each preceded by its length as a little-endian u64.
    let ops = journal::legacy_ops(sha, (&project).into()).unwrap();
    let mut hash = Sha256::new();
    hash.update(b"aletheia-journal-legacy-v1\n");
    hash.update(sha.as_bytes());
    for op in &ops[1..] {
        let key = journal::key_bytes(&op.key).unwrap();
        let value = serde_json::to_vec(op.value.as_ref().unwrap()).unwrap();
        for part in [&key, &value] {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        }
    }
    let digest = hash.finalize();
    let mut expected = [0u8; 16];
    expected.copy_from_slice(&digest[..16]);
    assert_eq!(actor, ActorId(expected));

    // Without the prefixes the same stream hashes to another actor.
    let mut unframed = Sha256::new();
    unframed.update(b"aletheia-journal-legacy-v1\n");
    unframed.update(sha.as_bytes());
    for op in &ops[1..] {
        unframed.update(journal::key_bytes(&op.key).unwrap());
        unframed.update(serde_json::to_vec(op.value.as_ref().unwrap()).unwrap());
    }
    assert_ne!(actor.0[..], unframed.finalize()[..16]);
}

#[test]
fn saving_as_schema_1_lists_dropped_kinds_and_refuses_without_the_flag() {
    let mut project = Project::new(r"Z:\samples\journal.exe".into(), "ab".repeat(32));

    // Only schema-1 kinds: nothing to drop, no flag needed.
    let base = load(&fixture("base.json"));
    assert!(base.view.downgrade_report().is_lossless());
    let report = base.view.write_v1_checked(&mut project, false).unwrap();
    assert!(report.is_lossless());
    assert_eq!(project.function_names, base.view.function_names);

    // a + b holds a conflict at 0x1008. Add two opaque Ext ops, a family
    // label, two concurrent tags (a conflict on a key schema 1 has no home
    // for), two concurrent renames of actor A (another non-v1 conflict), and
    // a signature and a bookmark, which schema 1 does hold.
    let ab = merge(&fixture("a.json"), &fixture("b.json"));
    let actor_heads = ab.heads_of(&AnnotationKey::Actor { id: A });
    let label = |actor, seq, label, text: &str| {
        op(
            actor,
            seq,
            7,
            &[],
            AnnotationKey::SampleLabel { label },
            Some(Value::Labels {
                names: vec![text.into()],
            }),
        )
    };
    let rename = |seq, text: &str| {
        op(
            A,
            seq,
            7,
            &actor_heads,
            AnnotationKey::Actor { id: A },
            Some(Value::Actor {
                display_name: text.into(),
            }),
        )
    };
    let mut ops = ab.ops.clone();
    ops.push(opaque_on(Target::Rva { rva: 0x1008 }, 40));
    ops.push(opaque_on(Target::Rva { rva: 0x2000 }, 41));
    ops.push(label(A, 42, LabelKind::Tag, "loader"));
    ops.push(label(B, 20, LabelKind::Tag, "packer"));
    ops.push(label(A, 43, LabelKind::Family, "examplefam"));
    ops.push(rename(44, "Analyst A"));
    ops.push(rename(45, "A. Analyst"));
    ops.push(op(
        A,
        46,
        7,
        &[],
        AnnotationKey::FunctionSignature { rva: 0x2000 },
        Some(Value::Signature {
            return_type: "int32_t".into(),
            parameters: vec![aletheia_core::project::SignatureParameter {
                name: "count".into(),
                ty: "uint32_t".into(),
            }],
        }),
    ));
    ops.push(op(
        A,
        47,
        7,
        &[],
        AnnotationKey::Bookmark {
            bookmark: Bookmark::Hex { file_offset: 0x40 },
        },
        Some(Value::Bookmark),
    ));
    let view = load(&ops).view;
    // Three keys are conflicted, but only 0x1008 is a schema-1 key.
    assert_eq!(view.conflicted.len(), 3, "{:?}", view.conflicted);
    assert!(view.conflicted.contains(&AnnotationKey::Actor { id: A }));
    assert!(view.conflicted.contains(&AnnotationKey::SampleLabel {
        label: LabelKind::Tag
    }));
    assert_eq!(view.family, vec!["examplefam".to_string()]);
    assert_eq!(view.function_signatures.len(), 1);
    assert_eq!(view.bookmarks, vec![Bookmark::Hex { file_offset: 0x40 }]);
    let expected = journal::DowngradeReport {
        dropped: vec![
            journal::Dropped {
                what: journal::DroppedKind::Ext {
                    ext: "future.note".into(),
                },
                count: 2,
            },
            journal::Dropped {
                what: journal::DroppedKind::SampleLabel {
                    label: LabelKind::Family,
                },
                count: 1,
            },
            journal::Dropped {
                what: journal::DroppedKind::SampleLabel {
                    label: LabelKind::Tag,
                },
                count: 1,
            },
            journal::Dropped {
                what: journal::DroppedKind::Conflict,
                count: 1,
            },
        ],
    };
    assert_eq!(view.downgrade_report(), expected);

    let mut refused = Project::new(r"Z:\samples\journal.exe".into(), "ab".repeat(32));
    match view.write_v1_checked(&mut refused, false) {
        Err(error @ Error::DowngradeRefused(_)) => {
            assert_eq!(error.code(), "downgrade_refused");
            assert_eq!(
                error.to_string(),
                concat!(
                    "saving as schema 1 would drop 2 future.note, 1 sample_label family, ",
                    "1 sample_label tag, 1 conflicted; confirm dropping to proceed"
                )
            );
            let Error::DowngradeRefused(report) = error else {
                unreachable!()
            };
            assert_eq!(report, expected);
        }
        other => panic!("{other:?}"),
    }
    // Refusing leaves the project untouched.
    assert_eq!(
        refused,
        Project::new(r"Z:\samples\journal.exe".into(), "ab".repeat(32))
    );

    // With the flag, all four schema-1 vectors are written in full.
    let report = view.write_v1_checked(&mut refused, true).unwrap();
    assert_eq!(report, expected);
    assert_eq!(refused.function_names, view.function_names);
    assert_eq!(refused.function_comments, view.function_comments);
    assert_eq!(refused.function_signatures, view.function_signatures);
    assert_eq!(refused.bookmarks, view.bookmarks);
    refused.validate().unwrap();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["dropped"][0],
        serde_json::json!({"what": {"kind": "ext", "ext": "future.note"}, "count": 2})
    );
    assert_eq!(
        json["dropped"][1],
        serde_json::json!({"what": {"kind": "sample_label", "label": "family"}, "count": 1})
    );
}

// ------------------------------------------------------ merge driver (M1)

#[test]
fn the_merge_driver_merge_is_three_way_and_byte_identical_either_way() {
    let base = fixture("base.json");
    let a = fixture("a.json");
    let b = fixture("b.json");
    let ab = journal::merge3(&base, &a, &b, KNOWN, NEVER).unwrap();
    let ba = journal::merge3(&base, &b, &a, KNOWN, NEVER).unwrap();
    assert_eq!(bytes(&ab), bytes(&ba));
    assert_eq!(
        String::from_utf8(bytes(&ab)).unwrap(),
        fixture_text("merged.expected.json")
    );
    // Counts are relative to `ours`.
    assert_eq!(ab.report.added, 3);
    assert_eq!(ba.report.added, 3);
    assert_eq!(ab.report.conflicts.len(), 1);
    assert_eq!(ab.report.conflicts[0].key, name_key(0x1008));
    // Idempotent: merging a file with itself over its base changes nothing.
    assert_eq!(
        bytes(&journal::merge3(&base, &a, &a, KNOWN, NEVER).unwrap()),
        bytes(&load(&a))
    );
    // An op only the base still holds is kept.
    let trimmed: Vec<Op> = a.iter().skip(1).cloned().collect();
    assert_eq!(
        bytes(&journal::merge3(&base, &trimmed, &b, KNOWN, NEVER).unwrap()),
        bytes(&ab)
    );
}

/// The journal array inside a schema-2 fixture envelope, after checking the
/// envelope bytes field by field in the agreed order.
fn schema_2_journal(name: &str, sha256: &str) -> String {
    let text = fixture_text(name);
    let prefix = format!(
        r#"{{"format":"aletheia-native-project","schema_version":2,"sample_path":"C:/fixtures/synthetic.exe","sample_sha256":"{sha256}","journal":"#
    );
    let suffix =
        r#","local":{"call_references":[],"function_visits":[],"recovered_artifacts":[]}}"#;
    let body = text
        .strip_prefix(prefix.as_str())
        .unwrap_or_else(|| panic!("{name}: envelope prefix"))
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("{name}: final newline"))
        .strip_suffix(suffix)
        .unwrap_or_else(|| panic!("{name}: envelope suffix"));
    // The whole file is one JSON object whose `journal` is that array.
    let envelope: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        envelope["journal"],
        serde_json::from_str::<serde_json::Value>(body).unwrap()
    );
    body.to_string()
}

#[test]
fn schema_2_fixtures_wrap_the_bare_journals_over_the_synthetic_pe() {
    let snapshot = AnalysisSnapshot::from_bytes(synthetic_pe());
    let sha256 = snapshot.sha256(NEVER).unwrap().to_string();
    assert_eq!(
        sha256,
        "28297e87c1341ae357e480af2fa0f83121c8a8fa1f12c9e80412c0cd655a055b"
    );
    let mut journals = Vec::new();
    for name in ["base", "a", "b"] {
        let body = schema_2_journal(&format!("{name}.aletheia"), &sha256);
        let bare = fixture_text(&format!("{name}.json"));
        // Byte-identical to the bare array, which is itself canonical.
        assert_eq!(format!("{body}\n"), bare, "{name}");
        let ops = journal::parse_journal(body.as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(journal::journal_bytes(&ops).unwrap()).unwrap(),
            bare,
            "{name}: canonical"
        );
        journals.push(ops);
    }
    let merged = journal::merge3(&journals[0], &journals[1], &journals[2], KNOWN, NEVER).unwrap();
    assert_eq!(
        String::from_utf8(bytes(&merged)).unwrap(),
        fixture_text("merged.expected.json")
    );
    let bound = journal::merge_all_bound(
        &[&journals[1], &journals[2]],
        KNOWN,
        &journal::SampleRanges::from_snapshot(&snapshot),
        NEVER,
    )
    .unwrap();
    assert!(bound.report.rejected.is_empty());
    assert_eq!(bytes(&bound), bytes(&merged));
}

// ----------------------------------------------- writing new ops (M1, M6)

#[test]
fn saving_a_changed_view_appends_one_op_per_net_change() {
    let previous = merge(&fixture("a.json"), &fixture("b.json"));
    assert_eq!(previous.next_lamport().unwrap(), 7);
    assert_eq!(previous.next_seq(A).unwrap(), 7);
    assert_eq!(previous.next_seq(C).unwrap(), 1);
    assert_eq!(
        previous.heads_of(&name_key(0x1008)),
        vec![id(A, 4), id(B, 2)]
    );

    // Keep the shown winner at 0x1008, rename 0x2000, delete the 0x3000
    // comment, and add a bookmark.
    let names = [
        FunctionName {
            rva: 0x1008,
            name: "check_count".into(),
        },
        FunctionName {
            rva: 0x2000,
            name: "parse_header_v2".into(),
        },
    ];
    let comments = [FunctionComment {
        rva: 0x1008,
        text: "Checks the header.".into(),
    }];
    let bookmarks = [Bookmark::Code {
        entry_rva: 0x1008,
        instruction_rva: Some(0x1008),
    }];
    let current = journal::V1Annotations {
        function_names: &names,
        function_comments: &comments,
        function_signatures: &[],
        bookmarks: &bookmarks,
    };
    let time = "2026-11-28T12:00:00Z";
    let ops = journal::diff_into_ops(&previous, current, C, Some(time)).unwrap();
    type Summary = (OpId, u64, Vec<OpId>, AnnotationKey, Option<Value>);
    let summary: Vec<Summary> = ops
        .iter()
        .map(|op| {
            (
                op.id,
                op.lamport,
                op.parents.clone(),
                op.key.clone(),
                op.value.clone(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                id(C, 1),
                7,
                vec![],
                AnnotationKey::Bookmark {
                    bookmark: Bookmark::Code {
                        entry_rva: 0x1008,
                        instruction_rva: None,
                    },
                },
                Some(Value::Bookmark),
            ),
            (
                id(C, 2),
                7,
                vec![id(B, 3)],
                AnnotationKey::FunctionComment { rva: 0x3000 },
                None,
            ),
            (
                id(C, 3),
                7,
                vec![id(A, 6), id(B, 4)],
                name_key(0x2000),
                name("parse_header_v2"),
            ),
        ]
    );
    assert!(ops.iter().all(|op| op.origin == Origin::Manual));
    assert!(ops.iter().all(|op| op.wall_time.as_deref() == Some(time)));

    let next = journal::apply(&previous, &ops, KNOWN, Some(&synthetic_ranges()), NEVER).unwrap();
    assert_eq!(next.report.added, 3);
    assert!(next.report.rejected.is_empty() && next.report.inactive.is_empty());
    assert_eq!(next.view.function_names, names);
    assert_eq!(next.view.function_comments, comments);
    // The kept winner did not settle the conflict.
    assert_eq!(next.view.conflicted, vec![name_key(0x1008)]);
    // Nothing changed since: no ops.
    assert!(
        journal::diff_into_ops(&next, current, C, None)
            .unwrap()
            .is_empty()
    );

    // Choosing a value at 0x1008 lists both heads and settles the conflict.
    let chosen = [
        FunctionName {
            rva: 0x1008,
            name: "ReviewedAlpha".into(),
        },
        names[1].clone(),
    ];
    let settle = journal::diff_into_ops(
        &next,
        journal::V1Annotations {
            function_names: &chosen,
            ..current
        },
        C,
        None,
    )
    .unwrap();
    assert_eq!(settle.len(), 1);
    assert_eq!(settle[0].id, id(C, 4));
    assert_eq!(settle[0].lamport, 8);
    assert_eq!(settle[0].parents, vec![id(A, 4), id(B, 2)]);
    let settled = journal::apply(&next, &settle, KNOWN, None, NEVER).unwrap();
    assert!(settled.report.conflicts.is_empty());
    assert_eq!(settled.view.function_names[0].name, "ReviewedAlpha");

    // A resolve op built directly does the same and is attributed.
    let resolve = previous
        .next_op(C, name_key(0x1008), name("check_count"), Origin::Resolve)
        .unwrap();
    assert_eq!((resolve.id, resolve.lamport), (id(C, 1), 7));
    let resolved = journal::apply(&previous, &[resolve], KNOWN, None, NEVER).unwrap();
    assert!(resolved.report.conflicts.is_empty());
    let last = resolved
        .history(&name_key(0x1008))
        .last()
        .unwrap()
        .op
        .clone();
    assert_eq!((last.id.actor, last.origin), (C, Origin::Resolve));

    // A rejected op still reserves its sequence number.
    let bad = op(C, 5, 1, &[], name_key(0x1000), name("not valid"));
    let with_bad = load(&[bad]);
    assert_eq!(rejected(&with_bad), vec![(id(C, 5), Reason::InvalidName)]);
    assert_eq!(with_bad.next_seq(C).unwrap(), 6);

    // The whole-journal log lists every stored op with its head flag.
    let log = settled.log();
    assert_eq!(log.len(), settled.ops.len());
    assert!(
        log.windows(2)
            .all(|pair| (pair[0].op.lamport, pair[0].op.id) < (pair[1].op.lamport, pair[1].op.id))
    );
    assert_eq!(log.last().unwrap().op.id, id(C, 4));
    assert!(log.last().unwrap().head);
}

// ------------------------------------- sequence watermark (M1 review, M1)

#[test]
fn a_rejected_sequence_number_is_never_reused_after_apply() {
    let ranges = synthetic_ranges();
    // C wrote C:1..C:3 on code and C:5 on `.data`. A peer that never binds
    // the sample keeps C:5; this bound journal rejects it.
    let mut written: Vec<Op> = (1..=3u32)
        .map(|seq| {
            op(
                C,
                seq,
                u64::from(seq),
                &[],
                name_key(0x1000 + seq * 0x10),
                name("ok"),
            )
        })
        .collect();
    let original = op(C, 5, 4, &[], name_key(0x4010), name("data_item"));
    written.push(original.clone());
    let peer = load(&written);
    assert!(peer.report.rejected.is_empty());
    let previous = journal::load_bound(&written, KNOWN, &ranges, NEVER).unwrap();
    assert_eq!(rejected(&previous), vec![(id(C, 5), Reason::NotCode)]);
    assert_eq!(previous.seq_watermark(C), Some(5));
    assert_eq!(previous.next_seq(C).unwrap(), 6);

    // The review's sequence: an unrelated apply used to forget C:5, so C
    // was handed 4 and then 5 again.
    let unrelated = previous
        .next_op(A, name_key(0x2000), name("parse_header"), Origin::Manual)
        .unwrap();
    let after = journal::apply(&previous, &[unrelated], KNOWN, Some(&ranges), NEVER).unwrap();
    assert!(after.report.rejected.is_empty());
    assert_eq!(after.next_seq(C).unwrap(), 6);
    let mut issued = Vec::new();
    let mut current = after;
    for rva in [0x1100, 0x1200] {
        let next = current
            .next_op(C, name_key(rva), name("fresh"), Origin::Manual)
            .unwrap();
        issued.push(next.id.seq);
        current = journal::apply(&current, &[next], KNOWN, Some(&ranges), NEVER).unwrap();
    }
    assert_eq!(issued, vec![6, 7]);
    // So the peer's C:5 merges back in without an equivocation.
    let rejoined = merge(&current.ops, &peer.ops);
    assert!(rejoined.report.rejected.is_empty(), "{:?}", rejoined.report);
    assert_eq!(
        rejoined.ops.iter().filter(|op| op.id == id(C, 5)).count(),
        1
    );

    // Every merge entry point counts the ids it rejects, and the watermark
    // survives a later apply of their result.
    let bad = op(C, 9, 5, &[], name_key(0x1300), name("not valid"));
    let entries = [
        journal::merge_all(&[&written, std::slice::from_ref(&bad)], KNOWN, NEVER).unwrap(),
        journal::merge3(&[], &written, std::slice::from_ref(&bad), KNOWN, NEVER).unwrap(),
        journal::merge_all_bound(
            &[&written, std::slice::from_ref(&bad)],
            KNOWN,
            &ranges,
            NEVER,
        )
        .unwrap(),
    ];
    for merged in &entries {
        assert!(rejected(merged).contains(&(id(C, 9), Reason::InvalidName)));
        let applied = journal::apply(merged, &[], KNOWN, None, NEVER).unwrap();
        let twice = journal::apply(&applied, &[], KNOWN, None, NEVER).unwrap();
        assert_eq!(twice.next_seq(C).unwrap(), 10);
    }
    // diff_into_ops takes the same watermark.
    let names = [FunctionName {
        rva: 0x1400,
        name: "saved".into(),
    }];
    let diffed = journal::diff_into_ops(
        &journal::apply(&previous, &[], KNOWN, None, NEVER).unwrap(),
        journal::V1Annotations {
            function_names: &names,
            ..(&previous.view).into()
        },
        C,
        None,
    )
    .unwrap();
    assert!(!diffed.is_empty());
    assert!(diffed.iter().all(|op| op.id.seq >= 6), "{diffed:?}");
}

#[test]
fn the_sequence_watermark_after_save_and_reopen_is_the_highest_stored_id() {
    let ranges = synthetic_ranges();
    let written = vec![
        op(C, 1, 1, &[], name_key(0x1010), name("ok")),
        op(C, 2, 2, &[], name_key(0x1020), name("ok")),
        op(C, 3, 3, &[], name_key(0x1030), name("ok")),
        op(C, 5, 4, &[], name_key(0x4010), name("data_item")),
    ];
    let previous = journal::load_bound(&written, KNOWN, &ranges, NEVER).unwrap();
    let unrelated = previous
        .next_op(A, name_key(0x2000), name("parse_header"), Origin::Manual)
        .unwrap();
    let after = journal::apply(&previous, &[unrelated], KNOWN, Some(&ranges), NEVER).unwrap();
    assert_eq!(after.next_seq(C).unwrap(), 6);

    // Documented limit: the saved journal holds only stored ops, so C:5 is
    // not in the file and the reopened watermark is C's highest stored id.
    let reopened = load(&journal::parse_journal(&bytes(&after)).unwrap());
    assert!(!reopened.ops.iter().any(|op| op.id == id(C, 5)));
    assert_eq!(reopened.seq_watermark(C), Some(3));
    assert_eq!(reopened.next_seq(C).unwrap(), 4);
    // A caller that kept C's last issued number restores it; lowering is
    // ignored.
    let mut restored = reopened;
    restored.raise_seq_watermark(C, 5);
    restored.raise_seq_watermark(C, 2);
    assert_eq!(restored.next_seq(C).unwrap(), 6);
    restored.raise_seq_watermark(B, 7);
    assert_eq!(restored.next_seq(B).unwrap(), 8);
    // The restored watermark carries through apply like a rejected id.
    let carried = journal::apply(&restored, &[], KNOWN, None, NEVER).unwrap();
    assert_eq!(carried.next_seq(C).unwrap(), 6);

    // Once C writes above its watermark, the stored op carries it through a
    // save and reopen with no help.
    let next = after
        .next_op(C, name_key(0x1100), name("fresh"), Origin::Manual)
        .unwrap();
    assert_eq!(next.id, id(C, 6));
    let saved = journal::apply(&after, &[next], KNOWN, Some(&ranges), NEVER).unwrap();
    let reopened = load(&journal::parse_journal(&bytes(&saved)).unwrap());
    assert_eq!(reopened.next_seq(C).unwrap(), 7);
}

// ----------------------------------------- Lamport poisoning (M1 review)

#[test]
fn a_hostile_lamport_value_cannot_exhaust_the_clock_or_block_a_key() {
    use journal::{MAX_LAMPORT, MAX_LAMPORT_STEP};
    let base = fixture("base.json");
    let a = fixture("a.json");
    let b = fixture("b.json");
    let honest = journal::merge3(&base, &a, &b, KNOWN, NEVER).unwrap();
    let conflicted = name_key(0x1008);
    // A peer's structurally valid ops at the largest Lamport value: one
    // child of both conflicted heads, one with no parents.
    let child = op(
        C,
        1,
        MAX_LAMPORT,
        &honest.heads_of(&conflicted),
        conflicted.clone(),
        name("poisoned"),
    );
    let root = op(C, 2, MAX_LAMPORT, &[], name_key(0x3000), name("poisoned"));
    let mut poisoned_b = b.clone();
    poisoned_b.extend([child, root]);

    // Through the merge driver, in either order.
    let ab = journal::merge3(&base, &a, &poisoned_b, KNOWN, NEVER).unwrap();
    let ba = journal::merge3(&base, &poisoned_b, &a, KNOWN, NEVER).unwrap();
    assert_eq!(bytes(&ab), bytes(&ba));
    same(&ab, &ba, "poisoned merge");
    assert!(ab.report.rejected.is_empty());
    assert_eq!(
        inactive(&ab),
        vec![
            (id(C, 1), Reason::LamportJump),
            (id(C, 2), Reason::LamportJump)
        ]
    );
    assert_eq!(Reason::LamportJump.code(), "lamport_jump");
    assert!(Reason::LamportJump.is_causal());
    // Stored and round-tripped, but the view and conflicts are the honest ones.
    assert_eq!(ab.ops.len(), honest.ops.len() + 2);
    assert_eq!(ab.view, honest.view);
    assert_eq!(ab.report.conflicts, honest.report.conflicts);
    let reloaded = load(&journal::parse_journal(&bytes(&ab)).unwrap());
    assert_eq!(inactive(&reloaded), inactive(&ab));

    // The clock is untouched, and every key, the poisoned ones included,
    // still takes edits: resolve 0x1008 and name 0x3000.
    assert_eq!(ab.next_lamport().unwrap(), 7);
    let resolve = ab
        .next_op(A, conflicted.clone(), name("check_count"), Origin::Resolve)
        .unwrap();
    assert_eq!(
        (resolve.lamport, resolve.parents.clone()),
        (7, vec![id(A, 4), id(B, 2)])
    );
    let named = ab
        .next_op(B, name_key(0x3000), name("loop_entries"), Origin::Manual)
        .unwrap();
    assert_eq!((named.lamport, named.parents.len()), (7, 0));
    let edited = journal::apply(&ab, &[resolve, named], KNOWN, None, NEVER).unwrap();
    assert!(edited.report.rejected.is_empty());
    assert!(edited.report.conflicts.is_empty());
    assert_eq!(edited.view.function_names.len(), 3);

    // The step bound is exact: a parent's value plus the step stays active,
    // one more is a jump; with no parents the base is 0.
    let parent = op(A, 1, 10, &[], name_key(0x1000), name("alpha"));
    let at_step = op(
        B,
        1,
        10 + MAX_LAMPORT_STEP,
        &[id(A, 1)],
        name_key(0x1000),
        name("beta"),
    );
    let past_step = op(
        B,
        2,
        11 + MAX_LAMPORT_STEP,
        &[id(A, 1)],
        name_key(0x1000),
        name("gamma"),
    );
    let fresh_at = op(C, 1, MAX_LAMPORT_STEP, &[], name_key(0x2000), name("delta"));
    let fresh_past = op(
        C,
        2,
        MAX_LAMPORT_STEP + 1,
        &[],
        name_key(0x3000),
        name("eps"),
    );
    let bounds = load(&[parent, at_step, past_step, fresh_at, fresh_past]);
    assert_eq!(
        inactive(&bounds),
        vec![
            (id(B, 2), Reason::LamportJump),
            (id(C, 2), Reason::LamportJump)
        ]
    );
}

#[test]
fn an_active_high_lamport_value_cannot_push_honest_ops_out_of_range() {
    use journal::MAX_LAMPORT_STEP;
    // A parentless op exactly at the step is active and raises the global
    // clock to 2^32.
    let high = op(C, 1, MAX_LAMPORT_STEP, &[], name_key(0x1000), name("high"));
    let low = op(A, 1, 1, &[], name_key(0x2000), name("low"));
    let previous = load(&[high, low]);
    assert!(previous.report.inactive.is_empty());
    assert_eq!(previous.next_lamport().unwrap(), MAX_LAMPORT_STEP + 1);

    // A new op is bounded by its own key's heads, so none is a jump.
    let fresh = previous
        .next_op(A, name_key(0x3000), name("fresh"), Origin::Manual)
        .unwrap();
    assert_eq!(fresh.lamport, MAX_LAMPORT_STEP);
    let low_child = previous
        .next_op(B, name_key(0x2000), name("lower"), Origin::Manual)
        .unwrap();
    assert_eq!(low_child.lamport, MAX_LAMPORT_STEP + 1);
    let high_child = previous
        .next_op(C, name_key(0x1000), name("higher"), Origin::Manual)
        .unwrap();
    assert_eq!(high_child.lamport, MAX_LAMPORT_STEP + 1);
    let applied = journal::apply(
        &previous,
        &[fresh, low_child, high_child],
        KNOWN,
        None,
        NEVER,
    )
    .unwrap();
    assert!(applied.report.inactive.is_empty(), "{:?}", applied.report);
    assert_eq!(applied.view.function_names.len(), 3);

    // diff_into_ops clamps the same way, per key.
    let names = [
        FunctionName {
            rva: 0x1000,
            name: "high".into(),
        },
        FunctionName {
            rva: 0x2000,
            name: "lower".into(),
        },
        FunctionName {
            rva: 0x3000,
            name: "fresh".into(),
        },
    ];
    let ops = journal::diff_into_ops(
        &previous,
        journal::V1Annotations {
            function_names: &names,
            ..(&previous.view).into()
        },
        A,
        None,
    )
    .unwrap();
    let lamport_of = |rva| {
        ops.iter()
            .find(|op| op.key == name_key(rva))
            .map(|op| op.lamport)
    };
    assert_eq!(ops.len(), 2);
    assert_eq!(lamport_of(0x2000), Some(MAX_LAMPORT_STEP + 1));
    assert_eq!(lamport_of(0x3000), Some(MAX_LAMPORT_STEP));
    let saved = journal::apply(&previous, &ops, KNOWN, None, NEVER).unwrap();
    assert!(saved.report.inactive.is_empty(), "{:?}", saved.report);
}

// ------------------------------------------------------- stable codes (M1)

#[test]
fn reason_and_error_codes_are_stable() {
    let reasons = [
        Reason::LamportOutOfRange,
        Reason::TooManyParents,
        Reason::UnsortedParents,
        Reason::DuplicateParent,
        Reason::SelfParent,
        Reason::ValueKindMismatch,
        Reason::InvalidName,
        Reason::InvalidComment,
        Reason::InvalidSignature,
        Reason::InvalidBookmark,
        Reason::InvalidLabel,
        Reason::InvalidDisplayName,
        Reason::ForeignActorKey,
        Reason::InvalidKind,
        Reason::InvalidTarget,
        Reason::InvalidOrigin,
        Reason::InvalidWallTime,
        Reason::InvalidSignatureText,
        Reason::ValueTooDeep,
        Reason::ValueTooLarge,
        Reason::OpaqueTooLarge,
        Reason::Equivocation,
        Reason::NotCode,
        Reason::OutsideImage,
        Reason::OutsideFile,
        Reason::DanglingParent,
        Reason::LamportOrder,
        Reason::ParentKeyMismatch,
        Reason::InactiveParent,
        Reason::LamportJump,
    ];
    for reason in reasons {
        assert_eq!(
            serde_json::to_string(&reason).unwrap(),
            format!("\"{}\"", reason.code())
        );
        assert_eq!(reason.detail(), None);
    }
    assert_eq!(Reason::OpaqueTooLarge.code(), "opaque_too_large");
    assert_eq!(Reason::NotCode.code(), "not_code");
    let invalid = Reason::InvalidValue("expected a string");
    assert_eq!(invalid.code(), "invalid_value");
    assert_eq!(invalid.detail(), Some("expected a string"));
    let causal: Vec<&str> = reasons
        .iter()
        .filter(|reason| reason.is_causal())
        .map(Reason::code)
        .collect();
    assert_eq!(
        causal,
        vec![
            "dangling_parent",
            "lamport_order",
            "parent_key_mismatch",
            "inactive_parent",
            "lamport_jump"
        ]
    );
    for (error, code) in [
        (Error::TooLarge, "too_large"),
        (Error::TooManyOps(1), "too_many_ops"),
        (Error::TooManyActors(1), "too_many_actors"),
        (Error::KindTable("x"), "kind_table"),
        (Error::TooManyHeads { count: 9 }, "too_many_heads"),
        (Error::SequenceExhausted(A), "sequence_exhausted"),
        (Error::LamportExhausted, "lamport_exhausted"),
        (Error::V1("x"), "invalid_v1"),
        (Error::Ranges("x"), "invalid_ranges"),
        (
            Error::DowngradeRefused(journal::DowngradeReport::default()),
            "downgrade_refused",
        ),
    ] {
        assert_eq!(error.code(), code);
    }
}
