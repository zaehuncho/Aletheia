use aletheia_core::db::Error;
use aletheia_core::db::codec::{decode_metadata, encode_metadata};
use aletheia_core::db::memory::MemoryStore;
use aletheia_core::db::project_v1::{ProjectError, export, import};
use aletheia_core::db::schema::{Key, Metadata, ProgramId, SCHEMA_MAJOR, Table};
use aletheia_core::db::store::{ReadTxn, Store, WriteTxn};
use aletheia_core::project::{
    Bookmark, CallReference, FunctionComment, FunctionName, FunctionSignature, FunctionVisit,
    Project, RecoveredArtifact, SignatureParameter,
};

#[path = "../../test-support/mutations.rs"]
mod mutations;

fn annotated() -> Project {
    let mut project = Project::new(r"Z:\samples\never-opened.exe".into(), "ab".repeat(32));
    project.function_names = vec![
        FunctionName {
            rva: 0x2000,
            name: "helper".into(),
        },
        FunctionName {
            rva: 0x1000,
            name: "entry".into(),
        },
    ];
    project.function_comments = vec![FunctionComment {
        rva: 0x1000,
        text: "stack frame\n\tevidence café".into(),
    }];
    project.function_signatures = vec![FunctionSignature {
        rva: 0x1000,
        return_type: "int32_t".into(),
        parameters: vec![SignatureParameter {
            name: "state".into(),
            ty: "void**".into(),
        }],
    }];
    project.call_references = vec![CallReference {
        site_rva: 0x1005,
        target_rva: 0x2000,
        context_rva: 0x1000,
    }];
    project.function_visits = vec![FunctionVisit {
        rva: 0x1000,
        partial: true,
    }];
    project.recovered_artifacts = vec![
        RecoveredArtifact {
            path: r"Z:\private\second.alrec".into(),
            sha256: "12".repeat(32),
        },
        RecoveredArtifact {
            path: r"Z:\private\first.alrec".into(),
            sha256: "fe".repeat(32),
        },
    ];
    project.bookmarks = vec![
        Bookmark::Hex {
            file_offset: 0x1005,
        },
        Bookmark::Code {
            entry_rva: 0x1000,
            instruction_rva: Some(0x1005),
        },
        Bookmark::Code {
            entry_rva: 0x1005,
            instruction_rva: Some(0x1005),
        },
    ];
    project
}

fn key_for(id: ProgramId, table: Table, section: u8, suffix: &[u8]) -> Key {
    Key::new(
        table,
        &[id.as_bytes().as_slice(), &[section], suffix].concat(),
    )
    .unwrap()
}

#[test]
fn annotated_project_round_trips_canonically() {
    let source = serde_json::to_vec_pretty(&annotated()).unwrap();
    let expected = Project::from_bytes(&source).unwrap();
    let store = MemoryStore::new("test-1").unwrap();
    let (id, rev) = import(&store, &source).unwrap();
    assert_eq!(rev, 1);
    assert_eq!(id.to_string(), expected.sample_sha256);

    let snapshot = store.read().unwrap();
    let result = export(&snapshot, id).unwrap();
    assert_eq!(Project::from_bytes(&result).unwrap(), expected);
    assert_eq!(result, serde_json::to_vec(&expected).unwrap());

    let reverse = [0x2000u32.to_be_bytes(), 0x1005u32.to_be_bytes()].concat();
    let reverse = key_for(id, Table::XrefTo, 0, &reverse);
    assert_eq!(snapshot.get(&reverse).unwrap().unwrap(), [1, 0, 0x10, 0, 0]);
    let visits = key_for(id, Table::Local, 1, &0x1000u32.to_be_bytes());
    assert_eq!(snapshot.get(&visits).unwrap().unwrap(), [1, 1]);

    let (reimported, rev) = import(&store, &result).unwrap();
    assert_eq!((reimported, rev), (id, 2));
    assert_eq!(export(&store.read().unwrap(), id).unwrap(), result);
}

#[test]
fn reimport_preserves_old_snapshot_other_programs_and_analysis_rows() {
    let store = MemoryStore::new("test-1").unwrap();
    let original = serde_json::to_vec(&annotated()).unwrap();
    let (id, _) = import(&store, &original).unwrap();
    let other = Project::new("/samples/other.dll".into(), "cd".repeat(32));
    let (other_id, rev) = import(&store, &serde_json::to_vec(&other).unwrap()).unwrap();
    assert_eq!(rev, 2);

    let derived = Key::new(Table::Function, id.as_bytes()).unwrap();
    let mut write = store.write().unwrap();
    write.put(derived.clone(), vec![1, 2, 3]).unwrap();
    assert_eq!(write.commit().unwrap(), 3);

    let old = store.read().unwrap();
    let edited = Project::new("/samples/moved.exe".into(), id.to_string());
    assert_eq!(
        import(&store, &serde_json::to_vec(&edited).unwrap()).unwrap(),
        (id, 4)
    );
    let current = store.read().unwrap();
    assert_eq!(old.revision(), 3);
    assert_eq!(current.revision(), 4);
    assert_eq!(
        Project::from_bytes(&export(&old, id).unwrap()).unwrap(),
        Project::from_bytes(&original).unwrap()
    );
    assert_eq!(
        export(&current, id).unwrap(),
        serde_json::to_vec(&edited).unwrap()
    );
    assert_eq!(
        export(&current, other_id).unwrap(),
        serde_json::to_vec(&other).unwrap()
    );
    assert_eq!(current.get(&derived).unwrap().unwrap(), [1, 2, 3]);
    assert!(matches!(
        import(&store, b"{}"),
        Err(ProjectError::Invalid(_))
    ));
    assert_eq!(store.read().unwrap().revision(), 4);
}

#[test]
fn dropped_write_leaves_last_revision_readable() {
    let store = MemoryStore::new("test-1").unwrap();
    let key = Key::new(Table::Fact, b"row").unwrap();
    let mut write = store.write().unwrap();
    write.put(key.clone(), vec![1, 7]).unwrap();
    assert_eq!(write.commit().unwrap(), 1);

    let mut interrupted = store.write().unwrap();
    interrupted.remove_prefix(&key).unwrap();
    assert!(matches!(
        interrupted.put(key.clone(), vec![0; Table::Fact.max_record_bytes() + 1]),
        Err(Error::Limit { .. })
    ));
    let during = store.read().unwrap();
    drop(interrupted);
    assert_eq!(during.get(&key).unwrap(), Some(vec![1, 7]));
    let after = store.read().unwrap();
    assert_eq!(after.revision(), 1);
    assert_eq!(after.get(&key).unwrap(), Some(vec![1, 7]));

    std::thread::scope(|scope| {
        for marker in [0, 1] {
            let store = &store;
            scope.spawn(move || {
                let mut write = store.write().unwrap();
                write
                    .put(Key::new(Table::Fact, &[marker]).unwrap(), vec![1])
                    .unwrap();
                write.commit().unwrap();
            });
        }
    });
    let mut markers = Vec::new();
    let current = store.read().unwrap();
    current
        .scan_prefix(&Key::new(Table::Fact, &[]).unwrap(), |key, _| {
            markers.push(key.bytes().to_vec());
            Ok(())
        })
        .unwrap();
    assert_eq!(current.revision(), 3);
    assert_eq!(markers, [vec![0], vec![1], b"row".to_vec()]);
}

#[test]
fn over_cap_export_refuses_without_truncating() {
    let store = MemoryStore::new("test-1").unwrap();
    let (id, _) = import(&store, &serde_json::to_vec(&annotated()).unwrap()).unwrap();
    let base_comment = key_for(id, Table::Annotation, 1, &0x1000u32.to_be_bytes());
    let value = store.read().unwrap().get(&base_comment).unwrap().unwrap();
    let mut write = store.write().unwrap();
    for rva in 0u32..256 {
        let key = key_for(id, Table::Annotation, 1, &rva.to_be_bytes());
        write.put(key, value.clone()).unwrap();
    }
    write.commit().unwrap();
    assert!(matches!(
        export(&store.read().unwrap(), id),
        Err(ProjectError::Database(Error::ProjectRows {
            field: "function comments",
            limit: 256
        }))
    ));
}

#[test]
fn metadata_rejects_major_mismatch_and_accepts_additive_minor() {
    let mut metadata = Metadata::current("test-1");
    metadata.schema_minor = 2;
    let bytes = encode_metadata(&metadata).unwrap();
    assert_eq!(decode_metadata(&bytes).unwrap(), metadata);
    assert_eq!(
        MemoryStore::from_metadata_bytes(&bytes).unwrap().metadata(),
        &metadata
    );
    metadata.schema_major += 1;
    assert!(matches!(
        MemoryStore::from_metadata_bytes(&encode_metadata(&metadata).unwrap()),
        Err(Error::SchemaMajor(major)) if major == SCHEMA_MAJOR + 1
    ));
}

#[test]
fn bounded_record_decoder_handles_1024_mutations() {
    let store = MemoryStore::new("test-1").unwrap();
    let (id, _) = import(&store, &serde_json::to_vec(&annotated()).unwrap()).unwrap();
    let key = key_for(id, Table::Annotation, 1, &0x1000u32.to_be_bytes());
    let original = store.read().unwrap().get(&key).unwrap().unwrap();
    let mut rejected = 0;
    let mut accepted = 0;
    for bytes in mutations::byte_mutations(&original, 1024, 0xdc1e_2073_46bf_a91a) {
        let mut txn = store.write().unwrap();
        txn.put(key.clone(), bytes).unwrap();
        txn.commit().unwrap();
        match export(&store.read().unwrap(), id) {
            Ok(bytes) => {
                assert_eq!(
                    serde_json::to_vec(&Project::from_bytes(&bytes).unwrap()).unwrap(),
                    bytes
                );
                accepted += 1;
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(rejected >= 600);
    assert!(accepted > 0);

    let mut malicious_length = original;
    malicious_length[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut write = store.write().unwrap();
    write.put(key, malicious_length).unwrap();
    write.commit().unwrap();
    assert!(matches!(
        export(&store.read().unwrap(), id),
        Err(ProjectError::Database(Error::Limit {
            field: "comment",
            limit: 1024
        }))
    ));
}
