//! `.altrace` v1: the one dynamic trace format (T08 §4.3, master plan C9).
//!
//! Every dynamic producer writes it (the probe, the region emulator, the
//! drcov and TTD importers) and every consumer reads it through
//! [`Reader::open`]. The format is platform-neutral, versioned and bounded:
//!
//! - [`format`]: magic, header, chunk framing, CRC-32, [`Limits`], and the
//!   shared value encodings.
//! - [`event`]: `MODS`, `THRD`, `EVNT`, `INST` and `DIAG` records and the
//!   binary `STEP` record, which carries instruction bytes (master plan D47).
//! - [`coverage`]: `COVR` block records, the coverage statement and `END `.
//! - [`writer`]: a streaming writer that enforces the budgets on its own.
//! - [`reader`]: a streaming reader that loads damaged traces as partial
//!   results with diagnostics.
//!
//! The byte-level specification is `docs/trace-format.md`. Views over a trace
//! (timeline, overlay) and the importers come in later milestones.

pub mod coverage;
pub mod event;
pub mod format;
pub mod reader;
pub mod writer;

pub use coverage::{BudgetStop, CoverageRecord, CoverageStatement, DropCount, End, Totals};
pub use event::{
    Access, ApiArg, ApiRef, BreakpointKind, BudgetKind, DiagnosticKind, Disposition, Event,
    EventKind, Instrumentation, InstrumentationKind, Loc, MatchEvidence, MemoryOpKind, Module,
    RecordedDiagnostic, RegWrite, Step, StepMemory, StopReason, Thread,
};
pub use format::{
    Backend, Budgets, CloakProfile, Environment, FieldError, Header, Isolation, LimitKind, Limits,
    Machine, Producer, Schema, Sha256Digest, Subject, Tag, is_trace,
};
pub use reader::{
    ChunkError, ChunkInfo, Completeness, Frame, FrameError, ReadDiagnostic, Reader, Trace,
    TraceError,
};
pub use writer::{WriteError, Writer};

/// The hand-assembled golden (`tests/fixtures/trace/golden_v1.altrace`) and
/// the records it holds. `make_golden_v1.py` next to the fixture assembles
/// the same bytes with zlib and hashlib.
#[cfg(test)]
pub(crate) mod golden {
    use super::*;
    use crate::trace::event::reg;
    use crate::trace::format::{FLAG_CRITICAL, MAGIC, chunk_crc};

    pub(crate) const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/trace/golden_v1.altrace");

    pub(crate) const SUBJECT: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    pub(crate) const HEADER_SHA: &str =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    /// SHA-256 of the single byte 0x48.
    pub(crate) const INT3_ORIGINAL: &str =
        "44bd7ae60f478fae1061e11a7739f4b94d1daf917982d33b6fc8a01a63f89c21";
    pub(crate) const BLOB: &[u8] = b"golden blob\x00\x01\x02";
    pub(crate) const BLOB_SHA: &str =
        "d81e5da24118872105964f09488e7b544c44067824b836be306788f92855bda8";

    pub(crate) const HEADER: &str = concat!(
        r#"{"schema":{"major":1,"minor":0},"#,
        r#""producer":{"name":"aletheia-golden","version":"1.0.0","backend":"debug-api"},"#,
        r#""subject":{"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","name":"golden.exe","size":4096,"machine":"x64"},"#,
        r#""environment":{"windows_build":"26100","provider":"manual","isolation":"analyst-vm"},"#,
        r#""budgets":{"steps":200000,"events":1000000,"wall_clock_ms":30000},"#,
        r#""cloak":"basic"}"#,
    );

    pub(crate) const MODS: &str = concat!(
        r#"{"index":0,"base":"0x140000000","size":4096,"path":"C:\\golden\\golden.exe","#,
        r#""timestamp":1700000000,"size_of_image":4096,"checksum":0,"#,
        r#""header_sha256":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210","#,
        r#""file_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","#,
        r#""evidence":["header_sha256","file_sha256"]}"#,
        "\n",
    );

    pub(crate) const THRD: &str = concat!(
        r#"{"tid":4242,"start":{"va":"0x140001000","module":0,"rva":4096},"teb":"0x3a0000","created_seq":1}"#,
        "\n",
    );

    pub(crate) const EVNT: &str = concat!(
        r#"{"seq":1,"tid":4242,"kind":"ProcessStart","pid":4240,"module":0,"#,
        r#""entry":{"va":"0x140001000","module":0,"rva":4096}}"#,
        "\n",
        r#"{"seq":2,"tid":4242,"kind":"ModuleLoad","module":0}"#,
        "\n",
        r#"{"seq":3,"tid":4242,"kind":"ApiCall","call_id":1,"#,
        r#""api":{"library":"kernel32.dll","symbol":"VirtualAlloc"},"args":["#,
        r#"{"name":"lpAddress","ty":"LPVOID","raw":"0x0"},"#,
        r#"{"name":"dwSize","ty":"SIZE_T","raw":"0x1000"},"#,
        r#"{"name":"flAllocationType","ty":"VIRTUAL_ALLOCATION_TYPE","raw":"0x3000","decoded":"MEM_COMMIT|MEM_RESERVE"},"#,
        r#"{"name":"flProtect","ty":"PAGE_PROTECTION_FLAGS","raw":"0x40","decoded":"PAGE_EXECUTE_READWRITE"}],"#,
        r#""caller":{"va":"0x140001010","module":0,"rva":4112}}"#,
        "\n",
        r#"{"seq":4,"tid":4242,"kind":"ApiReturn","call_id":1,"ret":"0x2a0000","out_args":[]}"#,
        "\n",
        r#"{"seq":5,"tid":4242,"kind":"MemoryAccess","va":"0x2a0000","size":4,"rw":"write","#,
        r#""pc":{"va":"0x140001020","module":0,"rva":4128}}"#,
        "\n",
        r#"{"seq":6,"tid":4242,"kind":"Stop","reason":"exited","exit_code":0}"#,
        "\n",
    );

    pub(crate) const INST: &str = concat!(
        r#"{"seq":1,"tid":4242,"kind":"Int3","va":{"va":"0x140001000","module":0,"rva":4096},"#,
        r#""set":true,"original_sha256":"44bd7ae60f478fae1061e11a7739f4b94d1daf917982d33b6fc8a01a63f89c21"}"#,
        "\n",
        r#"{"seq":1,"kind":"PebField","field":"BeingDebugged","offset":2,"old":"0x1","new":"0x0"}"#,
        "\n",
    );

    pub(crate) const DIAG: &str = concat!(
        r#"{"kind":"Note","code":"golden.note","message":"hand-assembled golden"}"#,
        "\n",
    );

    pub(crate) const TOTALS: &str = r#"{"modules":1,"threads":1,"events":6,"coverage":2,"steps":1,"blobs":1,"instrumentation":2,"diagnostics":1}"#;
    pub(crate) const EMPTY_TOTALS: &str = r#"{"modules":0,"threads":0,"events":0,"coverage":0,"steps":0,"blobs":0,"instrumentation":0,"diagnostics":0}"#;
    pub(crate) const STATEMENT: &str = concat!(
        r#"{"event_kinds":["ApiCall","ApiReturn","MemoryAccess"],"all_threads":true,"threads":[],"#,
        r#""modules":[0],"drops":[],"budget_stops":[],"notes":["direct syscalls bypass API hooks"]}"#,
    );

    /// Two records: `{0, 0x1000, 16, 1}` and `{0, 0x1010, 32, 3}`.
    pub(crate) fn coverage_payload() -> Vec<u8> {
        vec![
            0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, //
            0x00, 0x00, 0x10, 0x10, 0x00, 0x00, 0x20, 0x00, 0x03, 0x00, 0x00, 0x00,
        ]
    }

    /// `mov dword [rax], 0x12345678` at 0x140001020, writing RIP and 4 bytes.
    pub(crate) fn step_payload() -> Vec<u8> {
        let mut bytes = vec![54, 0]; // body length
        bytes.extend_from_slice(&[5, 0, 0, 0, 0, 0, 0, 0]); // seq
        bytes.extend_from_slice(&[0x92, 0x10, 0, 0]); // tid 4242
        bytes.extend_from_slice(&[0x20, 0x10, 0x00, 0x40, 0x01, 0, 0, 0]); // va
        bytes.extend_from_slice(&[6, 0xC7, 0x00, 0x78, 0x56, 0x34, 0x12]); // insn
        bytes.extend_from_slice(&[1, 16, 0, 8, 0x26, 0x10, 0x00, 0x40, 0x01, 0, 0, 0]); // rip
        bytes.extend_from_slice(&[1, 0x00, 0x00, 0x2A, 0, 0, 0, 0, 0, 1, 4]); // write, 4 bytes
        bytes.extend_from_slice(&[0x78, 0x56, 0x34, 0x12]);
        bytes
    }

    pub(crate) fn blob_payload() -> Vec<u8> {
        let mut bytes = Sha256Digest::from_hex(BLOB_SHA).unwrap().0.to_vec();
        bytes.extend_from_slice(&[14, 0, 0, 0]);
        bytes.extend_from_slice(BLOB);
        bytes
    }

    pub(crate) fn data_chunks() -> Vec<(Tag, u32, Vec<u8>)> {
        vec![
            (Tag::MODS, FLAG_CRITICAL, MODS.as_bytes().to_vec()),
            (Tag::THRD, FLAG_CRITICAL, THRD.as_bytes().to_vec()),
            (Tag::EVNT, FLAG_CRITICAL, EVNT.as_bytes().to_vec()),
            (Tag::COVR, FLAG_CRITICAL, coverage_payload()),
            (Tag::STEP, 0, step_payload()),
            (Tag::BLOB, 0, blob_payload()),
            (Tag::INST, 0, INST.as_bytes().to_vec()),
            (Tag::DIAG, 0, DIAG.as_bytes().to_vec()),
        ]
    }

    pub(crate) fn chunk(tag: Tag, flags: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = tag.0.to_vec();
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&chunk_crc(tag, flags, payload).to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    /// Magic, header, the chunks, then an `END ` whose digest is correct.
    pub(crate) fn assemble(
        header: &str,
        chunks: &[(Tag, u32, Vec<u8>)],
        totals: &str,
        statement: &str,
    ) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&(header.len() as u32).to_le_bytes());
        bytes.extend_from_slice(header.as_bytes());
        for (tag, flags, payload) in chunks {
            bytes.extend_from_slice(&chunk(*tag, *flags, payload));
        }
        let digest = Sha256Digest::of(&bytes);
        let end = format!(r#"{{"totals":{totals},"statement":{statement},"sha256":"{digest}"}}"#);
        bytes.extend_from_slice(&chunk(Tag::END, FLAG_CRITICAL, end.as_bytes()));
        bytes
    }

    pub(crate) fn hand_assembled() -> Vec<u8> {
        assemble(HEADER, &data_chunks(), TOTALS, STATEMENT)
    }

    pub(crate) struct Parts {
        pub(crate) header: Header,
        pub(crate) modules: Vec<Module>,
        pub(crate) threads: Vec<Thread>,
        pub(crate) events: Vec<Event>,
        pub(crate) coverage: Vec<CoverageRecord>,
        pub(crate) steps: Vec<Step>,
        pub(crate) blobs: Vec<&'static [u8]>,
        pub(crate) instrumentation: Vec<Instrumentation>,
        pub(crate) diagnostics: Vec<RecordedDiagnostic>,
        pub(crate) totals: Totals,
        pub(crate) statement: CoverageStatement,
    }

    pub(crate) fn parts() -> Parts {
        let subject = Sha256Digest::from_hex(SUBJECT).unwrap();
        let entry = Loc::in_module(0x1_4000_1000, 0, 0x1000);
        let tid = Some(4242);
        let arg = |name: &str, ty: &str, raw: u64, decoded: Option<&str>| ApiArg {
            name: name.to_owned(),
            ty: ty.to_owned(),
            raw,
            decoded: decoded.map(str::to_owned),
            blob: None,
            size: None,
            handle_of: None,
        };
        let event = |seq: u64, kind: EventKind| Event { seq, tid, kind };
        Parts {
            header: Header {
                schema: Schema::V1,
                producer: Producer {
                    name: "aletheia-golden".to_owned(),
                    version: "1.0.0".to_owned(),
                    backend: Backend::DebugApi,
                },
                subject: Subject {
                    sha256: Some(subject),
                    name: Some("golden.exe".to_owned()),
                    size: Some(4096),
                    machine: Some(Machine::X64),
                },
                environment: Environment {
                    windows_build: Some("26100".to_owned()),
                    provider: Some("manual".to_owned()),
                    isolation: Some(Isolation::AnalystVm),
                    accelerator: None,
                    snapshot_label: None,
                },
                budgets: Budgets {
                    steps: Some(200_000),
                    events: Some(1_000_000),
                    wall_clock_ms: Some(30_000),
                },
                cloak: Some(CloakProfile::Basic),
            },
            modules: vec![Module {
                index: 0,
                base: 0x1_4000_0000,
                size: 4096,
                path: Some(r"C:\golden\golden.exe".to_owned()),
                timestamp: Some(1_700_000_000),
                size_of_image: Some(4096),
                checksum: Some(0),
                header_sha256: Sha256Digest::from_hex(HEADER_SHA),
                file_sha256: Some(subject),
                evidence: vec![MatchEvidence::HeaderSha256, MatchEvidence::FileSha256],
            }],
            threads: vec![Thread {
                tid: 4242,
                start: Some(entry),
                teb: Some(0x3A_0000),
                created_seq: Some(1),
                exited_seq: None,
            }],
            events: vec![
                event(
                    1,
                    EventKind::ProcessStart {
                        pid: 4240,
                        module: Some(0),
                        entry: Some(entry),
                    },
                ),
                event(2, EventKind::ModuleLoad { module: 0 }),
                event(
                    3,
                    EventKind::ApiCall {
                        call_id: 1,
                        parent_call_id: None,
                        api: ApiRef {
                            library: "kernel32.dll".to_owned(),
                            symbol: "VirtualAlloc".to_owned(),
                        },
                        args: vec![
                            arg("lpAddress", "LPVOID", 0, None),
                            arg("dwSize", "SIZE_T", 0x1000, None),
                            arg(
                                "flAllocationType",
                                "VIRTUAL_ALLOCATION_TYPE",
                                0x3000,
                                Some("MEM_COMMIT|MEM_RESERVE"),
                            ),
                            arg(
                                "flProtect",
                                "PAGE_PROTECTION_FLAGS",
                                0x40,
                                Some("PAGE_EXECUTE_READWRITE"),
                            ),
                        ],
                        caller: Loc::in_module(0x1_4000_1010, 0, 0x1010),
                    },
                ),
                event(
                    4,
                    EventKind::ApiReturn {
                        call_id: 1,
                        ret: 0x2A_0000,
                        out_args: vec![],
                    },
                ),
                event(
                    5,
                    EventKind::MemoryAccess {
                        va: 0x2A_0000,
                        size: 4,
                        rw: Access::Write,
                        pc: Loc::in_module(0x1_4000_1020, 0, 0x1020),
                    },
                ),
                event(
                    6,
                    EventKind::Stop {
                        reason: StopReason::Exited,
                        exit_code: Some(0),
                        budget: None,
                    },
                ),
            ],
            coverage: vec![
                CoverageRecord {
                    module: 0,
                    rva: 0x1000,
                    size: 16,
                    hits: 1,
                },
                CoverageRecord {
                    module: 0,
                    rva: 0x1010,
                    size: 32,
                    hits: 3,
                },
            ],
            steps: vec![Step {
                seq: 5,
                tid: 4242,
                va: 0x1_4000_1020,
                insn: vec![0xC7, 0x00, 0x78, 0x56, 0x34, 0x12],
                reg_writes: vec![RegWrite {
                    reg: reg::RIP,
                    value: 0x1_4000_1026u64.to_le_bytes().to_vec(),
                }],
                mem: vec![StepMemory {
                    addr: 0x2A_0000,
                    rw: Access::Write,
                    value: vec![0x78, 0x56, 0x34, 0x12],
                }],
            }],
            blobs: vec![BLOB],
            instrumentation: vec![
                Instrumentation {
                    seq: 1,
                    tid,
                    kind: InstrumentationKind::Int3 {
                        va: entry,
                        set: true,
                        original_sha256: Sha256Digest::from_hex(INT3_ORIGINAL),
                    },
                },
                Instrumentation {
                    seq: 1,
                    tid: None,
                    kind: InstrumentationKind::PebField {
                        field: "BeingDebugged".to_owned(),
                        offset: 2,
                        old: 1,
                        new: 0,
                    },
                },
            ],
            diagnostics: vec![RecordedDiagnostic {
                seq: None,
                tid: None,
                kind: DiagnosticKind::Note {
                    code: "golden.note".to_owned(),
                    message: "hand-assembled golden".to_owned(),
                },
            }],
            totals: Totals {
                modules: 1,
                threads: 1,
                events: 6,
                coverage: 2,
                steps: 1,
                blobs: 1,
                instrumentation: 2,
                diagnostics: 1,
            },
            statement: CoverageStatement {
                event_kinds: vec![
                    "ApiCall".to_owned(),
                    "ApiReturn".to_owned(),
                    "MemoryAccess".to_owned(),
                ],
                all_threads: true,
                threads: vec![],
                modules: vec![0],
                drops: vec![],
                budget_stops: vec![],
                notes: vec!["direct syscalls bypass API hooks".to_owned()],
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::golden::{self, FIXTURE};
    use super::*;
    use crate::cancellation::Cancellation;

    #[test]
    fn golden_fixture_matches_the_hand_assembly() {
        // The fixture comes from make_golden_v1.py (zlib CRC, hashlib digest);
        // this assembly uses the in-tree CRC and sha2. Neither uses the writer.
        assert_eq!(FIXTURE, golden::hand_assembled().as_slice());
        assert_eq!(FIXTURE.len(), 2769);
        assert_eq!(
            Sha256Digest::of(FIXTURE).to_string(),
            "a5c6499b6fd0665b223f4fdfe2a6923ee06636ac096587aacd4edc6520b8b8ae"
        );
    }

    #[test]
    fn golden_reads_back_exactly() {
        let trace = Reader::open(FIXTURE, Limits::default(), Cancellation::NEVER).unwrap();
        let parts = golden::parts();
        assert_eq!(trace.completeness(), &Completeness::Complete);
        assert_eq!(trace.diagnostics(), []);
        assert_eq!(trace.header(), &parts.header);
        assert_eq!(trace.modules(), parts.modules);
        assert_eq!(trace.threads(), parts.threads);
        assert_eq!(trace.events(), parts.events);
        assert_eq!(trace.coverage_records(), parts.coverage);
        assert_eq!(trace.steps(), parts.steps);
        let blobs: Vec<&[u8]> = trace.blobs().map(|(_, bytes)| bytes).collect();
        assert_eq!(blobs, parts.blobs);
        assert_eq!(trace.instrumentation(), parts.instrumentation);
        assert_eq!(trace.recorded_diagnostics(), parts.diagnostics);
        let end = trace.end().unwrap();
        assert_eq!(end.totals, parts.totals);
        assert_eq!(trace.statement(), Some(&parts.statement));
        let tags: Vec<Tag> = trace.chunks().iter().map(|chunk| chunk.tag).collect();
        assert_eq!(
            tags,
            [
                Tag::MODS,
                Tag::THRD,
                Tag::EVNT,
                Tag::COVR,
                Tag::STEP,
                Tag::BLOB,
                Tag::INST,
                Tag::DIAG,
                Tag::END
            ]
        );
    }

    #[test]
    fn writer_reproduces_the_golden_byte_for_byte() {
        let parts = golden::parts();
        let mut writer = Writer::new(Vec::new(), &parts.header, Limits::default()).unwrap();
        // Kinds may interleave: each has its own buffer, emitted in tag order.
        writer.event(&parts.events[0]).unwrap();
        writer.module(&parts.modules[0]).unwrap();
        writer.instrumentation(&parts.instrumentation[0]).unwrap();
        writer.thread(&parts.threads[0]).unwrap();
        for event in &parts.events[1..] {
            writer.event(event).unwrap();
        }
        for record in &parts.coverage {
            writer.coverage(*record).unwrap();
        }
        writer.step(&parts.steps[0]).unwrap();
        let digest = writer.blob(parts.blobs[0]).unwrap();
        assert_eq!(digest.to_string(), golden::BLOB_SHA);
        writer.instrumentation(&parts.instrumentation[1]).unwrap();
        writer.diagnostic(&parts.diagnostics[0]).unwrap();
        let bytes = writer.finish(parts.statement).unwrap();
        assert_eq!(bytes.len(), FIXTURE.len());
        assert!(bytes == FIXTURE, "writer output differs from the golden");
    }

    #[test]
    fn format_prefixes_are_registered_and_distinct() {
        // Master plan C10. A new sniffed format registers a distinct prefix here.
        let registry: [(&[u8; 4], &str); 5] = [
            (b"ALTR", ".alrec recovered artifact (recovered.rs)"),
            (b"ALVM", "fixture VM program (fixture_vm.rs)"),
            (
                b"ALTH",
                "static worker frames (aletheia-app static_worker.rs; v2 is ALTH\\x02)",
            ),
            (b"ALTT", ".altrace trace (trace::format)"),
            (b"ALBD", ".albundle run bundle (guest::bundle, T08-M8)"),
        ];
        for (at, (prefix, name)) in registry.iter().enumerate() {
            for (other, other_name) in &registry[at + 1..] {
                assert_ne!(prefix, other, "{name} and {other_name} share a prefix");
            }
        }
        // The sniffers that exist in core accept their own prefix and no other.
        type Sniffer = fn(&[u8]) -> bool;
        let sniffers: [(&[u8; 4], Sniffer); 3] = [
            (b"ALTR", crate::recovered::is_artifact),
            (b"ALVM", crate::fixture_vm::is_artifact),
            (b"ALTT", is_trace),
        ];
        for (own, sniff) in sniffers {
            for (prefix, name) in &registry {
                assert_eq!(sniff(&prefix[..]), prefix == &own, "{name}");
            }
        }
        assert_eq!(&format::MAGIC[..4], registry[3].0);
        // Formats Aletheia also opens never collide with a registered prefix.
        let foreign: [&[u8]; 7] = [
            b"MZ",
            b"MDMP",
            b"\x7fELF",
            b"\xcf\xfa\xed\xfe",
            b"\xd4\xc3\xb2\xa1",
            b"\xa1\xb2\xc3\xd4",
            b"\x0a\x0d\x0d\x0a",
        ];
        for magic in foreign {
            for (prefix, name) in &registry {
                assert!(!prefix.starts_with(magic), "{name}");
            }
        }
    }
}
