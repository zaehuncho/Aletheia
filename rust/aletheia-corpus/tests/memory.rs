//! The two hostile-input memory findings of the T17-P2 review (corpus WP3),
//! measured as real heap allocation through the public API:
//!
//! - the truth envelope must not build a `serde_json::Value` of the whole
//!   document before the typed parse;
//! - `Corpus::load` must not keep every manifest's bytes until the final
//!   digest.
//!
//! Counters kept from the code's own state cannot catch either regression
//! (a value tree built and dropped inside the scan, or a copy of every
//! manifest held next to the reused read buffer, leaves that state as it
//! was), so this test binary installs a counting global allocator that
//! records current and peak live heap bytes. It is the only unsafe code in
//! the crate, it exists only in this integration-test binary, and it does
//! nothing but forward to `std::alloc::System`.
//!
//! The tests in this binary hold [`SERIAL`] for their whole run, so no other
//! test allocates while a measurement is taken.

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use aletheia_corpus::manifest::{Corpus, manifest_digest};
use aletheia_corpus::truth::{Truth, TruthError};

/// `System`, counting the bytes of every live allocation and the highest
/// count reached since the last [`peak_during`] reset.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: `alloc` and `dealloc` hand the caller's layout and pointer to
// `System` unchanged, so every block is allocated and freed by `System` with
// the layout the caller gave, and `System` upholds the `GlobalAlloc`
// contract for them. The bookkeeping touches only atomics: it never
// allocates, never unwinds, and does not affect the returned pointer.
// `realloc` and `alloc_zeroed` keep their default bodies, which call these
// two methods, so a growing block counts as old plus new size while both
// are live, the most a copying reallocation can need.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller meets `GlobalAlloc::alloc`'s preconditions for
        // `layout` (non-zero size), which are `System.alloc`'s as well.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller guarantees `pointer` came from this allocator
        // with `layout`; this allocator got it from `System` with that same
        // layout, which is what `System.dealloc` requires.
        unsafe { System.dealloc(pointer, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Held by every test in this binary, so measurements never overlap with
/// another test's allocations.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `work` and returns its result with the most heap bytes that were
/// live at once during it, above what was live when it started.
fn peak_during<T>(work: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let result = work();
    let peak = PEAK.load(Ordering::Relaxed);
    (result, peak.saturating_sub(base))
}

const MIB: usize = 1 << 20;

/// A hostile truth document of over 3 MiB with its envelope fields last, so
/// a reader must scan past everything to find them: a million one-byte array
/// items (2 MB of text; a `Value` tree of them is 32 bytes per item, over
/// 32 MiB), a 1 MiB string (an owned copy in a value tree), a string of
/// 100 000 escapes (serde_json unescapes it into a scratch buffer that
/// doubles up to 131 072 bytes, the largest allocation the real scan makes),
/// and 60 levels of nesting.
fn hostile_truth(version: u32) -> Vec<u8> {
    const ITEMS: usize = 1_000_000;
    let mut document = String::with_capacity(4 * MIB);
    document.push_str(r#"{"variant":"a@b","functions":["#);
    for index in 0..ITEMS {
        if index > 0 {
            document.push(',');
        }
        document.push('0');
    }
    document.push_str(r#"],"blob":""#);
    document.push_str(&"x".repeat(MIB));
    document.push_str(r#"","escaped":""#);
    document.push_str(&"\\u0041".repeat(100_000));
    document.push_str(r#"","nested":"#);
    document.push_str(&"[{\"a\":".repeat(60));
    document.push('0');
    document.push_str(&"}]".repeat(60));
    document.push_str(&format!(
        r#","format":"aletheia.truth","version":{version}}}"#
    ));
    document.into_bytes()
}

#[test]
fn a_hostile_truth_document_is_refused_by_the_typed_parse_at_its_first_item() {
    let _serial = serial();
    let bytes = hostile_truth(1);
    let error = Truth::from_slice(&bytes, Path::new("hostile/truth.json")).unwrap_err();
    // The envelope scan found `format` and `version` after everything else,
    // so the typed parse ran. It refused the first item and reported where,
    // which serde_json does only when it parses the text itself: a typed
    // parse of a value tree has no position.
    let TruthError::Invalid { message, .. } = &error else {
        panic!("expected a typed refusal, got {error}");
    };
    assert!(
        message.ends_with("at line 1 column 31"),
        "the typed parse did not read the bytes: {message}"
    );
}

#[test]
fn the_same_document_with_a_wrong_envelope_is_refused_before_the_typed_parse() {
    let _serial = serial();
    let bytes = hostile_truth(2);
    let error = Truth::from_slice(&bytes, Path::new("hostile/truth.json")).unwrap_err();
    assert_eq!(error.code(), "wrong_version", "{error}");
}

/// Bytes of each padded program manifest, just under the 1 MiB manifest
/// limit.
const PADDED: usize = 1_000_000;

/// A throwaway repository tree under the system temp directory, removed on
/// drop (also when an assertion fails).
struct TempTree(PathBuf);

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Sixteen program manifests of [`PADDED`] bytes each (trailing whitespace,
/// which JSON allows, pads them) and one recipe. Returns the tree, the
/// digest of all its manifests hashed together, and the program count.
fn padded_corpus() -> (TempTree, String, usize) {
    const PROGRAMS: usize = 16;
    let tree = TempTree(
        std::env::temp_dir().join(format!("aletheia-corpus-memory-{}", std::process::id())),
    );
    let _ = fs::remove_dir_all(&tree.0);
    fs::create_dir_all(tree.0.join("src")).unwrap();
    fs::create_dir_all(tree.0.join("test-corpus/recipes")).unwrap();
    fs::write(tree.0.join("src/a.c"), "int a(void) { return 1; }\n").unwrap();
    let recipe = serde_json::json!({
        "format": "aletheia.recipe", "version": 1, "id": "r", "tier": "A",
        "target": {"format": "pe", "arch": "x64"},
        "toolchain": {"kind": "msvc", "min_version": "14.44", "flags": ["/O2"]},
        "deterministic": true, "produces_pdb": false, "needs_network": false,
    });
    let recipe = serde_json::to_vec(&recipe).unwrap();
    fs::write(tree.0.join("test-corpus/recipes/r.json"), &recipe).unwrap();
    let mut entries = vec![("test-corpus/recipes/r.json".to_owned(), recipe)];
    for index in 0..PROGRAMS {
        let id = format!("p{index:02}");
        let program = serde_json::json!({
            "format": "aletheia.program", "version": 1, "id": id, "license": "MIT",
            "language": "c", "sources": ["src/a.c"], "execution": "none",
            "exports": [], "recipes": ["r"],
        });
        let mut bytes = serde_json::to_vec(&program).unwrap();
        bytes.resize(PADDED, b' ');
        let dir = tree.0.join("test-corpus/programs").join(&id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("program.json"), &bytes).unwrap();
        entries.push((format!("test-corpus/programs/{id}/program.json"), bytes));
    }
    let digest = manifest_digest(&mut entries);
    (tree, digest, PROGRAMS)
}

/// Both memory findings, measured one after the other while [`SERIAL`] is
/// held.
#[test]
fn hostile_inputs_stay_within_their_memory_bounds() {
    let _serial = serial();

    // (a) The truth envelope. The real scan keeps at most 256 bytes of text
    // per envelope field and otherwise allocates only serde_json's scratch
    // buffer for one unescaped string at a time; the typed parse then
    // refuses the first array item. The measured peak is 196 608 bytes: the
    // scratch buffer's last doubling, from 65 536 to 131 072 bytes, while
    // both blocks are live. Each piece of a value tree reaches the bound on
    // its own: the 1 MiB string copy, and the array's 32 MiB of items. A
    // 1 MiB bound is therefore over five times what the real code needs and
    // far below what a value tree needs, for a document of over 3 MiB.
    const TRUTH_PEAK_BOUND: usize = MIB;
    for version in [1, 2] {
        let bytes = hostile_truth(version);
        assert!(bytes.len() > 3 * MIB, "{}", bytes.len());
        let (refused, peak) =
            peak_during(|| Truth::from_slice(&bytes, Path::new("hostile/truth.json")).is_err());
        assert!(refused, "the hostile document was accepted");
        println!(
            "truth envelope, version {version}: {} document bytes, peak {peak} live bytes",
            bytes.len()
        );
        assert!(
            peak < TRUTH_PEAK_BOUND,
            "parsing a {}-byte truth document peaked at {peak} live heap bytes",
            bytes.len()
        );
    }

    // (b) `Corpus::load`. The real load reads every manifest into one
    // buffer of exactly one manifest's size (`PADDED` bytes) and feeds the
    // digest as it reads; besides that buffer it holds only the parsed
    // manifests and their paths (the measured peak is 1 012 049 bytes, so
    // about 12 KB besides the buffer). Holding every
    // manifest until the digest needs 16 x `PADDED` bytes, and holding even
    // two at once needs 2 x `PADDED`, so the bound is 2 x `PADDED`: one
    // manifest plus room for the parsed corpus, never a second manifest.
    const LOAD_PEAK_BOUND: usize = 2 * PADDED;
    let (tree, expected_digest, programs) = padded_corpus();
    let (corpus, peak) = peak_during(|| Corpus::load(&tree.0).unwrap());
    println!("corpus load, {programs} x {PADDED}-byte manifests: peak {peak} live bytes");
    assert_eq!(corpus.programs().len(), programs);
    // The streamed digest equals the digest of all the files hashed
    // together.
    assert_eq!(corpus.manifest_sha256(), expected_digest);
    assert!(
        peak >= PADDED,
        "the load did not read a manifest ({peak} bytes)"
    );
    assert!(
        peak < LOAD_PEAK_BOUND,
        "loading {programs} manifests of {PADDED} bytes peaked at {peak} live heap bytes"
    );
}
