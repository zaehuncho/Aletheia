"""Project model + JSON persistence for Aletheia -- the document behind an editor window.

A :class:`Project` gathers the outputs of the existing analyzer modules for ONE
input file into a single mutable model, adds a small user-annotation layer
(comments + renames/labels), and can save/load itself to a JSON project file.
There is no new analysis logic here: every field is produced by a module under
``aletheia/`` (``pe``, ``detect``, ``disasm``, ``extract``, ``signatures``,
``imports``, ``behavior``, ``unpack``); this module is pure data plumbing over
what they return.

--------------------------------------------------------------------------------
What ROUND-TRIPS through JSON vs what is RECOMPUTED
--------------------------------------------------------------------------------
Persisted verbatim (survive save -> load):

* ``path`` and ``binary_sha256`` -- the file identity. ``from_pe`` hashes the
  bytes read at analysis start; subsequent saves preserve that identity even if
  the path changes on disk. A manually constructed project captures its identity
  on first serialization. ``binary_matches`` reports the current comparison.
* ``functions`` -- the recovered :class:`Function` partition (JSON-safe ints/strs).
* ``comments`` / ``labels`` -- the user-annotation layer.
* ``errors`` -- analyzer failures, including a permanent ``analysis_identity``
  finding if path-only analysis observed changed bytes.
* ``imports`` -- :class:`ResolvedImport` rows (all scalar fields).
* ``behavior`` -- :class:`BehaviorEvent` rows (its ``args`` is already a
  str->str dict, i.e. JSON-native).
* ``signatures`` -- :class:`Match` rows. Each hit's matched *bytes* are stored
  base64-encoded (bytes are not JSON types) and decoded back on load.
* ``strings`` -- :class:`FoundString` rows.
* ``resources`` -- :class:`ResourceEntry` rows. SEE the resource-bytes note below.
* ``unpack`` -- :class:`UnpackResult`, MINUS its ``dump: bytes`` field. The raw
  dumped image is intentionally NOT written into the JSON (it can be tens of MB
  of binary); instead its length is recorded as ``dump_size`` for reference, and
  on load ``unpack.dump`` comes back as ``None``. The project retains the
  referenced length across subsequent saves without retaining those bytes.

NOT persisted -- recomputed on demand with ``refresh_pe()``:

* ``pe`` (:class:`PEInfo`) -- carries parsed structure best re-derived from the
  live file; cheap to re-parse.
* ``verdict`` (:class:`Verdict`) -- cheap to redo from ``pe`` + raw bytes.

After ``load``/``from_json`` both ``pe`` and ``verdict`` are ``None`` until the
caller calls ``refresh_pe()`` (which repopulates both).

--------------------------------------------------------------------------------
Resource-bytes decision
--------------------------------------------------------------------------------
:class:`ResourceEntry` does NOT carry any raw resource data -- it is pure
metadata: ``type``/``name``/``lang`` plus the leaf's declared ``rva``/``size``
and the file ``offset`` the RVA maps to. There are therefore no data bytes to
either base64 or drop; we keep the whole record (offset + size + labels)
verbatim. (Had it carried bytes, they would have been dropped in favour of
offset+size, matching the ``unpack.dump`` policy -- the raw payload is
re-readable from the file, the JSON stays small.)

--------------------------------------------------------------------------------
Function-partition imperfection (stated honestly)
--------------------------------------------------------------------------------
Recovering functions from a stripped binary is a well-known heuristic. Starts are
taken as the PE entry plus every direct CALL target (exactly the set
``signatures.identify_in_pe`` uses). Each function's extent is a *straight-line*
walk from its start to the first unconditional terminator (``ret`` / ``jmp``), the
next function start, or an address gap -- whichever comes first. This is a
"good-enough" partition: it does not chase conditional-branch bodies that jump
forward past a terminator, tail-call merges are approximate, and an unmapped call
target (its trace never decoded) yields no function at all rather than a
zero-size stub. It is deliberately conservative -- it records what is clean.
"""
from __future__ import annotations

import base64
import bisect
import enum
import hashlib
import json
import os
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import MISSING, asdict, dataclass, field, fields, is_dataclass
from functools import lru_cache
from types import UnionType
from typing import Dict, List, Optional, Union, get_args, get_origin, get_type_hints

# Import MODULES (not names) so callers/tests can monkeypatch e.g.
# ``aletheia.detect.analyze`` and have from_pe pick up the patched function.
from aletheia import detect, disasm, extract, pe, signatures
from aletheia.behavior import BehaviorEvent
from aletheia.detect import Verdict
from aletheia.extract import FoundString, ResourceEntry
from aletheia.imports import ResolvedImport
from aletheia.pe import PEInfo
from aletheia.signatures import Match
from aletheia.unpack import UnpackResult

SCHEMA_VERSION = 1
# Project JSON is metadata, not a binary dump. Bounds apply before JSON parsing
# and before saving; optional schema-1 collections may still be omitted.
MAX_PROJECT_BYTES = 64 * 1024 * 1024
MAX_PROJECT_RECORDS = 1_000_000
MAX_BINARY_BYTES = 128 * 1024 * 1024


# ===========================================================================
# model dataclasses
# ===========================================================================
@dataclass
class Function:
    """One recovered function. ``end`` is exclusive; ``size == end - start``.
    ``source`` records how it was discovered/named: ``"disasm"`` (a call target
    with no better name), ``"signature"`` (a FLIRT-style id hit), ``"entry"`` (the
    PE entry point), or ``"user"`` (added via :meth:`Project.add_function`)."""
    start: int
    end: int
    name: str
    basic_blocks: List[int] = field(default_factory=list)   # block start addrs
    xrefs_to: List[int] = field(default_factory=list)        # callers
    xrefs_from: List[int] = field(default_factory=list)      # outgoing targets
    size: int = 0
    source: str = "disasm"


@dataclass
class Comment:
    addr: int
    text: str
    author: str = "user"


@dataclass
class Label:
    addr: int
    name: str


@dataclass
class ArtifactSummary:
    n_strings: int
    n_resources: int
    n_signatures: int
    n_imports: int
    n_behavior_events: int
    oep: Optional[int]


# ===========================================================================
# helpers
# ===========================================================================
def _encode(obj):
    """JSON helper: turn a dataclass INSTANCE into a dict via ``asdict``; leave
    plain JSON-native values untouched. Used for the fields whose dataclasses are
    already JSON-safe (functions, comments, labels, imports, behavior, strings,
    resources). The byte-bearing dataclasses (Match, UnpackResult) get bespoke
    encoders below."""
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    return obj


class _BinaryCheckDeferred(ValueError):
    """The identity is unmeasured, rather than measured and mismatching."""


def _check_binary_metadata(metadata) -> None:
    if not stat.S_ISREG(metadata.st_mode):
        raise _BinaryCheckDeferred("the binary path is not a regular file")
    if metadata.st_size > MAX_BINARY_BYTES:
        raise _BinaryCheckDeferred(f"binary exceeds the {MAX_BINARY_BYTES}-byte identity/read limit")


@contextmanager
def _bounded_binary_file(path: str):
    # Inspect before open so ordinary named pipes/devices are never opened.
    # Recheck the opened handle to detect replacement between stat and open.
    _check_binary_metadata(os.stat(path))
    with open(path, "rb") as fh:
        _check_binary_metadata(os.fstat(fh.fileno()))
        yield fh


def _read_binary_bytes(path: str) -> bytes:
    with _bounded_binary_file(path) as fh:
        raw = fh.read(MAX_BINARY_BYTES + 1)
    if len(raw) > MAX_BINARY_BYTES:
        raise _BinaryCheckDeferred("binary grew beyond the identity/read limit")
    return raw


def _sha256_file(path: str) -> Optional[str]:
    """Bounded regular-file SHA-256; missing files return None, limits defer."""
    try:
        h = hashlib.sha256()
        size = 0
        with _bounded_binary_file(path) as fh:
            while True:
                chunk = fh.read(min(1 << 16, MAX_BINARY_BYTES + 1 - size))
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_BINARY_BYTES:
                    raise _BinaryCheckDeferred("binary grew beyond the identity/read limit")
                h.update(chunk)
        return h.hexdigest()
    except _BinaryCheckDeferred:
        raise
    except (OSError, ValueError):
        return None


def _invalid(location: str, message: str):
    raise ValueError(f"invalid project {location}: {message}")


def _object(value, location: str) -> dict:
    if not isinstance(value, dict):
        _invalid(location, "expected an object")
    return value


def _array(value, location: str) -> list:
    if not isinstance(value, list):
        _invalid(location, "expected an array")
    if len(value) > MAX_PROJECT_RECORDS:
        _invalid(location, f"exceeds {MAX_PROJECT_RECORDS} records")
    return value


def _validate_value(value, annotation, location: str) -> None:
    """Validate persisted dataclass field shapes, without coercing scalars."""
    origin = get_origin(annotation)
    arguments = get_args(annotation)
    if origin in (Union, UnionType):
        if value is None and type(None) in arguments:
            return
        options = [option for option in arguments if option is not type(None)]
        if len(options) == 1:
            _validate_value(value, options[0], location)
            return
    if origin is list:
        for index, item in enumerate(_array(value, location)):
            _validate_value(item, arguments[0], f"{location}[{index}]")
        return
    if origin is dict:
        record = _object(value, location)
        if len(record) > MAX_PROJECT_RECORDS:
            _invalid(location, f"exceeds {MAX_PROJECT_RECORDS} records")
        for key, item in record.items():
            _validate_value(key, arguments[0], f"{location} key")
            _validate_value(item, arguments[1], f"{location}[{key!r}]")
        return
    if isinstance(annotation, type) and issubclass(annotation, enum.Enum):
        # Schema 1 stored Purpose as a string, including caller-defined tags.
        # Keep that backwards compatibility rather than forcing an enum value.
        _validate_value(value, str, location)
        return
    if annotation in (int, bool, str):
        if type(value) is not annotation:
            _invalid(location, f"expected {annotation.__name__}")
        return
    _invalid(location, "unsupported field shape")


@lru_cache(maxsize=None)
def _record_schema(cls):
    descriptors = fields(cls)
    return (
        {descriptor.name for descriptor in descriptors},
        {descriptor.name for descriptor in descriptors
         if descriptor.default is MISSING and descriptor.default_factory is MISSING},
        get_type_hints(cls),
    )


def _record(cls, value, location: str):
    record = _object(value, location)
    allowed, required, annotations = _record_schema(cls)
    missing = required - record.keys()
    unexpected = record.keys() - allowed
    if missing:
        _invalid(location, f"missing fields: {', '.join(sorted(missing))}")
    if unexpected:
        _invalid(location, f"unexpected fields: {', '.join(sorted(unexpected))}")
    for key, item in record.items():
        _validate_value(item, annotations[key], f"{location}.{key}")
    return cls(**record)


def _project_text_size(text: str) -> None:
    if not isinstance(text, str):
        _invalid("JSON", "expected a string")
    if len(text) > MAX_PROJECT_BYTES:
        _invalid("JSON", f"exceeds {MAX_PROJECT_BYTES} bytes")
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("invalid project JSON: not valid UTF-8 text") from exc
    if size > MAX_PROJECT_BYTES:
        _invalid("JSON", f"exceeds {MAX_PROJECT_BYTES} bytes")


def _match_to_dict(m: Match) -> dict:
    return {
        "rule_name": m.rule_name,
        "tags": list(m.tags),
        "strings": [[pid, off, base64.b64encode(b).decode("ascii")]
                    for (pid, off, b) in m.strings],
    }


def _match_from_dict(d: dict, location: str = "signatures") -> Match:
    d = _object(d, location)
    if "rule_name" not in d:
        _invalid(location, "missing field: rule_name")
    _validate_value(d["rule_name"], str, f"{location}.rule_name")
    tags = _array(d.get("tags", []), f"{location}.tags")
    for index, tag in enumerate(tags):
        _validate_value(tag, str, f"{location}.tags[{index}]")
    strings = []
    for index, item in enumerate(_array(d.get("strings", []), f"{location}.strings")):
        item_location = f"{location}.strings[{index}]"
        row = _array(item, item_location)
        if len(row) != 3:
            _invalid(item_location, "expected [pattern_id, offset, base64_bytes]")
        pid, off, encoded = row
        _validate_value(pid, str, f"{item_location}[0]")
        _validate_value(off, int, f"{item_location}[1]")
        _validate_value(encoded, str, f"{item_location}[2]")
        try:
            matched = base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise ValueError(f"invalid project {item_location}[2]: invalid base64") from exc
        strings.append((pid, off, matched))
    return Match(
        rule_name=d["rule_name"],
        tags=tuple(tags),
        strings=strings,
    )


def _unpack_to_dict(u: UnpackResult, referenced_dump_size: int = 0) -> dict:
    # Drop the raw dump bytes; keep only its length as a reference.
    return {
        "detected": u.detected,
        "oep": u.oep,
        "main_base": u.main_base,
        "exit_code": u.exit_code,
        "dump_size": len(u.dump) if u.dump is not None else referenced_dump_size,
    }


def _unpack_from_dict(d: dict) -> UnpackResult:
    # dump is never persisted -> comes back None. Project retains dump_size as
    # a separate metadata reference, not as a public UnpackResult field.
    d = _object(d, "unpack")
    if "detected" not in d:
        _invalid("unpack", "missing field: detected")
    for name, annotation in (("detected", bool), ("oep", Optional[int]),
                             ("main_base", int), ("exit_code", Optional[int]),
                             ("dump_size", int)):
        if name in d:
            _validate_value(d[name], annotation, f"unpack.{name}")
    if d.get("dump_size", 0) < 0:
        _invalid("unpack.dump_size", "expected a nonnegative byte length")
    return UnpackResult(
        detected=d["detected"],
        oep=d.get("oep"),
        main_base=d.get("main_base", 0),
        exit_code=d.get("exit_code"),
        dump=None,
    )


def _function_extent(by_addr: Dict[int, "disasm.Instruction"], start: int,
                     boundaries: set):
    """Straight-line walk from ``start``: stop at the first ret / unconditional
    jmp, at another function start (``boundaries``), or at an address gap. Returns
    ``(end_exclusive, [addrs of the instructions walked])``."""
    addr = start
    end = start
    body: List[int] = []
    while addr in by_addr:
        ins = by_addr[addr]
        body.append(addr)
        end = ins.end
        if ins.is_ret or ins.is_jmp:          # unconditional terminator
            break
        nxt = ins.end
        if nxt != start and nxt in boundaries:  # reached the next function
            break
        if nxt not in by_addr:                 # gap / end of decoded stream
            break
        addr = nxt
    return end, body


def _name_for(start: int, entry: int, names: Dict[int, str]):
    """(name, source) for a function start. Signature id wins, then the PE entry,
    then a synthetic ``sub_<addr>``. A user rename overrides this later."""
    if start in names:
        return names[start], "signature"
    if start == entry:
        return "entry", "entry"
    return f"sub_{start:x}", "disasm"


# ===========================================================================
# the Project
# ===========================================================================
class Project:
    """The analysis model for one input file (see the module docstring)."""

    def __init__(self, path: str) -> None:
        self.path: str = path
        self.pe: Optional[PEInfo] = None
        self.verdict: Optional[Verdict] = None
        self.functions: Dict[int, Function] = {}
        self.strings: List[FoundString] = []
        self.resources: List[ResourceEntry] = []
        self.signatures: List[Match] = []          # byte-pattern matches
        self.imports: List[ResolvedImport] = []    # empty until attach_imports
        self.behavior: List[BehaviorEvent] = []    # empty until attach_behavior
        self.unpack: Optional[UnpackResult] = None  # None until attach_unpack
        self._unpack_dump_size = 0  # persisted reference only, never raw bytes
        self.comments: Dict[int, Comment] = {}
        self.labels: Dict[int, Label] = {}
        self.errors: Dict[str, str] = {}
        self.binary_sha256: Optional[str] = None
        self.binary_matches: Optional[bool] = None
        self._identity_captured = False
        # In-memory only (never persisted): the raw disasm result, so
        # add_function() can cheaply fill blocks/xrefs for a user-supplied start.
        self._disasm: Optional["disasm.DisasmResult"] = None

    # -- construction from the analyzers -----------------------------------
    @classmethod
    def from_pe(cls, path: str) -> "Project":
        """Run every static analyzer over ``path`` and wrap the results. Each
        analyzer is isolated in try/except so one failure records itself on
        ``self.errors`` (keyed by stage) without torpedoing the rest. The initial
        bytes establish ``binary_sha256``. Path-only analyzers can observe file
        changes; a final integrity comparison marks detected changes as partial
        instead of changing the identity to the replacement file. A matching
        final hash does not prove the path stayed unchanged between stages.
        The initial read is regular-file/size bounded. Optional path-only
        analyzers retain their own input/resource policies and can still observe
        later file changes; this is not a fully snapshot-backed Python pipeline.
        """
        proj = cls(path)
        proj._identity_captured = True

        try:
            raw = _read_binary_bytes(path)
            proj.binary_sha256 = hashlib.sha256(raw).hexdigest()
        except _BinaryCheckDeferred as exc:
            proj.errors["read"] = str(exc)
            proj._update_binary_match(None, deferred=str(exc))
            return proj
        except (OSError, ValueError) as exc:
            raw = b""
            proj.errors["read"] = repr(exc)

        try:
            proj.pe = pe.parse_bytes(raw)
        except Exception as exc:                    # noqa: BLE001
            proj.errors["pe"] = repr(exc)

        try:
            if proj.pe is not None:
                proj.verdict = detect.analyze(proj.pe, raw)
        except Exception as exc:                    # noqa: BLE001
            proj.errors["verdict"] = repr(exc)

        try:
            ex = extract.extract_all(path)
            proj.strings = list(ex.strings)
            proj.resources = list(ex.resources)
        except Exception as exc:                    # noqa: BLE001
            proj.errors["extract"] = repr(exc)

        try:
            proj.signatures = list(signatures.scan_pe(path))
        except Exception as exc:                    # noqa: BLE001
            proj.errors["signatures"] = repr(exc)

        dis = None
        try:
            dis = disasm.disasm_pe(path)
        except Exception as exc:                    # noqa: BLE001
            proj.errors["disasm"] = repr(exc)

        names: Dict[int, str] = {}
        try:
            if proj.pe is not None and dis is not None:
                names = signatures.identify_known_libraries(raw, proj.pe, dis)
        except Exception as exc:                    # noqa: BLE001
            proj.errors["identify"] = repr(exc)

        if dis is not None:
            proj._disasm = dis
            proj._build_functions(dis, names)

        proj._check_binary_identity()
        if proj.binary_sha256 is not None and not proj.binary_matches:
            proj.errors["analysis_identity"] = (
                "binary changed or became unreadable during analysis; "
                "results may be partial or inconsistent; reanalyze the file"
            )
        return proj

    def _build_functions(self, dis: "disasm.DisasmResult",
                         names: Dict[int, str]) -> None:
        by_addr = dis.instructions
        entry = dis.entry
        call_targets = {ins.target for ins in by_addr.values()
                        if ins.is_call and ins.target is not None}
        starts = sorted(s for s in ({entry} | call_targets) if s in by_addr)
        boundaries = set(starts)
        for s in starts:
            end, body = _function_extent(by_addr, s, boundaries)
            bbs = sorted(b.start for b in dis.blocks if s <= b.start < end)
            xfrom = sorted({by_addr[a].target for a in body
                            if by_addr[a].target is not None})
            xto = list(dis.xrefs.get(s, []))
            name, source = _name_for(s, entry, names)
            self.functions[s] = Function(
                start=s, end=end, name=name, basic_blocks=bbs,
                xrefs_to=xto, xrefs_from=xfrom, size=end - s, source=source)

    # -- lookups ------------------------------------------------------------
    def function_at(self, addr: int) -> Optional[Function]:
        """The function whose ``[start, end)`` contains ``addr`` (bisect on the
        sorted starts). ``None`` if ``addr`` precedes every function or falls in
        a gap between two functions."""
        starts = sorted(self.functions)
        if not starts:
            return None
        i = bisect.bisect_right(starts, addr) - 1
        if i < 0:
            return None
        fn = self.functions[starts[i]]
        return fn if fn.start <= addr < fn.end else None

    def label_for(self, addr: int) -> Optional[str]:
        """A user :class:`Label` wins; else the :class:`Function` name if ``addr``
        is a function start; else ``None``."""
        if addr in self.labels:
            return self.labels[addr].name
        if addr in self.functions:
            return self.functions[addr].name
        return None

    # -- annotation layer ---------------------------------------------------
    def rename(self, addr: int, name: str) -> None:
        """Set/replace the :class:`Label` at ``addr``; if ``addr`` is a function
        start, also update that :class:`Function`'s name (its ``source`` provenance
        is left intact -- the label is the user override that ``label_for`` returns
        first)."""
        self.labels[addr] = Label(addr=addr, name=name)
        if addr in self.functions:
            self.functions[addr].name = name

    def comment(self, addr: int, text: str) -> None:
        self.comments[addr] = Comment(addr=addr, text=text)

    def remove_comment(self, addr: int) -> None:
        self.comments.pop(addr, None)

    def add_function(self, start: int, name: Optional[str] = None) -> None:
        """Record a user-declared function at ``start`` (``source="user"``). Does
        NOT re-run disassembly; if the in-memory ``DisasmResult`` from ``from_pe``
        is still around and ``start`` was decoded, its basic blocks / xrefs are
        filled cheaply, otherwise they are left empty."""
        end, bbs, xto, xfrom = start, [], [], []
        dis = self._disasm
        if dis is not None and start in dis.instructions:
            boundaries = set(self.functions) | {start}
            end, body = _function_extent(dis.instructions, start, boundaries)
            bbs = sorted(b.start for b in dis.blocks if start <= b.start < end)
            xfrom = sorted({dis.instructions[a].target for a in body
                            if dis.instructions[a].target is not None})
            xto = list(dis.xrefs.get(start, []))
        self.functions[start] = Function(
            start=start, end=end, name=name or f"sub_{start:x}",
            basic_blocks=bbs, xrefs_to=xto, xrefs_from=xfrom,
            size=end - start, source="user")

    # -- attach dynamic-layer artifacts ------------------------------------
    def attach_imports(self, imports: List[ResolvedImport]) -> None:
        self.imports = list(imports)

    def attach_behavior(self, events: List[BehaviorEvent]) -> None:
        self.behavior = list(events)

    def attach_unpack(self, result: UnpackResult) -> None:
        self.unpack = result
        self._unpack_dump_size = len(result.dump) if result.dump is not None else 0

    # -- summary ------------------------------------------------------------
    def summary(self) -> ArtifactSummary:
        return ArtifactSummary(
            n_strings=len(self.strings),
            n_resources=len(self.resources),
            n_signatures=len(self.signatures),
            n_imports=len(self.imports),
            n_behavior_events=len(self.behavior),
            oep=self.unpack.oep if self.unpack else None,
        )

    # -- persistence --------------------------------------------------------
    def _update_binary_match(self, current: Optional[str], *, deferred: Optional[str] = None) -> None:
        if deferred is not None:
            self.binary_matches = None
            self.errors["binary"] = f"binary identity check deferred: {deferred}"
            return
        self.binary_matches = (
            current is not None and self.binary_sha256 is not None
            and current == self.binary_sha256
        )
        if self.binary_sha256 is None:
            self.errors["binary"] = "project has no recorded binary identity; reanalyze the file"
        elif current is None:
            self.errors["binary"] = f"binary file missing/unreadable: {self.path!r}"
        elif not self.binary_matches:
            self.errors["binary"] = "binary differs from the analyzed bytes; reanalyze the file"
        else:
            self.errors.pop("binary", None)

    def _check_binary_identity(self, *, capture: bool = False) -> None:
        if self._identity_captured and self.binary_sha256 is None:
            self._update_binary_match(None)
            return
        try:
            current = _sha256_file(self.path)
        except _BinaryCheckDeferred as exc:
            if capture:
                self._identity_captured = True
            self._update_binary_match(None, deferred=str(exc))
            return
        if capture and not self._identity_captured:
            if self.binary_sha256 is None:
                self.binary_sha256 = current
            self._identity_captured = True
        self._update_binary_match(current)

    def to_json(self) -> str:
        """Serialize schema-1 metadata without relabeling existing analysis.

        ``from_pe`` and loaded projects retain their recorded SHA-256, including
        an explicitly unknown identity. A manually constructed project captures
        its identity once on first serialization. ``binary_matches`` and the
        ``binary`` error record reflect whether the live path still matches.
        Projects exceeding :data:`MAX_PROJECT_BYTES` raise :class:`ValueError`.
        Captured null identities never read the path. Known identities beyond
        the regular-file/read budget remain unmeasured (binary_matches=None).
        """
        self._check_binary_identity(capture=True)
        payload = {
            "schema_version": SCHEMA_VERSION,
            "path": self.path,
            "binary_sha256": self.binary_sha256,
            "errors": dict(self.errors),
            "functions": [_encode(f) for f in self.functions.values()],
            "comments": [_encode(c) for c in self.comments.values()],
            "labels": [_encode(l) for l in self.labels.values()],
            "imports": [_encode(i) for i in self.imports],
            "behavior": [_encode(e) for e in self.behavior],
            "signatures": [_match_to_dict(m) for m in self.signatures],
            "strings": [_encode(s) for s in self.strings],
            "resources": [_encode(r) for r in self.resources],
            "unpack": _unpack_to_dict(self.unpack, self._unpack_dump_size) if self.unpack else None,
        }
        result = json.dumps(payload, indent=2)
        _project_text_size(result)
        return result

    def save(self, path: str) -> None:
        """Flush a same-directory temporary file, then atomically replace
        ``path``. Serialization, write, flush, or replacement failures leave an
        existing project intact and remove the temporary file. The destination
        directory must already exist; concurrent successful saves are last-win.
        """
        serialized = self.to_json()
        destination = os.path.abspath(os.fspath(path))
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", newline="\n", delete=False,
                dir=os.path.dirname(destination),
                prefix=f".{os.path.basename(destination)}.", suffix=".tmp",
            ) as fh:
                temporary = fh.name
                fh.write(serialized)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(temporary, destination)
            temporary = None
        finally:
            if temporary is not None:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass

    @classmethod
    def from_json(cls, s: str) -> "Project":
        """Rebuild a Project from a JSON string. ``pe`` and ``verdict`` are left
        ``None`` (call :meth:`refresh_pe`). Sets ``binary_matches`` by comparing
        the stored hash against the current file at ``path``. Requires schema 1;
        omitted optional collections retain their defaults and unknown top-level
        extension keys remain compatible. Invalid versions, field shapes, or
        oversized metadata raise contextual :class:`ValueError`.
        Unknown identities skip binary I/O; budget/nonregular exclusions defer
        known-identity verification rather than reporting a false mismatch.
        """
        _project_text_size(s)
        try:
            d = json.loads(s, parse_constant=lambda constant: _invalid("JSON", f"invalid constant {constant}"))
        except (ValueError, RecursionError) as exc:
            raise ValueError(f"invalid project JSON: {exc}") from exc
        d = _object(d, "root")
        version = d.get("schema_version")
        if type(version) is not int or version != SCHEMA_VERSION:
            _invalid("schema_version", f"expected supported version {SCHEMA_VERSION}")
        binary_path = d.get("path", "")
        _validate_value(binary_path, str, "path")
        if "\x00" in binary_path:
            _invalid("path", "contains a NUL character")
        digest = d.get("binary_sha256")
        if digest is not None:
            _validate_value(digest, str, "binary_sha256")
            if len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
                _invalid("binary_sha256", "expected 64 hexadecimal characters or null")
            digest = digest.lower()
        proj = cls(binary_path)
        proj.binary_sha256 = digest
        proj._identity_captured = True
        _validate_value(d.get("errors", {}), Dict[str, str], "errors")
        proj.errors = dict(d.get("errors", {}))

        proj.functions = {}
        for index, fd in enumerate(_array(d.get("functions", []), "functions")):
            location = f"functions[{index}]"
            fn = _record(Function, fd, location)
            if fn.start < 0:
                _invalid(f"{location}.start", "expected a nonnegative address")
            if fn.end < fn.start:
                _invalid(f"{location}.end", "must not precede start")
            if "size" not in fd:
                fn.size = fn.end - fn.start
            elif fn.size != fn.end - fn.start:
                _invalid(f"{location}.size", "must equal end minus start")
            for name in ("basic_blocks", "xrefs_to", "xrefs_from"):
                for item_index, address in enumerate(getattr(fn, name)):
                    if address < 0:
                        _invalid(f"{location}.{name}[{item_index}]", "expected a nonnegative address")
            if fn.start in proj.functions:
                _invalid(location, "duplicate function start")
            proj.functions[fn.start] = fn

        proj.comments = {}
        for index, cd in enumerate(_array(d.get("comments", []), "comments")):
            c = _record(Comment, cd, f"comments[{index}]")
            if c.addr < 0:
                _invalid(f"comments[{index}].addr", "expected a nonnegative address")
            if c.addr in proj.comments:
                _invalid(f"comments[{index}]", "duplicate comment address")
            proj.comments[c.addr] = c

        proj.labels = {}
        for index, ld in enumerate(_array(d.get("labels", []), "labels")):
            lab = _record(Label, ld, f"labels[{index}]")
            if lab.addr < 0:
                _invalid(f"labels[{index}].addr", "expected a nonnegative address")
            if lab.addr in proj.labels:
                _invalid(f"labels[{index}]", "duplicate label address")
            proj.labels[lab.addr] = lab

        for name, record_type in (("imports", ResolvedImport), ("behavior", BehaviorEvent),
                                  ("strings", FoundString), ("resources", ResourceEntry)):
            rows = _array(d.get(name, []), name)
            setattr(proj, name, [_record(record_type, row, f"{name}[{index}]")
                                 for index, row in enumerate(rows)])
        proj.signatures = [_match_from_dict(row, f"signatures[{index}]")
                           for index, row in enumerate(_array(d.get("signatures", []), "signatures"))]
        up = d.get("unpack")
        proj.unpack = _unpack_from_dict(up) if up is not None else None
        proj._unpack_dump_size = up.get("dump_size", 0) if up is not None else 0

        # binary integrity check against the current file on disk
        proj._check_binary_identity()
        return proj

    @classmethod
    def load(cls, path: str) -> "Project":
        """Load at most :data:`MAX_PROJECT_BYTES` of UTF-8 project metadata.
        File I/O errors remain :class:`OSError`; malformed contents produce a
        :class:`ValueError` containing the project-file context.
        """
        with open(path, "rb") as fh:
            serialized = fh.read(MAX_PROJECT_BYTES + 1)
        if len(serialized) > MAX_PROJECT_BYTES:
            raise ValueError(f"invalid project {path!r}: exceeds {MAX_PROJECT_BYTES} bytes")
        try:
            return cls.from_json(serialized.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError(f"invalid project {path!r}: {exc}") from exc

    # -- recompute the non-persisted fields --------------------------------
    def refresh_pe(self) -> None:
        """Repopulate headers and verdict from the same identity-checked bytes.
        A missing, changed, or previously unidentified binary raises
        :class:`ValueError` without replacing existing analysis. Reanalyze with
        :meth:`from_pe` to intentionally switch to changed bytes.
        """
        if self._identity_captured and self.binary_sha256 is None:
            self._update_binary_match(None)
            raise ValueError(f"cannot refresh project: {self.errors['binary']}")
        try:
            raw = _read_binary_bytes(self.path)
        except _BinaryCheckDeferred as exc:
            self._update_binary_match(None, deferred=str(exc))
            raise ValueError(f"cannot refresh project: {self.errors['binary']}") from exc
        except (OSError, ValueError) as exc:
            self._update_binary_match(None)
            raise ValueError(f"cannot refresh project: {self.errors['binary']}") from exc
        current = hashlib.sha256(raw).hexdigest()
        if not self._identity_captured:
            if self.binary_sha256 is None:
                self.binary_sha256 = current
            self._identity_captured = True
        self._update_binary_match(current)
        if not self.binary_matches:
            raise ValueError(f"cannot refresh project: {self.errors['binary']}")
        info = pe.parse_bytes(raw)
        verdict = detect.analyze(info, raw)
        self.pe = info
        self.verdict = verdict
        self._check_binary_identity()
