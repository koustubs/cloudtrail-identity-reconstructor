import gzip
import hashlib
import io
import os
import stat
import zlib
from collections import Counter
from dataclasses import dataclass, field

from .jsonstrict import StrictJSONError, canonical_bytes, loads

MIB = 1024 * 1024


@dataclass(frozen=True)
class Limits:
    file_bytes: int = 32 * MIB
    total_bytes: int = 128 * MIB
    event_bytes: int = 2 * MIB
    depth: int = 64
    occurrences: int = 25_000
    candidates: int = 100
    diagnostics: int = 1000

    @classmethod
    def with_overrides(cls, pairs):
        values = {}
        names = set(cls.__dataclass_fields__)
        for item in pairs or ():
            name, sep, raw = item.partition("=")
            if not sep or name not in names or not raw.isdigit() or int(raw) < 1:
                raise ValueError(f"bad limit {item!r}, expected NAME=POSITIVE_INT with NAME in {sorted(names)}")
            values[name] = int(raw)
        return cls(**values)


@dataclass
class Occurrence:
    input_index: int
    input_sha256: str
    alias: str
    position: dict
    record: dict
    event_hash: str


@dataclass
class Acquired:
    inputs: list = field(default_factory=list)
    occurrences: list = field(default_factory=list)
    diagnostics: list = field(default_factory=list)
    diagnostics_dropped: int = 0
    incomplete: list = field(default_factory=list)
    rejected: Counter = field(default_factory=Counter)
    limits: Limits = field(default_factory=Limits)

    def diag(self, item):
        if len(self.diagnostics) < self.limits.diagnostics:
            self.diagnostics.append(item)
        else:
            self.diagnostics_dropped += 1


class FileFailure(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _read_snapshot(path, limit):
    try:
        before = os.stat(path)
    except OSError as exc:
        raise FileFailure("unreadable", exc.strerror or str(exc)) from None
    if not stat.S_ISREG(before.st_mode):
        raise FileFailure("not_regular_file", "only explicit regular files are accepted")
    try:
        with open(path, "rb") as fh:
            opened = os.fstat(fh.fileno())
            raw = fh.read(limit + 1)
            after = os.fstat(fh.fileno())
        later = os.stat(path)
    except OSError as exc:
        raise FileFailure("unreadable", exc.strerror or str(exc)) from None
    if len(raw) > limit:
        raise FileFailure("file_too_large", f"file is larger than {limit} bytes")
    keys = [(s.st_size, s.st_mtime_ns) for s in (opened, after, later)]
    if len(set(keys)) != 1 or (opened.st_ino, opened.st_dev) != (later.st_ino, later.st_dev) or len(raw) != opened.st_size:
        raise FileFailure("changed_during_read", "file changed while it was being read")
    return raw


def _gunzip(raw, limit, code):
    out = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
            while True:
                chunk = gz.read(MIB)
                if not chunk:
                    break
                out += chunk
                if len(out) > limit:
                    raise FileFailure(code, f"decompressed size is over {limit} bytes")
    except FileFailure:
        raise
    except EOFError:
        raise FileFailure("gzip_truncated", "gzip stream ended early") from None
    except gzip.BadGzipFile as exc:
        code = "gzip_bad_crc" if "CRC" in str(exc) else "gzip_invalid"
        raise FileFailure(code, str(exc)) from None
    except (zlib.error, OSError) as exc:
        raise FileFailure("gzip_invalid", str(exc)) from None
    return bytes(out)


def _looks_like_event(obj):
    return isinstance(obj, dict) and any(k in obj for k in ("eventVersion", "eventID", "userIdentity", "eventName"))


def _unsupported_reason(obj):
    if isinstance(obj, dict):
        events = obj.get("Events")
        if isinstance(events, list) and events and isinstance(events[0], dict) and "CloudTrailEvent" in events[0]:
            return "CloudTrail lookup-events output is not supported, convert it first"
        if "QueryResultRows" in obj or "queryResultRows" in obj:
            return "CloudTrail Lake query output is not supported, convert it first"
        return "JSON object is neither a Records wrapper nor a single event"
    return f"top level JSON {type(obj).__name__} is not a supported carrier"


def _parse_jsonl(data, limits):
    records = []
    offset = 0
    for number, line in enumerate(data.split(b"\n"), start=1):
        start = offset
        offset += len(line) + 1
        body = line[:-1] if line.endswith(b"\r") else line
        if not body.strip():
            continue
        pos = {"line": number, "byte_offset": start}
        if len(body) > limits.event_bytes:
            records.append((pos, None, ("event_too_large", f"line is over {limits.event_bytes} bytes")))
            continue
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            records.append((pos, None, ("invalid_utf8", f"invalid UTF-8 at line byte {exc.start}")))
            continue
        try:
            obj = loads(text, limits.depth)
        except StrictJSONError as exc:
            records.append((pos, None, (exc.code, str(exc))))
            continue
        if not isinstance(obj, dict):
            records.append((pos, None, ("wrong_type", "JSONL line is not a JSON object")))
            continue
        records.append((pos, obj, None))
    return records


def _first_line_object(data, limits):
    for line in data.split(b"\n"):
        if line.strip():
            try:
                return isinstance(loads(line.decode("utf-8"), limits.depth), dict)
            except (UnicodeDecodeError, StrictJSONError):
                return False
    return False


def parse_carrier(data, limits):
    """Return (carrier, [(position, record_or_None, error_or_None)])."""
    stripped = data.lstrip()
    if not stripped:
        raise FileFailure("empty_input", "file has no content")
    if stripped[:1] != b"{":
        raise FileFailure("unsupported_carrier", "content does not start with a JSON object")
    multi_line = data.strip().count(b"\n") > 0
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        if multi_line and _first_line_object(data, limits):
            return "jsonl", _parse_jsonl(data, limits)
        raise FileFailure("invalid_utf8", f"invalid UTF-8 at byte {exc.start}") from None
    if text.startswith("﻿"):
        raise FileFailure("utf8_bom", "byte order mark is not accepted")
    try:
        doc = loads(text, limits.depth)
    except StrictJSONError as exc:
        if exc.code == "extra_data" or (multi_line and _first_line_object(data, limits)):
            return "jsonl", _parse_jsonl(data, limits)
        raise FileFailure(exc.code, str(exc)) from None
    if isinstance(doc, dict) and "Records" in doc:
        if not isinstance(doc["Records"], list):
            raise FileFailure("wrong_type", "Records is not an array")
        out = []
        for i, item in enumerate(doc["Records"]):
            pos = {"pointer": f"/Records/{i}"}
            if isinstance(item, dict):
                out.append((pos, item, None))
            else:
                out.append((pos, None, ("wrong_type", "Records entry is not an object")))
        return "records", out
    if _looks_like_event(doc):
        return "single", [({"pointer": ""}, doc, None)]
    raise FileFailure("unsupported_carrier", _unsupported_reason(doc))


def acquire(paths, limits=None):
    limits = limits or Limits()
    result = Acquired(limits=limits)
    seen = {}
    aliases = set()
    total = 0
    stopped = False
    for index, given in enumerate(paths):
        path = os.path.abspath(given)
        alias = os.path.basename(path) or f"input-{index}"
        base, n = alias, 2
        while alias in aliases:
            alias, n = f"{base}#{n}", n + 1
        aliases.add(alias)
        entry = {"index": index, "alias": alias, "status": "ok", "records": 0}
        result.inputs.append(entry)
        if stopped:
            entry.update(status="skipped", error={"code": "limit_reached", "message": "an earlier input hit a limit"})
            continue
        try:
            raw = _read_snapshot(path, limits.file_bytes)
            digest = hashlib.sha256(raw).hexdigest()
            entry.update(sha256=digest, size=len(raw))
            if digest in seen:
                entry.update(status="duplicate_input", duplicate_of=seen[digest])
                continue
            seen[digest] = alias
            data = raw
            if raw[:2] == b"\x1f\x8b":
                remaining = limits.total_bytes - total
                if remaining < limits.file_bytes:
                    data = _gunzip(raw, remaining, "total_too_large")
                else:
                    data = _gunzip(raw, limits.file_bytes, "decompressed_too_large")
                entry.update(compression="gzip", content_sha256=hashlib.sha256(data).hexdigest(),
                             content_size=len(data), offsets="decompressed")
            if total + len(data) > limits.total_bytes:
                raise FileFailure("total_too_large", f"inputs together exceed {limits.total_bytes} bytes")
            total += len(data)
            carrier, records = parse_carrier(data, limits)
        except FileFailure as exc:
            entry.update(status="failed", error={"code": exc.code, "message": str(exc)})
            result.incomplete.append({"input": alias, "code": exc.code})
            result.diag({"level": "file", "input": alias, "code": exc.code, "message": str(exc)})
            if exc.code == "total_too_large":
                stopped = True
            continue
        entry["carrier"] = carrier
        staged = []
        for pos, record, error in records:
            if error is None:
                body = canonical_bytes(record)
                if len(body) > limits.event_bytes:
                    error = ("event_too_large", f"record is over {limits.event_bytes} bytes")
            if error is not None:
                result.diag({"level": "record", "input": alias, "input_sha256": digest, "position": pos,
                             "code": error[0], "message": error[1]})
                entry["rejected"] = entry.get("rejected", 0) + 1
                result.rejected[error[0]] += 1
                continue
            staged.append(Occurrence(index, digest, alias, pos, record, hashlib.sha256(body).hexdigest()))
        room = limits.occurrences - len(result.occurrences)
        if len(staged) > room:
            staged = staged[:room]
            entry["truncated"] = True
            result.incomplete.append({"input": alias, "code": "occurrence_limit"})
            result.diag({"level": "file", "input": alias, "code": "occurrence_limit",
                         "message": f"stopped at {limits.occurrences} occurrences"})
            stopped = True
        entry["records"] = len(staged)
        result.occurrences.extend(staged)
    return result
