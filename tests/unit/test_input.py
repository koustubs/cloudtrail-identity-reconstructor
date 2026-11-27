import gzip
import json
import zlib

import pytest

from p08_trace.acquire import Limits, acquire, parse_carrier, FileFailure
from p08_trace.jsonstrict import StrictJSONError, loads, resolve_pointer
from p08_trace.model import BadTime, Rejected, normalise, parse_arn, parse_instant, parse_time

from conftest import assumed, event


@pytest.mark.parametrize("text,code", [
    ('{"a": 1, "a": 2}', "duplicate_key"),
    ('{"a": NaN}', "non_finite_number"),
    ('{"a": Infinity}', "non_finite_number"),
    ('{"a": 1e999}', "number_overflow"),
    ('{"a": "\\ud800"}', "invalid_unicode"),
    ('{"a": 1', "malformed_json"),
    ('{"a": 1} {"b": 2}', "extra_data"),
    ('{"a": "' + "\\\\" * 300000, "malformed_json"),
])
def test_strict_json_rejects(text, code):
    with pytest.raises(StrictJSONError) as err:
        loads(text)
    assert err.value.code == code


def test_depth_limits():
    assert loads("[" * 64 + "]" * 64) is not None
    with pytest.raises(StrictJSONError) as err:
        loads("[" * 65 + "]" * 65)
    assert err.value.code == "too_deep"
    with pytest.raises(StrictJSONError) as err:
        loads("[" * 200000 + "]" * 200000)
    assert err.value.code == "too_deep"


def test_valid_surrogate_pair_and_pointer():
    doc = loads('{"a/b": [{"~k": "\\ud83d\\ude00"}]}')
    assert resolve_pointer(doc, "/a~1b/0/~0k") == (True, "\U0001F600")
    assert resolve_pointer(doc, "/a~1b/1") == (False, None)


def ev(**kw):
    return event(assumed("111122223333", "KEY1", "r", "s"), **kw)


def test_carriers(tmp_path):
    rec = ev()
    lim = Limits()
    assert parse_carrier(json.dumps({"Records": [rec]}).encode(), lim)[0] == "records"
    assert parse_carrier(json.dumps(rec).encode(), lim)[0] == "single"
    carrier, rows = parse_carrier((json.dumps(rec) + "\n" + json.dumps(ev()) + "\n").encode(), lim)
    assert carrier == "jsonl" and [r[0]["line"] for r in rows] == [1, 2]
    assert rows[1][0]["byte_offset"] == len(json.dumps(rec)) + 1
    lookup = {"Events": [{"EventId": "x", "CloudTrailEvent": json.dumps(rec)}]}
    with pytest.raises(FileFailure) as err:
        parse_carrier(json.dumps(lookup).encode(), lim)
    assert err.value.code == "unsupported_carrier" and "lookup-events" in str(err.value)
    for bad in (b"[1, 2]", b"", b"   ", '﻿{"Records": []}'.encode()):
        with pytest.raises(FileFailure):
            parse_carrier(bad, lim)


def test_jsonl_line_errors_are_record_level():
    lines = [json.dumps(ev()).encode(), b'{"eventID": "x", "eventID": "y"}', b"\xff\xfe broken", b"[1]",
             json.dumps(ev()).encode()]
    carrier, rows = parse_carrier(b"\n".join(lines), Limits())
    assert carrier == "jsonl"
    assert [r[2][0] if r[2] else None for r in rows] == [None, "duplicate_key", "invalid_utf8", "wrong_type", None]


def _gz(data):
    return gzip.compress(data, mtime=0)


def test_gzip_failures(tmp_path):
    good = _gz(json.dumps({"Records": [ev()]}).encode())
    (tmp_path / "ok.json.gz").write_bytes(good)
    (tmp_path / "trunc.json.gz").write_bytes(good[: len(good) // 2])
    bad_crc = bytearray(good)
    bad_crc[-8] ^= 0xFF
    (tmp_path / "crc.json.gz").write_bytes(bytes(bad_crc))
    bomb = _gz(b'{"Records": [{"x": "' + b" " * (3 * 1024 * 1024) + b'"}]}')
    (tmp_path / "bomb.json.gz").write_bytes(bomb)
    res = acquire([str(tmp_path / n) for n in ("ok.json.gz", "trunc.json.gz", "crc.json.gz", "bomb.json.gz")],
                  Limits(file_bytes=2 * 1024 * 1024))
    status = {i["alias"]: (i["status"], i.get("error", {}).get("code")) for i in res.inputs}
    assert status["ok.json.gz"] == ("ok", None)
    assert status["trunc.json.gz"] == ("failed", "gzip_truncated")
    assert status["crc.json.gz"] == ("failed", "gzip_bad_crc")
    assert status["bomb.json.gz"] == ("failed", "decompressed_too_large")
    assert len(res.occurrences) == 1 and res.occurrences[0].alias == "ok.json.gz"
    assert res.inputs[0]["content_sha256"] != res.inputs[0]["sha256"]


def test_limits_and_duplicates(tmp_path):
    body = json.dumps({"Records": [ev() for _ in range(5)]}).encode()
    a, b, d = tmp_path / "a.json", tmp_path / "b.json", tmp_path / "dir"
    a.write_bytes(body)
    b.write_bytes(body)
    d.mkdir()
    res = acquire([str(a), str(b), str(d)])
    assert [i["status"] for i in res.inputs] == ["ok", "duplicate_input", "failed"]
    assert res.inputs[1]["duplicate_of"] == "a.json"
    assert res.inputs[2]["error"]["code"] == "not_regular_file"
    assert len(res.occurrences) == 5
    res = acquire([str(a), str(d)], Limits(occurrences=3))
    assert len(res.occurrences) == 3 and res.inputs[0]["truncated"]
    assert res.inputs[1]["status"] == "skipped"
    assert [r["code"] for r in res.incomplete] == ["occurrence_limit"]
    big = tmp_path / "big.json"
    big.write_bytes(json.dumps({"Records": [ev(requestParameters={"pad": "x" * 5000}), ev()]}).encode())
    res = acquire([str(big)], Limits(event_bytes=4000))
    assert len(res.occurrences) == 1 and res.rejected["event_too_large"] == 1
    res = acquire([str(a), str(big)], Limits(total_bytes=len(body) + 10))
    assert [i["status"] for i in res.inputs] == ["ok", "failed"]
    assert res.inputs[1]["error"]["code"] == "total_too_large"


def test_limit_overrides():
    assert Limits.with_overrides(["depth=8"]).depth == 8
    for bad in (["depth"], ["nope=3"], ["depth=-1"], ["depth=0"]):
        with pytest.raises(ValueError):
            Limits.with_overrides(bad)


@pytest.mark.parametrize("value,expected", [
    ("2026-03-01T10:00:00Z", "2026-03-01T10:00:00Z"),
    ("2026-03-01T15:30:00+05:30", "2026-03-01T10:00:00Z"),
    ("2026-02-28T23:00:00-02:00", "2026-03-01T01:00:00Z"),
    ("2026-03-01T10:00:00.123456789Z", "2026-03-01T10:00:00.123456789Z"),
    ("2026-03-01T10:00:00.500000Z", "2026-03-01T10:00:00.5Z"),
    ("2026-03-01T10:00:00.000Z", "2026-03-01T10:00:00Z"),
    ("0001-01-01T00:00:00+01:00", None),
    ("9999-12-31T23:59:59-01:00", None),
    ("0001-01-01T00:30:00+00:30", "0001-01-01T00:00:00Z"),
    ("2026-03-01T10:00:00", None),
    ("2026-13-01T10:00:00Z", None),
    ("Mar 1, 2026, 10:00:00 AM", None),
    ("20260301T100000Z", None),
])
def test_event_time(value, expected):
    assert parse_time(value) == expected


def test_instants_order_by_value_not_text():
    whole = parse_instant("2026-03-01T12:00:00Z")
    half = parse_instant("2026-03-01T12:00:00.5Z")
    same = parse_instant("2026-03-01T17:30:00.500+05:30")
    assert whole[0] > half[0]
    assert whole[1] < half[1] == same[1]
    assert half[0] == same[0]
    assert parse_instant("2026-03-01T12:00:00.000000001Z")[1] - whole[1] == 1
    assert parse_instant("1969-12-31T23:59:59Z")[1] == -10 ** 9


@pytest.mark.parametrize("value,code", [("0001-01-01T00:00:00+01:00", "out_of_range"),
                                        ("9999-12-31T23:59:59-01:00", "out_of_range"),
                                        ("2026-02-30T00:00:00Z", "unparsed"), (12345, "unparsed")])
def test_bad_instant_codes(value, code):
    with pytest.raises(BadTime) as exc:
        parse_instant(value)
    assert exc.value.code == code


def test_basic_form_for_creation_date():
    assert parse_time("20260301T100000Z", allow_basic=True) == "2026-03-01T10:00:00Z"
    assert parse_time("20260301T153000+0530", allow_basic=True) == "2026-03-01T10:00:00Z"


def test_arn_parsing():
    r = parse_arn("arn:aws:iam::000011112222:role/a/b/deep-role")
    assert (r["kind"], r["role_name"], r["path"], r["account"]) == ("iam_role", "deep-role", "/a/b/", "000011112222")
    s = parse_arn("arn:aws:sts::000011112222:assumed-role/deep-role/sess@x")
    assert (s["kind"], s["role_name"], s["session_name"]) == ("assumed_role", "deep-role", "sess@x")
    assert parse_arn("arn:aws-cn:iam::000011112222:role/x")["kind"] == "unsupported"
    assert parse_arn("arn:aws:iam::12345:role/x")["kind"] == "unsupported"
    assert parse_arn("arn:aws:sts::000011112222:assumed-role/only") ["kind"] is None
    assert parse_arn("not an arn") is None


def test_normalise_rejections():
    good = ev()
    assert normalise(good)["event_id"] == good["eventID"]
    cases = [("eventID", None, "missing_field"), ("eventTime", "yesterday", "invalid_time"),
             ("eventVersion", 1.08, "wrong_type"), ("eventVersion", "1.x", "invalid_version"),
             ("userIdentity", "AssumedRole", "wrong_type")]
    for field, value, code in cases:
        rec = dict(good)
        if value is None:
            rec.pop(field)
        else:
            rec[field] = value
        with pytest.raises(Rejected) as err:
            normalise(rec)
        assert err.value.code == code and err.value.pointer == f"/{field}"
    rec = dict(good, eventVersion="2.0")
    with pytest.raises(Rejected) as err:
        normalise(rec)
    assert err.value.out_of_scope and err.value.code == "unsupported_major_version"
    rec = dict(good, eventVersion="1.99")
    assert normalise(rec)["event_version"] == "1.99"


def test_missing_states():
    for key, state in ((..., "absent"), ("", "empty"), (None, "null"), (7, "wrong_type")):
        rec = event(assumed("111122223333", key, "r", "s"))
        n = normalise(rec)
        assert n["f"]["access_key"] is None and n["missing"]["access_key"] == state
    n = normalise(event(assumed("111122223333", "K", "r", "s"), responseElements=None))
    assert n["missing"]["issued_key"] == "null"
