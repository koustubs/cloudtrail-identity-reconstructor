import json
import math
import re


class StrictJSONError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise StrictJSONError("duplicate_key", f"duplicate key {key[:80]!r}")
        out[key] = value
    return out


def _constant(name):
    raise StrictJSONError("non_finite_number", f"{name} is not valid JSON")


def _float(text):
    value = float(text)
    if not math.isfinite(value):
        raise StrictJSONError("number_overflow", f"number {text[:40]} is out of range")
    return value


_DECODER = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_float)
_SURROGATE_ESCAPE = re.compile(r"\\u[dD][89a-fA-F]")
_SURROGATE = re.compile("[\ud800-\udfff]")


def _walk(value, max_depth, check_strings):
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise StrictJSONError("too_deep", f"nesting deeper than {max_depth}")
        items = node.items() if isinstance(node, dict) else enumerate(node)
        for key, child in items:
            if check_strings and isinstance(key, str) and _SURROGATE.search(key):
                raise StrictJSONError("invalid_unicode", "lone surrogate in key")
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))
            elif check_strings and isinstance(child, str) and _SURROGATE.search(child):
                raise StrictJSONError("invalid_unicode", "lone surrogate in string")


def loads(text, max_depth=64):
    """Parse one JSON document strictly. Raises StrictJSONError with a code."""
    try:
        value = _DECODER.decode(text)
    except StrictJSONError:
        raise
    except RecursionError:
        raise StrictJSONError("too_deep", "nesting too deep to parse") from None
    except json.JSONDecodeError as exc:
        code = "extra_data" if exc.msg.startswith("Extra data") else "malformed_json"
        raise StrictJSONError(code, f"{exc.msg} at line {exc.lineno} column {exc.colno}") from None
    except ValueError as exc:
        raise StrictJSONError("number_too_long", str(exc)[:120]) from None
    if isinstance(value, (dict, list)):
        _walk(value, max_depth, bool(_SURROGATE_ESCAPE.search(text)))
    return value


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def resolve_pointer(doc, pointer):
    """RFC 6901 lookup. Returns (found, value)."""
    if pointer == "":
        return True, doc
    if not pointer.startswith("/"):
        return False, None
    node = doc
    for raw in pointer[1:].split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict):
            if part not in node:
                return False, None
            node = node[part]
        elif isinstance(node, list):
            if not part.isdigit() or int(part) >= len(node):
                return False, None
            node = node[int(part)]
        else:
            return False, None
    return True, node
