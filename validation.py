"""Bounded input decoding and explicit, reusable schema checks."""
import hashlib
import json
from pathlib import Path
from .errors import ScanLedgerError

MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_FINDINGS = 100_000
BIDI = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def text(value, field, *, empty=False, limit=4096):
    if not isinstance(value, str) or (not empty and not value.strip()) or len(value) > limit:
        raise ScanLedgerError(f"{field}: expected {'possibly empty ' if empty else ''}text up to {limit} characters")
    if any(ord(c) < 32 or ord(c) == 127 or c in BIDI for c in value):
        raise ScanLedgerError(f"{field}: control characters are not supported")
    return value


def obj(value, field):
    if not isinstance(value, dict):
        raise ScanLedgerError(f"{field}: expected an object")
    return value


def array(value, field, limit=MAX_FINDINGS):
    if not isinstance(value, list) or len(value) > limit:
        raise ScanLedgerError(f"{field}: expected an array with at most {limit} entries")
    return value


def integer(value, field, minimum=0):
    if type(value) is not int or value < minimum:
        raise ScanLedgerError(f"{field}: expected integer >= {minimum}")
    return value


def boolean(value, field):
    if type(value) is not bool:
        raise ScanLedgerError(f"{field}: expected true or false")
    return value


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ScanLedgerError("JSON contains a duplicate object key")
        result[key] = value
    return result


def _constant(_):
    raise ScanLedgerError("JSON contains a non-finite number")


def load_json(path):
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise ScanLedgerError("Cannot read input file; check its path and permissions") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise ScanLedgerError("Input exceeds the 32 MiB limit")
    try:
        data = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ScanLedgerError("Invalid or excessively nested JSON input") from exc
    return obj(data, "document"), hashlib.sha256(raw).hexdigest()


def source_range(start_line, start_column, end_line, end_column):
    if end_line and (end_line < start_line or (
        end_line == start_line and start_column and end_column and end_column < start_column)):
        raise ScanLedgerError("Source range ends before it starts")
