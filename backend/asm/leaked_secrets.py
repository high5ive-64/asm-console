"""Keeps secrets that scanners discover out of everything stored (#294): findings, events, logs and raw tool files.

hide() knows the formats in which the pinned BBOT 3.1.1 prints a secret (badsecrets, telerik, trufflehog, nuclei's
extracted data) and JSON Web Tokens anywhere. It is not a general secret detector: free text from a leak feed can hold a
password in any shape, so the SpiderFoot and LeakIX stages drop that text instead of trying to clean it.
"""
from __future__ import annotations

import gzip
import hmac
import json
import os
import re
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

_JSON_START = ("ey", "ew", "e30")         # base64 of an object's opening brace: a token's second part is one, "surveyJs.min.js" isn't
_DOTTED_RUN = re.compile(r"[\w+/.-]{20,}")
_TEXT_FILES = {".json", ".log", ".csv", ".txt", ".gz", ".yml", ""}      # BBOT's temp files have no extension


_tag_key: bytes | None = None
_REMOVED = re.compile(r"\[removed(?: #[0-9a-f]{16})?\]")
_TAG = re.compile(r"\[removed #([0-9a-f]{16})\]")


def set_tag_key(master_key: bytes | None) -> None:
    """Lets hide() mark each secret it removes with an HMAC of it, so two of them stay two findings (#304). A plain hash
    would not do: these secrets come from public lists, so it can be looked up. The key is derived from the master key."""
    global _tag_key
    _tag_key = master_key and hmac.digest(master_key, b"asm:secret-tag", "sha256")


def secret_tag(value: str) -> str | None:
    """Tells one secret from another without keeping it; None before startup set the key."""
    return hmac.digest(_tag_key, value.encode(errors="replace"), "sha256").hex()[:16] if _tag_key else None


def untag(text: str) -> tuple[str, list[str]]:
    """The text as it is shown, and the tags that were in it."""
    return _TAG.sub("[removed]", text), _TAG.findall(text)


def _cut_secret(m: re.Match) -> str:
    value = m[0][len(m[1]):]
    if _REMOVED.fullmatch(value):                       # cleaned before: keep its tag
        return m[0]
    tag = secret_tag(value[1:].removesuffix("]"))
    return f"{m[1]}[removed #{tag}]" if tag else m[1] + "[removed]"


# A value can hold any character, "]" included, so a cut runs to the label BBOT always prints next, or to the end.
_FORMATS: tuple[tuple[re.Pattern, str | Callable], ...] = (
    (re.compile(r"\b(Secret: )\[.*?(?:\](?= (?:Product Type|Details): \[)|\Z)", re.S), _cut_secret),
    (re.compile(r"\b(Product: |Raw(?:V2)? result: )\[.*", re.S), r"\1[removed]"),
    (re.compile(r"\b(Extracted Data: )\[(?!v?\d+(?:\.\d+)+\]).*", re.S), r"\1[removed]"),        # a bare version number stays
    (re.compile(r"\b((?:Hash|Encryption) key: )\[.*?(?:\](?= (?:Encryption key|KDF): \[)|\Z)", re.S), _cut_secret),
    (re.compile(r"((?:secret|cryptographic product) \([A-Z_]+\): ).*", re.S), r"\1[removed]"),   # BBOT's discovery context
    (re.compile(r"(JSON Web Token \(JWT\) )\[.*", re.S), r"\1[removed]"),                          # excavate, encrypted tokens too
)


def _hide_jwt(run: re.Match) -> str:
    """JSON Web Tokens (eyJ….….…) in one run of token characters. Split on dots, not one regex: a page full of "/eyJ" would
    make a regex retry from every one of them, and hang the app."""
    parts, out, i = run.group(0).split("."), [], 0
    while i < len(parts):
        at = parts[i].find("eyJ")
        if at >= 0 and i + 2 < len(parts) and len(parts[i]) - at > 10 and parts[i + 1].startswith(_JSON_START):
            out.append(parts[i][:at] + "[token removed]")
            i += 3
        else:
            out.append(parts[i])
            i += 1
    return ".".join(out)


def hide(text: str) -> str:
    for rx, sub in _FORMATS:
        text = rx.sub(sub, text)
    return _DOTTED_RUN.sub(_hide_jwt, text) if "eyJ" in text else text


def hide_all(o: Any) -> Any:
    """hide() over every string in a JSON-like structure."""
    if isinstance(o, str):
        return hide(o)
    if isinstance(o, list):
        return [hide_all(x) for x in o]
    if isinstance(o, dict):
        return {k: hide_all(v) for k, v in o.items()}
    return o


def _clean_line(line: str) -> str:
    body = line.rstrip("\r\n")
    if hide(body) == body:
        return line
    try:
        body = json.dumps(hide_all(json.loads(body)))      # an event: clean each field, so the rest of it survives
    except (json.JSONDecodeError, RecursionError):
        body = hide(body)
    return body + line[len(line.rstrip("\r\n")):]


def scrub_file(path: Path) -> None:
    """Rewrite a text file (or a .gz of one) without the secrets in it; an unaffected file isn't touched."""
    opener: Any = gzip.open if path.suffix == ".gz" else open
    tmp = path.with_name(path.name + ".scrub")
    changed = False
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace", newline="") as src, \
                opener(tmp, "wt", encoding="utf-8", newline="") as dst:
            for line in src:
                clean = _clean_line(line)
                changed = changed or clean != line
                dst.write(clean)
        if changed:
            os.replace(tmp, path)
    except (EOFError, zlib.error, gzip.BadGzipFile):
        path.unlink()                                       # a rotated log cut off mid-write can't be read, so can't be cleared
    finally:
        tmp.unlink(missing_ok=True)


def scrub_tree(root: Path) -> None:
    """scrub_file() on every text file under root. Links are left alone, so nothing outside root is rewritten. A file that
    can't be rewritten doesn't stop the others; the first such error is raised at the end."""
    failed: OSError | None = None
    for p in sorted(root.rglob("*")):
        if p.suffix in _TEXT_FILES and p.is_file() and not p.is_symlink():
            try:
                scrub_file(p)
            except OSError as exc:
                failed = failed or exc
    if failed:
        raise failed
