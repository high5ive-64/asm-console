"""Reading BBOT events: pulling the value out of an event, whichever field BBOT put it in."""
from __future__ import annotations

import ast
import json
import urllib.parse


def ev_data(ev: dict):
    """BBOT 3 puts plain values in "data" and structured ones (URL, TECHNOLOGY, FINDING...) in "data_json"."""
    d = ev.get("data_json")
    if d is None:
        d = ev.get("data")
    if isinstance(d, str) and d[:1] in "{[":
        try:
            return json.loads(d)
        except (ValueError, RecursionError):
            try:
                return ast.literal_eval(d)
            except (ValueError, SyntaxError, RecursionError, MemoryError):
                return d
    return d


def ev_url(ev: dict) -> str | None:
    d = ev_data(ev)
    url = d.get("url") if isinstance(d, dict) else d
    if not isinstance(url, str):
        return None
    p = urllib.parse.urlsplit(url)
    return url if p.scheme in ("http", "https") and p.hostname else None
