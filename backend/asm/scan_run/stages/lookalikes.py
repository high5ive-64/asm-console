"""The lookalikes stage's judgement call: which look-alike domains are worth a person's time."""
from __future__ import annotations


def lookalike_severity(root: str, domain: str, fuzzer: str) -> tuple[str, str]:
    """Short brands collide with many real, unrelated names (acne.com, acmi.com); one-letter edits of
    those are usually someone else's business. Brand-plus-word and look-alike characters are the ones
    worth a person's time."""
    brand = root.split(".")[0].replace("-", "")
    label = domain.split(".")[0]
    flat = label.replace("-", "")
    if label.startswith("xn--") or fuzzer == "homoglyph":
        return "medium", " (look-alike characters)"
    if brand in flat and len(flat) >= len(brand) + 3:
        return "medium", " (brand plus extra words)"
    if len(brand) <= 5:
        return "low", " (one-letter variant; often an unrelated business)"
    return "medium", ""
