"""Webhook trigger: only a worse status (or new exposure) notifies; improvements and clean first scans are silent."""
from types import SimpleNamespace

import pytest

from asm import notifier

NO_ROWS = SimpleNamespace(all=lambda *a: [])       # a database with no new hosts waiting


class _View:
    def __init__(self, rag="green", severity=None, changes=None):
        self.scan = {"root_domain": "acme.com"}
        self.overview = {"rag": rag, "severity": severity or {}}
        self._changes = changes

    def changes(self, prev, past=None):
        return self._changes


def _changes(before, after, new=(), live=(), ports=()):
    return {"findings": {"new": [{"severity": s} for s in new]}, "live": {"added": list(live)},
            "ports": {"opened": list(ports), "management": []}, "ips": {"added": [], "removed": []}, "certs": [], "rag": {"before": before, "after": after}, "headline": []}


def _summary(monkeypatch, cur, prev_id="p1"):
    monkeypatch.setattr(notifier, "previous_scan", lambda db, scan: prev_id)
    monkeypatch.setattr(notifier, "look_back", lambda *a: [])
    monkeypatch.setattr(notifier.ScanView, "load", lambda db, sid: cur if sid == "cur" else _View())
    return notifier._summary(NO_ROWS, "cur")


@pytest.mark.parametrize("before,after", [("green", "amber"), ("amber", "red"), ("green", "red")])
def test_worse_status_notifies(monkeypatch, before, after):
    assert _summary(monkeypatch, _View(after, changes=_changes(before, after))) is not None


@pytest.mark.parametrize("before,after", [("red", "amber"), ("amber", "green"), ("red", "green")])
def test_better_status_is_silent(monkeypatch, before, after):
    assert _summary(monkeypatch, _View(after, changes=_changes(before, after))) is None


@pytest.mark.parametrize("rag", ["green", "amber", "red"])
def test_same_status_is_silent(monkeypatch, rag):
    assert _summary(monkeypatch, _View(rag, changes=_changes(rag, rag))) is None


def test_improvement_with_new_high_findings_still_notifies(monkeypatch):
    s = _summary(monkeypatch, _View("amber", changes=_changes("red", "amber", new=["high"])))
    assert s is not None and s["new_high"] == 1


def test_unknown_status_does_not_raise(monkeypatch):
    assert _summary(monkeypatch, _View("purple", changes=_changes("mauve", "purple"))) is None


def test_first_scan_worse_than_green_notifies(monkeypatch):
    s = _summary(monkeypatch, _View("amber", {"medium": 2}), prev_id=None)
    assert s is not None and s["first"] is True


def test_first_scan_green_with_high_findings_notifies(monkeypatch):
    s = _summary(monkeypatch, _View("green", {"high": 1, "low": 3}), prev_id=None)
    assert s is not None and s["new_high"] == 1


def test_clean_first_scan_is_silent(monkeypatch):
    assert _summary(monkeypatch, _View("green", {"low": 2, "info": 5}), prev_id=None) is None
    assert _summary(monkeypatch, _View("green"), prev_id=None) is None
