"""Architecture rules that import-linter (pyproject.toml) can't express on its own. Each one is a structural
promise the rest of the code relies on; a failure here means a boundary moved, not that a feature broke."""
from __future__ import annotations

import re

import grimp
import pytest
from starlette.routing import Mount, Route

from asm.security import PUBLIC_PATHS
from asm.stages import STAGES

HTTP_LAYER = {"asm.app", "asm.api_ai", "asm.api_results", "asm.api_run", "asm.api_scans", "asm.api_themes", "asm.web", "asm.__main__"}
# a known cycle broken by a late import inside a function (runner.py: StageSkip); no other cycle may appear
KNOWN_CYCLES = {frozenset({"asm.runner", "asm.scan_run.context"})}


@pytest.fixture(scope="module")
def graph():
    return grimp.build_graph("asm")


def test_nothing_below_the_http_layer_imports_it(graph):
    """Catches a new module too: import-linter's forbidden contract lists its sources by name."""
    bad = [(m, n) for m in graph.modules if m not in HTTP_LAYER
           for n in graph.find_modules_directly_imported_by(m) if n in HTTP_LAYER]
    assert bad == []


def test_no_new_import_cycles(graph):
    cycles = {frozenset({m, n}) for m in graph.modules for n in graph.find_modules_directly_imported_by(m)
              if n != m and graph.chain_exists(importer=n, imported=m)}
    two_way = {c for c in cycles if len(c) == 2}
    assert two_way <= KNOWN_CYCLES, sorted(map(sorted, two_way - KNOWN_CYCLES))


def test_the_read_model_is_used_through_its_package(graph):
    """#39: routes, reports, the AI digest and the notifier import asm.scan_view, never its submodules, so
    serialisation, age and grouping can move inside the package without touching a caller."""
    inner = {m for m in graph.modules if m.startswith("asm.scan_view.")}
    bad = sorted((m, n) for m in graph.modules if not m.startswith("asm.scan_view")
                 for n in graph.find_modules_directly_imported_by(m) if n in inner)
    assert bad == []


# ---- the stage registry --------------------------------------------------------------------------
def test_every_stage_is_well_formed():
    from asm.scan_run.stages import STAGE_FUNCS

    keys = {s.key for s in STAGES}
    assert len(keys) == len(STAGES), "duplicate stage key"
    for s in STAGES:
        assert s.traffic in {"none", "dns", "light", "active"}, s.key
        assert set(s.deps) <= keys, (s.key, set(s.deps) - keys)
        assert s.key not in s.deps, s.key
        assert s.key in STAGE_FUNCS and callable(STAGE_FUNCS[s.key]), s.key


def test_active_stages_are_off_by_default():
    """Anything that sends attack traffic must be an explicit opt-in (README: traffic tiers)."""
    assert [s.key for s in STAGES if s.traffic == "active" and s.default] == []


def test_stage_dependencies_are_acyclic():
    deps = {s.key: set(s.deps) for s in STAGES}
    done: set[str] = set()
    while True:
        ready = {k for k, d in deps.items() if k not in done and d <= done}
        if not ready:
            break
        done |= ready
    assert done == set(deps), f"cycle among: {sorted(set(deps) - done)}"


# ---- every API route sits behind the session guard -----------------------------------------------
def _api_routes(app):
    out = []
    for r in app.routes:
        if isinstance(r, Route) and r.path.startswith("/api/"):
            path = re.sub(r"\{[^}]+\}", "x", r.path)
            for m in sorted((r.methods or {"GET"}) - {"HEAD"}):
                out.append((m, path))
        elif isinstance(r, Mount) and r.path.startswith("/api"):
            pytest.fail(f"a mounted sub-app under /api isn't enumerated here: {r.path}")
    return out


def test_every_api_route_needs_a_session(app_env):
    client, _token, _tmp = app_env
    routes = _api_routes(client.app)
    assert len(routes) > 50, "route enumeration found too few routes; the check would prove nothing"
    open_routes = []
    for method, path in routes:
        if path in PUBLIC_PATHS:
            continue
        r = client.request(method, path, json={})
        if r.status_code != 401:
            open_routes.append((method, path, r.status_code))
    assert open_routes == []
