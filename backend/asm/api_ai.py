"""M7 routes: local AI providers and read-only generation (board narrative, appendix, triage hints).

Providers are local only in this build (see ai.py). Generation is read-only and a human approves a
narrative/appendix before it can enter a report. Blocking model calls run in a worker thread so they
never stall the event loop.
"""
from __future__ import annotations

import asyncio
import json
import secrets as _rand

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from . import ai
from . import reports
from .redaction import AI_INPUT, for_scan
from .secrets_store import SecretError, SecretStore, valid_name


def routes(state) -> list[Route]:
    from .web import err

    def store(db):
        return SecretStore(db, state.master_key)

    def _scan_exists(db, sid: str) -> bool:
        return bool(db.one("SELECT 1 FROM scans WHERE id = ?", sid))

    # ---- providers --------------------------------------------------------
    async def providers_list(request: Request) -> Response:
        db = state.db()
        try:
            return JSONResponse({"providers": ai.list_providers(db),
                                 "kinds": sorted(ai.LOCAL_KINDS), "features": ai.get_features(db)})
        finally:
            db.close()

    async def providers_create(request: Request) -> Response:
        try:
            body = await request.json()
        except (ValueError, TypeError):
            return err(400, "invalid JSON body")
        kind = str(body.get("kind") or "").strip()
        label = str(body.get("label") or "").strip()
        base_url = str(body.get("base_url") or "").strip()
        key = body.get("key")
        if kind not in ai.LOCAL_KINDS:
            return err(400, "kind must be one of: " + ", ".join(sorted(ai.LOCAL_KINDS)))
        if not (2 <= len(label) <= 80):
            return err(400, "label must be 2-80 characters")
        pid = _rand.token_hex(6)
        db = state.db()
        try:
            secret_name = None
            if key:
                secret_name = f"ai:{pid}"
                if not valid_name(secret_name):
                    return err(400, "could not derive a valid secret name")
                store(db).set(secret_name, str(key))
            ai.add_provider(db, pid, kind, label, base_url, secret_name)
        except (ai.AIError, SecretError) as e:
            return err(400, str(e))
        finally:
            db.close()
        return JSONResponse({"id": pid, "created": True})

    async def providers_delete(request: Request) -> Response:
        pid = request.path_params["pid"]
        db = state.db()
        try:
            prov = ai.get_provider(db, pid)
            if not prov:
                return err(404, "provider not found")
            ai.delete_provider(db, pid)
            if prov.get("secret_name"):
                store(db).delete(prov["secret_name"])
        finally:
            db.close()
        return JSONResponse({"id": pid, "removed": True})

    async def providers_test(request: Request) -> Response:
        pid = request.path_params["pid"]
        try:
            body = await request.json()
        except (ValueError, TypeError):
            body = {}
        model = str(body.get("model") or "").strip()
        if not model:
            return err(400, "a model name is required to test the provider")
        db = state.db()
        try:
            prov = ai.get_provider(db, pid)
            if not prov:
                return err(404, "provider not found")
            sec = store(db)
            try:
                res = await asyncio.to_thread(ai.test_provider, prov, sec, model)
            except ai.AIError as e:
                return JSONResponse({"ok": False, "message": str(e)})
            return JSONResponse(res)
        finally:
            db.close()

    # ---- feature assignments ---------------------------------------------
    async def features_get(request: Request) -> Response:
        db = state.db()
        try:
            return JSONResponse({"features": ai.get_features(db)})
        finally:
            db.close()

    async def features_put(request: Request) -> Response:
        try:
            body = await request.json()
        except (ValueError, TypeError):
            return err(400, "invalid JSON body")
        feature = str(body.get("feature", "")).strip()
        provider_id = body.get("provider_id") or None
        model = (str(body.get("model") or "").strip() or None)
        if feature not in ai.FEATURES:
            return err(400, "feature must be one of: " + ", ".join(ai.FEATURES))
        db = state.db()
        try:
            if provider_id and not ai.get_provider(db, provider_id):
                return err(400, "unknown provider_id")
            ai.set_feature(db, feature, provider_id, model)
        except ai.AIError as e:
            return err(400, str(e))
        finally:
            db.close()
        return JSONResponse({"feature": feature, "saved": True})

    # ---- list models a provider has loaded (GET /v1/models) ----
    async def models_list(request: Request) -> Response:
        try:
            body = await request.json()
        except (ValueError, TypeError):
            body = {}
        base_url = str(body.get("base_url") or "").strip()
        pid = body.get("provider_id")
        if not base_url:
            return err(400, "a base URL is required")
        db = state.db()
        try:
            secret_name = None
            if pid:
                pr = ai.get_provider(db, pid)
                if pr:
                    secret_name = pr.get("secret_name")
            prov = {"base_url": base_url, "secret_name": secret_name, "kind": "openai_compat"}
            try:
                models = await asyncio.to_thread(ai.list_models, prov, store(db))
            except ai.AIError as e:
                return err(502, str(e))
            return JSONResponse({"models": models})
        finally:
            db.close()

    # ---- simple one-field config (URL + key + model, applies to all features) ----
    async def config_get(request: Request) -> Response:
        db = state.db()
        try:
            feats = ai.get_features(db)
            provs = ai.list_providers(db)
            # the "primary" provider is whatever board_narrative points at, else the first one
            pid = feats.get("board_narrative", {}).get("provider_id") or (provs[0]["id"] if provs else None)
            prov = ai.get_provider(db, pid) if pid else None
            models = {f: feats[f].get("model") for f in ai.FEATURES}
            uniform = len(set(models.values())) == 1
            return JSONResponse({
                "configured": bool(prov and feats.get("board_narrative", {}).get("model")),
                "base_url": prov["base_url"] if prov else "",
                "has_key": bool(prov and prov.get("secret_name")),
                "model": feats.get("board_narrative", {}).get("model") or "",
                "provider_id": pid,
                "autorun": ai.get_autorun(db),
                "advanced": not uniform or len(provs) > 1,  # hint the UI to open Advanced
            })
        finally:
            db.close()

    async def config_put(request: Request) -> Response:
        try:
            body = await request.json()
        except (ValueError, TypeError):
            return err(400, "invalid JSON body")
        base_url = str(body.get("base_url") or "").strip()
        model = str(body.get("model") or "").strip()
        key = body.get("key")  # None = leave unchanged, "" = clear
        autorun = body.get("autorun")
        if not base_url:
            return err(400, "a base URL is required (e.g. http://host.docker.internal:1234)")
        if not model:
            return err(400, "a model name is required")
        db = state.db()
        try:
            feats = ai.get_features(db)
            provs = ai.list_providers(db)
            pid = feats.get("board_narrative", {}).get("provider_id") or (provs[0]["id"] if provs else None)
            if pid and ai.get_provider(db, pid):
                ai.update_provider(db, pid, base_url=base_url)
                prov = ai.get_provider(db, pid)
            else:
                pid = _rand.token_hex(6)
                ai.add_provider(db, pid, "openai_compat", "Local model", base_url, None)
                prov = ai.get_provider(db, pid)
            # API key (optional): only touch the secret when a value was sent
            if key is not None:
                secret_name = prov.get("secret_name") or f"ai:{pid}"
                if str(key).strip():
                    if not valid_name(secret_name):
                        return err(400, "could not derive a valid secret name")
                    store(db).set(secret_name, str(key))
                    ai.update_provider(db, pid, secret_name=secret_name)
                else:
                    ai.update_provider(db, pid, secret_name=None)
            for f in ai.FEATURES:
                ai.set_feature(db, f, pid, model)
            if autorun is not None:
                ai.set_autorun(db, bool(autorun))
        except (ai.AIError, SecretError) as e:
            return err(400, str(e))
        finally:
            db.close()
        return JSONResponse({"saved": True, "provider_id": pid})

    # ---- per-scan generation ---------------------------------------------
    async def scan_ai_list(request: Request) -> Response:
        sid = request.path_params["id"]
        db = state.db()
        try:
            if not _scan_exists(db, sid):
                return err(404, "scan not found")
            return JSONResponse({"outputs": ai.list_outputs(db, sid)})
        finally:
            db.close()

    async def scan_ai_generate(request: Request) -> Response:
        sid = request.path_params["id"]
        feature = request.path_params["feature"]
        if feature not in ai.FEATURES:
            return err(404, "unknown feature")
        try:
            body = await request.json()
        except (ValueError, TypeError):
            body = {}
        redact = bool(body.get("redact", False))
        db = state.db()
        try:
            if not _scan_exists(db, sid):
                return err(404, "scan not found")
            feats = ai.get_features(db)
            assigned = feats.get(feature, {})
            provider_id = body.get("provider_id") or assigned.get("provider_id")
            model = (str(body.get("model") or "").strip() or assigned.get("model"))
            if not provider_id or not model:
                return err(400, "assign a provider and model to this feature first (Settings)")
            prov = ai.get_provider(db, provider_id)
            if not prov:
                return err(400, "the assigned provider no longer exists")
            sec = store(db)
            try:
                content = await asyncio.to_thread(
                    ai.generate, db, sid, feature, prov, model, sec,
                    data_dir=state.cfg.data_dir, redact=redact)
            except ai.AIError as e:
                return err(502, str(e))
            ai.save_output(db, sid, feature, content, provider_id, model, redact)
            return JSONResponse(ai.get_output(db, sid, feature))
        finally:
            db.close()

    async def scan_ai_approve(request: Request) -> Response:
        sid = request.path_params["id"]
        feature = request.path_params["feature"]
        if feature not in ai.FEATURES:
            return err(404, "unknown feature")
        try:
            body = await request.json()
        except (ValueError, TypeError):
            body = {}
        approved = bool(body.get("approved", True))
        db = state.db()
        try:
            if not ai.get_output(db, sid, feature):
                return err(404, "nothing generated for this feature yet")
            ai.approve_output(db, sid, feature, approved)
            return JSONResponse(ai.get_output(db, sid, feature))
        finally:
            db.close()

    # ---- per-finding risk explainer -------------------------------------
    async def finding_ai_get(request: Request) -> Response:
        sid = request.path_params["id"]; fid = request.path_params["fid"]
        db = state.db()
        try:
            if not _scan_exists(db, sid):
                return err(404, "scan not found")
            row = ai.get_finding_ai(db, sid, fid)
            return JSONResponse({"content": row["content"] if row else None})
        finally:
            db.close()

    async def finding_ai_generate(request: Request) -> Response:
        sid = request.path_params["id"]; fid = request.path_params["fid"]
        db = state.db()
        try:
            if not _scan_exists(db, sid):
                return err(404, "scan not found")
            assigned = ai.resolve_assigned(db)
            if not assigned:
                return err(400, "set up a local model first (Settings → AI models)")
            prov, model = assigned
            sec = store(db)
            try:
                content = await asyncio.to_thread(ai.explain_finding, db, sid, fid, prov, model, sec)
            except ai.AIError as e:
                return err(502, str(e))
            ai.save_finding_ai(db, sid, fid, content, prov["id"], model)
            return JSONResponse({"content": content})
        finally:
            db.close()

    async def ticket_ai_suggest(request: Request) -> Response:
        """Remediation steps for a host's ticket from the local model (#169): advisory, not saved; the operator
        edits them into the draft before Create."""
        sid = request.path_params["id"]
        try:
            data = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            return err(400, "invalid JSON")
        host = data.get("host") if isinstance(data, dict) else None
        if not isinstance(host, str) or not host:
            return err(422, "host is required")
        db = state.db()
        try:
            scan = db.one("SELECT root_domain FROM scans WHERE id = ?", sid)
            if not scan:
                return err(404, "scan not found")
            if host != scan["root_domain"] and not db.one("SELECT 1 FROM scope_items WHERE scan_id = ? AND value = ? "
                                                          "AND kind IN ('root','subdomain')", sid, host):
                return err(422, "not in this scan's scope")
            assigned = ai.resolve_assigned(db)
            if not assigned:
                return err(400, "set up a local model first (Settings \u2192 AI models)")
            prov, model = assigned
            try:
                content = await asyncio.to_thread(ai.suggest_ticket_steps, db, sid, host, prov, model, store(db))
            except ai.AIError as e:
                return err(502, str(e))
            return JSONResponse({"content": content, "model": model})
        finally:
            db.close()

    # ---- copy-for-AI structured export ------------------------------------
    async def ai_export(request: Request) -> Response:
        sid = request.path_params["id"]
        fmt = (request.query_params.get("format") or "md").lower()
        if fmt not in ("md", "json"):
            fmt = "md"
        redact = (request.query_params.get("redact") or "0") in ("1", "true", "yes")
        preamble = (request.query_params.get("preamble") or "1") in ("1", "true", "yes")
        detail = (request.query_params.get("detail") or "full").lower()
        if detail not in ("full", "core"):
            detail = "full"
        db = state.db()
        try:
            if not _scan_exists(db, sid):
                return err(404, "scan not found")
            try:
                d = reports.collect(db, sid, data_dir=state.cfg.data_dir)
            except KeyError:
                return err(404, "scan not found")
            content = reports.ai_digest(d, fmt, preamble, detail)
            if redact:
                content = for_scan(AI_INPUT, d).document(content)
        finally:
            db.close()
        return JSONResponse({"content": content, "format": fmt, "bytes": len(content.encode("utf-8"))})

    return [
        Route("/api/ai/providers", providers_list, methods=["GET"]),
        Route("/api/ai/providers", providers_create, methods=["POST"]),
        Route("/api/ai/providers/{pid:str}", providers_delete, methods=["DELETE"]),
        Route("/api/ai/providers/{pid:str}/test", providers_test, methods=["POST"]),
        Route("/api/ai/features", features_get, methods=["GET"]),
        Route("/api/ai/features", features_put, methods=["PUT"]),
        Route("/api/ai/models", models_list, methods=["POST"]),
        Route("/api/ai/config", config_get, methods=["GET"]),
        Route("/api/ai/config", config_put, methods=["PUT"]),
        Route("/api/scans/{id:str}/ai", scan_ai_list, methods=["GET"]),
        Route("/api/scans/{id:str}/ai/{feature:str}", scan_ai_generate, methods=["POST"]),
        Route("/api/scans/{id:str}/ai/{feature:str}/approve", scan_ai_approve, methods=["PUT"]),
        Route("/api/scans/{id:str}/ai-export", ai_export, methods=["GET"]),
        Route("/api/scans/{id:str}/findings/{fid:int}/ai", finding_ai_get, methods=["GET"]),
        Route("/api/scans/{id:str}/findings/{fid:int}/ai", finding_ai_generate, methods=["POST"]),
        Route("/api/scans/{id:str}/triage/ticket-ai", ticket_ai_suggest, methods=["POST"]),
    ]
