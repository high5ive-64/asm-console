"""Guidance and ATT&CK techniques for what ZAP and the bucket check report (#361). The titles are the pinned ZAP's own."""
import pytest

from asm.report_refs import attack_for, guidance_for

ERRORS = ["Application Error Disclosure", "Information Disclosure - Debug Error Messages",
          "X-Debug-Token Information Leak", "X-ChromeLogger-Data (XCOLD) Header Information Leak"]
SOFTWARE = ['Server Leaks its Webserver Application via "Server" HTTP Response Header Field',
            'Server Leaks Version Information via "Server" HTTP Response Header Field',
            'Server Leaks Information via "X-Powered-By" HTTP Response Header Field(s)', "X-AspNet-Version Response Header",
            "X-Backend-Server Header Information Leak", "In Page Banner Information Leak"]
HINTS = ["Information Disclosure - Suspicious Comments"]
REDIRECTS = ["Big Redirect Detected (Potential Sensitive Information Leak)",
             "Multiple HREFs Redirect Detected (Potential Sensitive Information Leak)"]


@pytest.mark.parametrize("title", ERRORS + SOFTWARE + HINTS + REDIRECTS)
def test_nobody_is_told_to_rotate_a_secret_that_was_not_seen(title):
    g = guidance_for(title, "web", "zap")
    assert g["what"] and g["fix"] and "rotate" not in g["fix"].lower() and "T1589.001" not in g["attack"]


def test_each_kind_gets_its_own_advice():
    assert all("stack trace" in guidance_for(t, "web", "zap")["fix"] for t in ERRORS)
    assert all(attack_for(t, "web") == ["T1592"] for t in ERRORS + SOFTWARE + HINTS)
    assert len({guidance_for(t[0], "web", "zap")["what"] for t in (ERRORS, SOFTWARE, HINTS, REDIRECTS)}) == 4


@pytest.mark.parametrize("title", ["Information Disclosure - Sensitive Information in URL", "Information disclosure: API key in URL query string",
                                   "Information Disclosure - Sensitive Information in HTTP Referrer Header", "Leaked credentials reported",
                                   "Verified AWS secret in GitHub repository acme/x-debug-token", "Leaked secret: suspicious comments in app.js"])
def test_a_secret_that_was_seen_still_has_to_be_rotated(title):
    assert "rotate" in guidance_for(title, "web")["fix"].lower() and attack_for(title, "web") == ["T1589.001"]


@pytest.mark.parametrize("provider", ["S3", "GCS", "Azure Blob"])
def test_a_listable_bucket_is_cloud_storage_not_a_remote_service(provider):
    g = guidance_for(f"Public {provider} bucket is listable: acme-backup", "exposure", "buckets")
    assert g["attack"] == ["T1530"] and "public access" in g["fix"]
