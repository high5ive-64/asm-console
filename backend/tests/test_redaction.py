"""Redaction coverage for the share pack: hosts, IPv4, IPv6 and whole emails are pseudonymised.

Covers the MEDIUM finding: IPv6 addresses and email local-parts previously survived into the
'safe to send' share-zip.
"""
from asm.reports import Redactor


def test_off_is_passthrough():
    s = "api.example.com 203.0.113.5 2001:db8::1 a.b@example.com"
    assert Redactor(False).text(s) == s


def test_hosts_ipv4_ipv6_emails_pseudonymised():
    R = Redactor(True)
    out = R.text("see api.example.com at 203.0.113.5 / 2001:db8::1, contact john.doe@example.com")
    for leak in ("api.example.com", "203.0.113.5", "2001:db8::1", "john.doe@example.com", "john.doe"):
        assert leak not in out, out
    assert "email-01" in out and "asset-01" in out and "ip-" in out


def test_email_localpart_never_survives():
    out = Redactor(True).text("alerts+sec@corp.example.co.uk raised it")
    assert "alerts" not in out and "@corp" not in out and "email-01" in out


def test_non_ip_colon_tokens_untouched():
    out = Redactor(True).text("at 12:34:56, mac 00:1b:44:11:3a:b7")
    assert "12:34:56" in out and "00:1b:44:11:3a:b7" in out


def test_stable_pseudonyms():
    R = Redactor(True)
    a = R.text("host one.example.com")
    b = R.text("host one.example.com again")
    assert R._host["one.example.com"] in a and R._host["one.example.com"] in b


# ---- one module, three policies (asm.redaction) -------------------------------------------------
from asm.redaction import AI_INPUT, DEMO, SHARE_PACK, Redactor as R2  # noqa: E402

SAMPLE = ("Host api.acme.com (203.0.113.5, 2001:db8::7) mails Jane.Doe@acme.com; root acme.com; "
          "see https://nvd.nist.gov/vuln/detail/CVE-2023-4448 and attack.mitre.org; utm_source=acme")
RAW = ("api.acme.com", "203.0.113.5", "2001:db8::7", "Jane.Doe@acme.com", "jane.doe", "acme.com")


def test_every_policy_leaves_no_raw_value():
    for policy in (SHARE_PACK, AI_INPUT, DEMO):
        out = R2(policy, root="acme.com").document(SAMPLE)
        for raw in RAW:
            assert raw.lower() not in out.lower(), (policy.name, raw, out)
        # standards references survive so mapped links keep working
        assert "nvd.nist.gov" in out and "attack.mitre.org" in out, (policy.name, out)


def test_root_is_asset_01_and_only_demo_masks_the_brand():
    assert R2(SHARE_PACK, root="acme.com").host("ACME.com") == "asset-01"
    assert "utm_source=asset-01" in R2(DEMO, root="acme.com").text("utm_source=acme")
    assert "utm_source=acme" in R2(SHARE_PACK, root="acme.com").text("utm_source=acme")


def test_seal_catches_known_values_a_field_pass_missed():
    R = R2(SHARE_PACK, root="acme.com", known=["mail.acme.com", "198.51.100.9"])
    src = '#set document(title: "Report — acme.com")\n#text[mail.acme.com on 198.51.100.9, shadow.acme.com]'
    out = R.seal(src)
    assert "acme.com" not in out and "198.51.100.9" not in out
    assert out.startswith('#set document(title: "Report — asset-01")')       # Typst code itself untouched
    assert "shadow.asset-01" in out                                            # unknown subdomain: apex still masked
    assert R.seal("198.51.100.90") == "198.51.100.90"                         # no partial-IP hits


def test_restore_maps_pseudonyms_back():
    R = R2(AI_INPUT, root="acme.com")
    red = R.document("api.acme.com at 203.0.113.5 for ops@acme.com")
    assert "acme" not in red
    assert R.restore(f"Patch {red}.") == "Patch api.acme.com at 203.0.113.5 for ops@acme.com."
    assert R.restore("asset-99 unknown") == "asset-99 unknown"


def test_walk_redacts_host_and_address_keys():
    """host_findings and hosts_resolved_by are keyed by host name (#418)."""
    R = R2(DEMO, root="client.example")
    out = R.walk({"host_findings": {"vpn.client.example": [1], "10.1.2.3": [2]}, "hosts": ["vpn.client.example"], "nvd.nist.gov": 1, "vpn.client.example:443": 2})
    assert list(out["host_findings"]) == [out["hosts"][0], R.ip("10.1.2.3")]
    assert out["hosts"][0].startswith("asset-") and "nvd.nist.gov" in out
    assert not any("client.example" in k for k in out)
