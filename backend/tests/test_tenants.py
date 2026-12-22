"""The Microsoft tenants BBOT's azure_tenant module found in discovery, read from its saved output (#323)."""
import json

from hypothesis import given, strategies as st

from asm.tenants import entra_tenants, read_tenants

TID = "11111111-2222-3333-4444-555555555555"
# the shape BBOT 3.1.1 writes (azure_tenant.merge_tenant_data)
RECORD = {"tenant-names": ["acmecorp"], "domains": ["acme.com", "acmecorp.onmicrosoft.com", "Acme-Labs.example", "shop.acme.com"], "tenant-id": TID,
          "federation-brand-name": "Acme Corp", "tenant-region": "EU", "cloud-type": "commercial", "account-type": "Federated",
          "federation-redirect-url": "https://sso.acme.com/adfs/ls/?username=test%40acme.com&wa=wsignin1.0", "directory-sync-enabled": True,
          "desktop-sso-enabled": False, "tenant-branding": {"banner-logo": "https://evil.example/x.png"}}


def write(run_dir, *records, name="discovery_1"):
    d = run_dir / "bbot" / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "output.json").write_text("\n".join(["not json", '{"type": "DNS_NAME", "data": "AZURE_TENANT"}', '["AZURE_TENANT"]',
                                              *(json.dumps({"type": "AZURE_TENANT", "data_json": r, "module": "azure_tenant"}) for r in records)]))


def test_a_tenant_is_read_from_the_saved_discovery_output(tmp_path):
    write(tmp_path, RECORD)
    assert entra_tenants(tmp_path) == [{
        "id": TID, "names": ["acmecorp"], "brand": "Acme Corp", "region": "EU", "cloud": "commercial", "sign_in": "Federated",
        "idp_host": "sso.acme.com",                      # the host only: the address carries an account name
        "signals": ["Directory sync"], "domains": ["acme-labs.example", "acme.com", "shop.acme.com"]}]


def test_the_same_tenant_found_twice_is_one_and_another_is_kept(tmp_path):
    write(tmp_path, RECORD)
    write(tmp_path, {**RECORD, "domains": ["acme.org"]}, {"tenant-names": ["other"], "domains": ["other.example"]}, name="discovery_2")
    first, second = entra_tenants(tmp_path)
    assert first["id"] == TID and "acme.org" in first["domains"] and "acme.com" in first["domains"]
    assert second["id"] is None and second["names"] == ["other"] and second["sign_in"] is None


def test_no_discovery_output_or_no_tenant_is_an_empty_list(tmp_path):
    assert entra_tenants(tmp_path) == []
    write(tmp_path)
    assert entra_tenants(tmp_path) == []


def test_hostile_values_are_dropped_not_shown():
    bad = {"tenant-id": "<script>", "tenant-names": ["ok-name", "<b>", 7, None], "domains": ["a b.com", "evil.example/x", 3, "good.example"],
           "federation-brand-name": "Acme\u202e\x00Corp" + "x" * 500, "tenant-region": {"a": 1}, "cloud-type": "x" * 99, "account-type": "javascript:",
           "federation-redirect-url": "http://[bad", "desktop-sso-enabled": "yes"}
    t = read_tenants([bad])[0]
    assert t["id"] is None and t["names"] == ["ok-name"] and t["domains"] == ["good.example"] and t["signals"] == []
    assert t["region"] is t["cloud"] is t["sign_in"] is t["idp_host"] is None
    assert t["brand"].startswith("AcmeCorp") and len(t["brand"]) <= 120


JSON = st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=20),
                    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.sampled_from(sorted(RECORD)) | st.text(max_size=5), c, max_size=6), max_leaves=12)


@given(st.lists(JSON, max_size=4))
def test_no_record_can_break_the_reader(records):
    json.dumps(read_tenants(records))


def test_the_route_marks_domains_that_are_not_in_scope(authed, tmp_path):
    from pathlib import Path
    from asm.app import state
    client, h = authed[0], authed[1]
    sid = client.post("/api/scans", json={"root_domain": "acme.com"}, headers=h).json()["id"]
    assert client.get(f"/api/scans/{sid}/tenants").json() == {"tenants": []}
    db = state.db()
    run_dir = Path(db.one("SELECT run_dir FROM scans WHERE id = ?", sid)["run_dir"])
    db.close()
    write(run_dir, RECORD)
    t = client.get(f"/api/scans/{sid}/tenants").json()["tenants"][0]
    assert t["domains"] == 3 and t["not_in_scope"] == ["acme-labs.example"]      # shop.acme.com is under the root
    assert client.get("/api/scans/nope/tenants").status_code == 404
