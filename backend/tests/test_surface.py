import pytest

from asm.surface import classify_host, dedup_tech, is_agent_surface, normalise_tech, peripheral_role


def test_agent_classification():
    assert "mcp" in classify_host("mcp.acme.com")
    assert "mcp" in classify_host("digital-twin-mcp.eu01.acme.com") and "twin" in classify_host("digital-twin-mcp.eu01.acme.com")
    assert "agent" in classify_host("production-agentcody.eu02.acme.com")
    assert "agent" in classify_host("production-aion.eu02.acme.com")
    assert "api" in classify_host("externalapi.acme.com")
    assert "transform" in classify_host("svg-convert-v2-api-cdn.us01.acme.com")
    assert is_agent_surface("mcp.acme.com") and is_agent_surface("production-atrain.eu02.acme.com")
    # must not false-positive on substrings
    assert classify_host("mainsite.example.com") == [] or "agent" not in classify_host("mainsite.example.com")
    assert not is_agent_surface("www.acme.com") and not is_agent_surface("blog.example.com")


def test_tech_dedup():
    assert normalise_tech("amazon") == "AWS" and normalise_tech("Amazon") == "AWS"
    assert normalise_tech("HSTS") == "HSTS" and normalise_tech("hsts") == "HSTS"
    out = dedup_tech(["Amazon", "amazon", "HTTP/3", "http/3", "HSTS", "hsts", "Nginx 1.18.0", "nginx"])
    assert "AWS" in out and out.count("AWS") == 1
    assert "HTTP/3" in out and sum(1 for t in out if t.startswith("HTTP/3")) == 1
    assert "Nginx 1.18.0" in out and "Nginx" not in [t for t in out if t == "Nginx"]   # version kept


@pytest.mark.parametrize("host, role", [
    ("partners.acme.com", "partner"), ("supplier-portal.acme.com", "partner"), ("b2b.eu.acme.co.uk", "partner"), ("vendorhub.acme.com", "partner"),
    ("hr.acme.com", "staff"), ("payroll.acme.com", "staff"), ("crm-emea.acme.com", "staff"), ("mobile-api.acme.com", "mobile"), ("ios.acme.com", "mobile"),
    ("legacy.acme.com", "legacy"), ("shop-old.acme.com", "legacy"), ("old.shop.acme.com", "legacy"),
    ("crm01.acme.com", "staff"), ("old2.acme.com", "legacy"), ("shop_old.acme.com", "legacy"), ("hr_portal.acme.com", "staff"), ("supplier.partners.com.sa", "partner"),
])
def test_peripheral_roles_come_from_the_name(host, role):            # #383
    assert peripheral_role(host) == role and role in classify_host(host)


@pytest.mark.parametrize("host", ["www.acme.com", "partners.com", "www.partners.com", "legacy.co.uk", "www.partners.com.sa", "partners.co.th", "www.partners.gob.mx", "www.partners.go.th", "staffing.acme.com", "staffordshire.acme.com", "threads.acme.com", "chrome.acme.com", "gold.acme.com", "automobile.acme.com",
                                  "folders.acme.com", "portal.acme.com", "", "acme.com"])
def test_other_names_have_no_role(host):                             # the company's own domain name says nothing about a host
    assert peripheral_role(host) is None
