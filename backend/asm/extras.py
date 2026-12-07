"""Stages added in v0.6: deeper takeover, CDN, email and TLS checks, cloud inventory, exposure intelligence,
lookalike monitoring, and an optional passive SpiderFoot sidecar.

Defaults stay non-invasive. Every tool here is passive (no traffic to your hosts), DNS-only or light-touch.
The few options that go further are off unless switched on per scan, and the UI warns about them:
  - testssl_vuln_checks: testssl.sh's vulnerability probes (Heartbleed, CCS, ROBOT, ...) send malformed handshakes
  - email_starttls: checkdmarc connects to your mail servers on port 25 to test STARTTLS
  - opensquat_portcheck: openSquat connects to suspected lookalike domains (someone else's servers) on 80/443
Free services are the default; anything that needs a paid plan is labelled and off until a key/plan is present.
"""
from __future__ import annotations

from .scan_run.stages._common import _extra_ips, _http_code, _load_json_any, _own_ips, _under  # noqa: F401  (re-exported; canonical home scan_run.stages._common)
from .scan_run.stages.cdn import parse_cdncheck, st_cdn  # noqa: F401
from .scan_run.stages.squat import parse_opensquat, st_squat  # noqa: F401
from .scan_run.stages.spiderfoot import st_spiderfoot  # noqa: F401
from .scan_run.stages.urlscan import st_urlscan  # noqa: F401
from .scan_run.stages.feeds import st_feeds  # noqa: F401
from .scan_run.stages.port_check import st_port_check  # noqa: F401
from .scan_run.stages.dns import st_dns  # noqa: F401
from .scan_run.stages.tls_deep import st_tls_deep, parse_testssl  # noqa: F401
from .scan_run.stages.cloudlist import st_cloudlist, cloudlist_import_path, parse_cloudlist, cloudlist_provider_config  # noqa: F401
from .scan_run.stages.takeover import st_takeover, parse_dnsreaper  # noqa: F401
from .scan_run.stages.tech import st_tech, _find_tech_dir  # noqa: F401
from .scan_run.stages.email import email_findings  # noqa: F401
from .scan_run.stages.intel import st_intel, _parse_nvd, _version_in_range  # noqa: F401

TAKEOVER_TOOLS = ("bbot:baddns", "dnsreaper")
