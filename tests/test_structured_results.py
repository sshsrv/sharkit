"""Offline tests for structured (items/count) result data.

These assert the JSON-friendly shape added alongside the existing text
result for selected high-value tools. Text assertions stay minimal here;
the existing tests in test_tools_offline.py cover the rendered output.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from sharkit.network.client import Response
from sharkit.tools.base import ExecutionContext, Result
from sharkit.tools.loader import load_tool

TOOLS_DIR = Path(__file__).resolve().parents[1] / "src" / "sharkit" / "tools"
CONFIG_DIR = Path("/tmp")

SPOOF_EML = """Return-Path: <attacker@evil.example>
Received: from mx.gmail.com (mail.gmail.com [209.85.220.41])
 by mx.example.com with ESMTPS id 4XyZ; Tue, 05 Nov 2026 10:00:00 +0000
Received: from evil.example (unknown [198.51.100.7])
 by mx.gmail.com with ESMTPS id abc; Tue, 05 Nov 2026 09:59:00 +0000
Authentication-Results: mx.example.com;
 spf=fail (example.com) smtp.mailfrom=evil.example;
 dmarc=fail (example.com) header.from=example.com
DKIM-Signature: v=1; a=rsa-sha256; d=evil.example; s=mail; c=relaxed/relaxed; bh=abc; b=def
From: "Banco Example" <security@example.com>
Reply-To: <helpdesk@evil.example>
To: victim@example.org
Subject: Account suspended
Date: Tue, 5 Nov 2026 10:00:00 +0000
Message-ID: <abc@evil.example>
X-Originating-IP: [198.51.100.7]
User-Agent: Mozilla/5.0

Your account is suspended, click here.
"""


def run(stem: str, **options: str) -> Result:
    loaded = load_tool(TOOLS_DIR, stem)
    assert loaded is not None, f"tool {stem} not found"
    tool_class, path = loaded
    tool = tool_class()
    context = ExecutionContext(tool_name=path, options=options, config_dir=CONFIG_DIR)
    return tool.execute(context)


def body(result: Result) -> str:
    assert result.success, result.error
    return str(result.data.get("result", ""))


def _response(status: int, payload: str = "") -> Response:
    return Response(
        status_code=status,
        headers={},
        content=payload.encode(),
        duration=0.01,
        url="https://example.invalid/",
        protocol="HTTP/1.1",
    )


def _dynamic_module(stem: str) -> object:
    loaded = load_tool(TOOLS_DIR, stem)
    assert loaded is not None, f"tool {stem} not found"
    module = sys.modules.get(f"sharkit._dynamic.{stem}")
    assert module is not None, f"module {stem} not imported"
    return module


# --- CVE search ---------------------------------------------------------------


def test_cve_search_structured_items(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("cve_search")
    nvd = json.dumps(
        {
            "totalResults": 1,
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2021-44228",
                        "published": "2021-12-10T10:15:09.143",
                        "lastModified": "2026-01-01T00:00:00.000",
                        "descriptions": [{"lang": "en", "value": "Log4Shell"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "cvssData": {
                                        "baseScore": 10.0,
                                        "baseSeverity": "CRITICAL",
                                    }
                                }
                            ]
                        },
                        "weaknesses": [
                            {"description": [{"value": "CWE-502"}]}
                        ],
                        "configurations": [
                            {
                                "nodes": [
                                    {
                                        "cpeMatch": [
                                            {
                                                "criteria": (
                                                    "cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*"
                                                )
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                }
            ],
        }
    )

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            assert "nvd.nist.gov" in url
            return _response(200, nvd)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: b'{"vulnerabilities": []}')

    result = run("osint/recon/domains/cve_search", query="CVE-2021-44228")
    text = body(result)
    assert "CVE-2021-44228" in text  # text preserved

    items = result.data["items"]
    assert result.data["count"] == 1
    assert isinstance(items, list)
    assert items[0]["id"] == "CVE-2021-44228"
    assert items[0]["severity"] == "CRITICAL"
    assert items[0]["cvss_score"] == "10.0"
    assert items[0]["description"] == "Log4Shell"
    assert items[0]["cwes"] == ["CWE-502"]
    assert items[0]["affected_products"] == ["log4j"]


def test_cve_search_structured_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("cve_search")
    nvd = json.dumps({"totalResults": 0, "vulnerabilities": []})

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(200, nvd)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)

    result = run("osint/recon/domains/cve_search", query="CVE-2099-0000")
    assert result.success
    assert "No CVEs found" in body(result)
    assert result.data["items"] == []
    assert result.data["count"] == 0


# --- OSV ----------------------------------------------------------------------


def test_osv_check_structured_items(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("osv_check")
    payload = json.dumps(
        {
            "vulns": [
                {
                    "id": "PYSEC-2024-1",
                    "aliases": ["CVE-2024-1234", "GHSA-abcd-efgh-ijkl"],
                    "summary": "Example package vulnerability",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "ranges": [
                                {
                                    "events": [
                                        {"introduced": "0"},
                                        {"fixed": "1.2.3"},
                                    ]
                                }
                            ]
                        }
                    ],
                }
            ]
        }
    )

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def post_json(self, url: str, query: dict[str, object], timeout: float = 10) -> Response:
            return _response(200, payload)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/domains/osv_check", target="example", version="1.0")
    text = body(result)
    assert "PYSEC-2024-1" in text  # text preserved
    assert result.data["count"] == 1
    items = result.data["items"]
    assert isinstance(items, list)
    assert items[0]["id"] == "PYSEC-2024-1"
    assert items[0]["severity"] == "HIGH"
    assert items[0]["summary"] == "Example package vulnerability"
    assert items[0]["aliases"] == ["CVE-2024-1234", "GHSA-abcd-efgh-ijkl"]
    assert "fixed=1.2.3" in items[0]["ranges"]


def test_osv_check_structured_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("osv_check")

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def post_json(self, url: str, query: dict[str, object], timeout: float = 10) -> Response:
            return _response(200, '{"vulns": []}')

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/domains/osv_check", target="cve-2024-9999")
    assert result.success
    assert result.data["count"] == 0
    assert result.data["items"] == []


# --- DNS lookup ---------------------------------------------------------------


def test_dns_lookup_structured_items(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("dns_lookup")
    payload = json.dumps(
        {
            "Status": 0,
            "Answer": [
                {
                    "name": "example.com.",
                    "type": 1,
                    "TTL": 300,
                    "data": "93.184.216.34",
                },
                {
                    "name": "example.com.",
                    "type": 1,
                    "TTL": 300,
                    "data": "93.184.216.34",
                },
            ],
        }
    )

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(200, payload)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/domains/dns_lookup", domain="example.com", type="A")
    text = body(result)
    assert "93.184.216.34" in text  # text preserved
    assert result.data["count"] == 1  # deduped
    items = result.data["items"]
    assert items == [
        {"name": "example.com", "type": "A", "value": "93.184.216.34", "ttl": 300}
    ]


def test_dns_lookup_structured_empty_nxdomain(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("dns_lookup")
    payload = json.dumps({"Status": 3, "Answer": []})

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(200, payload)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/domains/dns_lookup", domain="nope.invalid", type="A")
    assert result.success
    assert "NXDOMAIN" in body(result)
    assert result.data["items"] == []
    assert result.data["count"] == 0


def test_dns_lookup_propagation_structured_items(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("dns_lookup")
    answer = json.dumps(
        {
            "Status": 0,
            "AD": True,
            "Answer": [
                {"name": "example.com.", "type": 1, "TTL": 60, "data": "93.184.216.34"}
            ],
        }
    )

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(200, answer)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run(
        "osint/recon/domains/dns_lookup",
        domain="example.com",
        type="A",
        propagation="true",
    )
    assert result.success
    assert result.data["consensus"] is True
    items = result.data["items"]
    assert result.data["count"] == len(items) == 4
    assert all(item["answers"] == ["93.184.216.34"] for item in items)
    assert {item["resolver"] for item in items} == {
        "cloudflare",
        "google",
        "alidns",
        "dohpub",
    }


# --- WHOIS --------------------------------------------------------------------


def test_whois_lookup_structured_items(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("whois_lookup")
    sample = """
Domain Name: EXAMPLE.COM
Registry Domain ID: 2336799_DOMAIN_COM-VRSN
Registrar: Example Registrar, Inc.
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2030-08-13T04:00:00Z
Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
"""

    monkeypatch.setattr(mod, "_query_whois", lambda host, query: sample)
    result = run("osint/recon/domains/whois_lookup", query="example.com")
    text = body(result)
    assert "WHOIS Lookup: example.com" in text  # text preserved
    assert "Example Registrar, Inc." in text

    assert result.data["count"] == 1
    item = result.data["items"][0]
    assert item["query"] == "example.com"
    assert item["registrar"] == "Example Registrar, Inc."
    assert item["created"] == "1995-08-14T04:00:00Z"
    assert item["expires"] == "2030-08-13T04:00:00Z"
    assert item["nameservers"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert item["status"] == ["clientDeleteProhibited", "clientTransferProhibited"]


def test_whois_lookup_structured_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _dynamic_module("whois_lookup")
    monkeypatch.setattr(mod, "_query_whois", lambda host, query: "   \n")
    result = run("osint/recon/domains/whois_lookup", query="missing.invalid")
    assert result.success
    assert "No WHOIS data found" in body(result)
    assert result.data["items"] == []
    assert result.data["count"] == 0


# --- Email headers ------------------------------------------------------------


def test_email_headers_structured_items(tmp_path: Path) -> None:
    eml = tmp_path / "spoof.eml"
    eml.write_text(SPOOF_EML, encoding="utf-8")
    result = run("osint/recon/emails/email_headers", file=str(eml))
    text = body(result)
    assert "Received chain (2 hops, oldest first)" in text  # text preserved

    items = result.data["items"]
    assert result.data["count"] == 2
    assert len(items) == 2
    # Oldest-first order matches the rendered chain.
    assert items[0]["index"] == 1
    assert items[0]["ip"] == "198.51.100.7"
    assert items[0]["from"] == "evil.example"
    assert items[0]["to"] == "mx.gmail.com"
    assert items[1]["index"] == 2
    assert items[1]["ip"] == "209.85.220.41"
    assert items[1]["to"] == "mx.example.com"
    # Auth results are surfaced per hop (global auth, same for each hop).
    assert items[0]["auth_results"] == {"spf": "fail", "dkim": "", "dmarc": "fail"}
    assert items[1]["auth_results"] == items[0]["auth_results"]
    # Existing fields preserved.
    assert result.data["hops"] == 2
    assert result.data["spf"] == "fail"


def test_email_headers_structured_empty() -> None:
    result = run(
        "osint/recon/emails/email_headers",
        text="From: a@example.com\nSubject: hi\n\nbody\n",
    )
    assert result.success
    assert result.data["items"] == []
    assert result.data["count"] == 0
    # Existing fields still present.
    assert result.data["from"] == "a@example.com"
    assert result.data["hops"] == 0
