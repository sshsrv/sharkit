"""Offline tests for the tools added in this round.

Everything here runs without the network: pure helpers, validation errors
and deterministic reports. Live paths (crt.sh, Wayback, Nominatim,
Overpass) are exercised manually.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from sharkit.network.client import Response
from sharkit.tools._external import missing_tool_error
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


# --- extract_entities --------------------------------------------------------


def test_extract_entities_finds_the_common_types() -> None:
    text = (
        "Contact admin@evil.example or +34 612 345 678, server 198.51.100.7, "
        "https://phish.example/login?a=1 CVE-2024-12345, mac 00:11:22:33:44:55 "
        "coords 40.4168,-3.7038 DNI 12345678Z IBAN ES9121000418450200051332 "
        "user @fulano hash e2eec9be6d13b9b58b7f52fbeaadcab9"
    )
    result = run("osint/analytics/text/extract_entities", text=text)
    entities = result.data["entities"]
    assert "admin@evil.example" in entities["emails"]
    assert "+34612345678" in entities["phones"]
    assert "198.51.100.7" in entities["ipv4"]
    assert "https://phish.example/login?a=1" in entities["urls"]
    assert "CVE-2024-12345" in entities["cves"]
    assert "00:11:22:33:44:55" in entities["macs"]
    assert "40.4168, -3.7038" in entities["coordinates"]
    assert "12345678Z" in entities["dnis"]
    assert "ES9121000418450200051332" in entities["ibans"]
    assert "@fulano" in entities["usernames"]
    assert entities["hashes"] == ["md5:e2eec9be6d13b9b58b7f52fbeaadcab9"]


def test_extract_entities_username_needs_a_word_boundary() -> None:
    # Regression: "@@fulano" used to yield "@@fulano" as a username.
    result = run("osint/analytics/text/extract_entities", text="ping @@fulano now")
    entities = result.data["entities"]
    assert entities.get("usernames") == ["@fulano"]


def test_extract_entities_rejects_bad_checksums() -> None:
    text = "DNI 12345678A IBAN ES9121000418450200051333"
    result = run("osint/analytics/text/extract_entities", text=text)
    entities = result.data["entities"]
    assert "dnis" not in entities
    assert "ibans" not in entities


def test_extract_entities_requires_exactly_one_input() -> None:
    assert not run("osint/analytics/text/extract_entities").success
    both = run(
        "osint/analytics/text/extract_entities", text="x", file="/etc/hostname"
    )
    assert not both.success
    assert "not both" in (both.error or "")
    missing = run("osint/analytics/text/extract_entities", file="/no/such/file")
    assert not missing.success


def test_extract_entities_reads_a_file(tmp_path: Path) -> None:
    target = tmp_path / "sample.txt"
    target.write_text("reach me at ops@sharkit.example", encoding="utf-8")
    result = run("osint/analytics/text/extract_entities", file=str(target))
    entities = result.data["entities"]
    assert entities["emails"] == ["ops@sharkit.example"]


# --- email_headers ------------------------------------------------------------


def test_email_headers_spoof_report(tmp_path: Path) -> None:
    eml = tmp_path / "spoof.eml"
    eml.write_text(SPOOF_EML, encoding="utf-8")
    result = run("osint/recon/emails/email_headers", file=str(eml))
    report = body(result)
    assert "Received chain (2 hops, oldest first)" in report
    # The oldest hop is the one that entered the chain first.
    assert report.index("198.51.100.7") < report.index("209.85.220.41")
    assert "SPF:  fail" in report
    assert "DMARC: fail" in report
    assert "Originating IPs: 198.51.100.7" in report
    flags = result.data["flags"]
    assert any("SPF failed" in flag for flag in flags)
    assert any("Return-Path" in flag for flag in flags)
    assert result.data["hops"] == 2


def test_email_headers_accepts_pasted_text() -> None:
    result = run(
        "osint/recon/emails/email_headers",
        text="From: a@example.com\nSubject: hi\n\nbody\n",
    )
    report = body(result)
    assert "From:         a@example.com" in report
    assert "Received chain (0 hops" in report
    assert "none detected" in report


def test_email_headers_input_errors() -> None:
    assert not run("osint/recon/emails/email_headers").success
    both = run(
        "osint/recon/emails/email_headers", file="/etc/hostname", text="x"
    )
    assert not both.success
    missing = run("osint/recon/emails/email_headers", file="/no/such/file")
    assert not missing.success


# --- tool_install -------------------------------------------------------------


def test_tool_install_lists_the_closed_catalog() -> None:
    result = run("system/tool_install", action="list")
    report = body(result)
    assert result.data["count"] >= 14
    assert "sherlock" in report
    assert "Install one with: tool_install" in report
    # Tools without an install spec must never appear in the catalog.
    assert "ip_info" not in report
    assert "geo_calc" not in report


def test_tool_install_rejects_unknown_names_and_actions() -> None:
    outside = run("system/tool_install", action="install", name="curl")
    assert not outside.success
    assert "not an installable external tool" in (outside.error or "")
    bad_action = run("system/tool_install", action="banana")
    assert not bad_action.success
    no_name = run("system/tool_install", action="status")
    assert not no_name.success
    assert "name" in (no_name.error or "")


def test_tool_install_name_choices_accept_short_and_path_forms() -> None:
    loaded = load_tool(TOOLS_DIR, "system/tool_install")
    assert loaded is not None
    choices = loaded[0]().get_options()["name"].choices or []
    # execute()/``_resolve`` accept both spellings, so validation must too.
    assert "sherlock" in choices
    assert "osint/recon/usernames/sherlock" in choices


def test_tool_install_status_reports_the_install_path() -> None:
    result = run("system/tool_install", action="status", name="sherlock")
    report = body(result)
    assert "sherlock" in report
    assert "Upstream:" in report
    assert result.data["name"] == "sherlock"


def test_missing_tool_error_points_at_both_surfaces() -> None:
    message = missing_tool_error("maigret")
    assert 'Tool "maigret" is not installed.' in message
    assert "tool_install" in message
    assert "install maigret" in message


# --- phone_intl ---------------------------------------------------------------


def test_phone_intl_spanish_mobile() -> None:
    result = run("osint/recon/phones/phone_intl", number="+34 612 345 678")
    report = body(result)
    assert "Spain" in report
    assert result.data["normalized"] == "+34612345678"
    assert result.data["possible"] is True
    assert result.data["type"] == "mobile"


def test_phone_intl_national_format_needs_country() -> None:
    missing = run("osint/recon/phones/phone_intl", number="612 345 678")
    assert not missing.success
    assert "--country" in (missing.error or "")
    ok = run("osint/recon/phones/phone_intl", number="612 345 678", country="ES")
    assert ok.data["normalized"] == "+34612345678"
    bad = run("osint/recon/phones/phone_intl", number="612 345 678", country="XX")
    assert not bad.success


def test_phone_intl_zero_zero_prefix_and_lengths() -> None:
    uk = run("osint/recon/phones/phone_intl", number="0044 20 7946 0958")
    assert uk.data["country_code"] == "44"
    assert uk.data["type"] == "fixed line"
    short = run("osint/recon/phones/phone_intl", number="+34 123")
    assert short.data["possible"] is False
    assert "NOT a possible length" in body(short)


def test_phone_intl_rejects_bad_input() -> None:
    assert not run("osint/recon/phones/phone_intl", number="+999123").success
    only_cc = run("osint/recon/phones/phone_intl", number="+34")
    assert not only_cc.success
    assert "calling code" in (only_cc.error or "")


def test_phone_intl_nanp_is_honestly_ambiguous() -> None:
    result = run("osint/recon/phones/phone_intl", number="+1-202-555-0123")
    assert result.data["type"] == "fixed line or mobile"
    assert "NANP" in body(result)


# --- geo_calc -----------------------------------------------------------------


def test_geo_calc_haversine_and_bearing() -> None:
    # A quarter turn along the equator is exactly pi*R/2 with a sphere.
    result = run(
        "geoint/recon/geo/geo_calc",
        action="haversine",
        lat="0",
        lon="0",
        lat2="0",
        lon2="90",
    )
    assert result.data["metres"] == pytest.approx(10007557.2, rel=1e-6)
    bearing = run(
        "geoint/recon/geo/geo_calc",
        action="bearing",
        lat="0",
        lon="0",
        lat2="0",
        lon2="1",
    )
    assert bearing.data["bearing"] == pytest.approx(90.0, abs=0.1)


def test_geo_calc_destination_roundtrip() -> None:
    start = run(
        "geoint/recon/geo/geo_calc",
        action="destination",
        lat="40.4168",
        lon="-3.7038",
        distance="1000",
        bearing="45",
    )
    dest_lat = float(start.data["lat"])
    dest_lon = float(start.data["lon"])
    back = run(
        "geoint/recon/geo/geo_calc",
        action="haversine",
        lat="40.4168",
        lon="-3.7038",
        lat2=str(dest_lat),
        lon2=str(dest_lon),
    )
    assert back.data["metres"] == pytest.approx(1000.0, abs=0.5)


def test_geo_calc_midpoint_and_bbox() -> None:
    mid = run(
        "geoint/recon/geo/geo_calc",
        action="midpoint",
        lat="0",
        lon="0",
        lat2="0",
        lon2="90",
    )
    assert float(mid.data["lat"]) == pytest.approx(0.0, abs=1e-6)
    assert float(mid.data["lon"]) == pytest.approx(45.0, abs=1e-6)
    box = run(
        "geoint/recon/geo/geo_calc",
        action="bbox",
        lat="40.4168",
        lon="-3.7038",
        distance="500",
    )
    assert float(box.data["min_lat"]) < 40.4168 < float(box.data["max_lat"])
    assert float(box.data["min_lon"]) < -3.7038 < float(box.data["max_lon"])
    # 500 m north/south is about 0.0045 degrees.
    span = float(box.data["max_lat"]) - float(box.data["min_lat"])
    assert span == pytest.approx(0.009, rel=0.05)


def test_geo_calc_utm_reference_point() -> None:
    # Madrid, checked against the `utm` library during development.
    result = run(
        "geoint/recon/geo/geo_calc", action="utm", lat="40.4168", lon="-3.7038"
    )
    report = body(result)
    assert "UTM zone 30T" in report
    assert float(result.data["easting"]) == pytest.approx(440290.46, abs=1.0)
    assert float(result.data["northing"]) == pytest.approx(4474257.38, abs=1.0)


def test_geo_calc_validation_errors() -> None:
    bad_lat = run(
        "geoint/recon/geo/geo_calc",
        action="haversine",
        lat="999",
        lon="0",
        lat2="0",
        lon2="1",
    )
    assert not bad_lat.success
    assert "out of range" in (bad_lat.error or "")
    no_second = run(
        "geoint/recon/geo/geo_calc", action="haversine", lat="0", lon="0"
    )
    assert not no_second.success
    bad_action = run("geoint/recon/geo/geo_calc", action="banana")
    assert not bad_action.success
    assert "Choose from" in (bad_action.error or "")
    no_distance = run(
        "geoint/recon/geo/geo_calc", action="destination", lat="0", lon="0"
    )
    assert not no_distance.success
    no_radius = run("geoint/recon/geo/geo_calc", action="bbox", lat="0", lon="0")
    assert not no_radius.success


def test_geo_calc_rejects_non_numeric_coordinates() -> None:
    result = run(
        "geoint/recon/geo/geo_calc",
        action="utm",
        lat="north",
        lon="-3.7",
    )
    assert not result.success


# --- wayback_content (pure helper) -------------------------------------------


def test_wayback_content_extracts_visible_text() -> None:
    from sharkit.tools.osint.recon.web.wayback_content import html_to_text

    html = """
    <html><head><title>Old Page</title>
    <style>.hidden { color: red }</style></head>
    <body><script>alert(1)</script>
    <h1>Welcome</h1><p>First paragraph.</p>
    <p>Second &amp; final.</p></body></html>
    """
    title, text = html_to_text(html)
    assert title == "Old Page"
    assert "Welcome" in text
    assert "First paragraph." in text
    assert "Second & final." in text
    assert "alert" not in text
    assert "color: red" not in text


# --- crtsh (offline validation only) ------------------------------------------


def test_crtsh_rejects_non_bare_domains() -> None:
    result = run(
        "osint/recon/domains/crtsh", domain="https://example.com/path"
    )
    assert not result.success
    assert "bare domain" in (result.error or "")


# --- network tool regressions (faked HTTP layer) ------------------------------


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
    """The module object ``load_tool`` actually uses (``sharkit._dynamic.*``)."""
    loaded = load_tool(TOOLS_DIR, stem)
    assert loaded is not None, f"tool {stem} not found"
    module = sys.modules.get(f"sharkit._dynamic.{stem}")
    assert module is not None, f"module {stem} not imported"
    return module


def test_robots_check_treats_missing_robots_txt_as_a_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Regression: strict=True raised on the 404 before the handler ran, so
    # "no robots.txt" looked like a failed request instead of an answer.
    mod = _dynamic_module("robots_check")

    class FakeClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, *, strict: bool = True) -> Response:
            if strict:
                raise Exception(f"HTTP 404 for {url}")  # what raise_for_status does
            return _response(404)

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/web/robots_check", url="https://example.com")
    assert result.success
    assert "not found" in str(result.data.get("result"))


def test_urlhaus_reports_the_missing_auth_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Regression: without a key the API answers {"error": "Unauthorized"}
    # and the tool used to print "URLs Online: ?" as if it were data.
    mod = _dynamic_module("urlhaus_check")

    class FakeClient:
        def __init__(self, **kwargs: object) -> None:
            self.headers = kwargs.get("headers") or {}

        def post(self, url: str, data: dict[str, str] | None = None) -> Response:
            return _response(200, '{"error": "Unauthorized"}')

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod.httpx, "Client", FakeClient)
    result = run("osint/recon/domains/urlhaus_check", query="example.com", mode="host")
    assert not result.success
    assert "Auth-Key" in (result.error or "")
    assert "URLHAUS_AUTH_KEY" in (result.error or "")


def test_email_reputation_sends_the_api_key_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("email_reputation")
    seen_headers: dict[str, str | None] = {}

    class FakeClient:
        def __init__(self, headers: dict[str, str] | None = None, **kwargs: object) -> None:
            seen_headers["value"] = headers

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(
                200,
                '{"reputation": "high", "suspicious": false, "details": {}}',
            )

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run(
        "osint/recon/emails/email_reputation",
        email="a@example.com",
        api_key="secret123",
    )
    assert result.success
    assert seen_headers["value"] == {"X-EmailRep-Api-Key": "secret123"}


def test_email_reputation_rate_limit_points_at_the_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("email_reputation")

    class FakeClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(429)

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/emails/email_reputation", email="a@example.com")
    assert not result.success
    assert "EMAILREP_API_KEY" in (result.error or "")


def test_email_security_probes_the_custom_dkim_selector_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("email_security")
    queried: list[str] = []

    class FakeClient:
        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10) -> Response:
            name = url.split("name=", 1)[1].split("&", 1)[0]
            queried.append(name)
            if name == "s1.example.com":
                return _response(
                    200, '{"Answer": [{"type": 16, "data": "v=DKIM1; k=rsa"}]}'
                )
            return _response(200, "{}")

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run(
        "osint/recon/emails/email_security", domain="example.com", selector="s1"
    )
    assert result.success
    report = str(result.data.get("result"))
    assert "[selector=s1]" in report
    # The custom selector is probed first among the DKIM queries (SPF and
    # DMARC are looked up before it, and once s1 hits, the built-in list is
    # never reached).
    dkim_queries = [
        name for name in queried if name != "example.com" and "_dmarc" not in name
    ]
    assert dkim_queries[0] == "s1.example.com"


def test_ip_info_passes_the_token_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("ip_info")
    seen_headers: dict[str, str | None] = {}

    class FakeClient:
        def __init__(self, headers: dict[str, str] | None = None, **kwargs: object) -> None:
            seen_headers["value"] = headers

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(200, '{"ip": "8.8.8.8", "city": "Mountain View"}')

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run(
        "osint/recon/network/ip_info", ip="8.8.8.8", token="tok-abc"
    )
    assert result.success
    assert seen_headers["value"] == {"Authorization": "Bearer tok-abc"}
    assert "Mountain View" in str(result.data.get("result"))


def test_ip_geolocate_discloses_the_plain_http_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # ip-api.com's free tier has no HTTPS: the tool must say so out loud.
    mod = _dynamic_module("ip_geolocate")

    class FakeClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            assert url.startswith("http://"), "free tier is HTTP-only"
            return _response(200, '{"status": "success", "country": "United States"}')

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/network/ip_geolocate", ip="8.8.8.8")
    assert result.success
    assert "plain HTTP" in str(result.data.get("result"))


# --- jwt_decode (offline, no network) ----------------------------------------


def _b64url(payload: str) -> str:
    import base64

    return base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")


def test_jwt_decode_reports_claims_and_flags_alg_none() -> None:
    header = _b64url('{"alg":"none","typ":"JWT"}')
    payload = _b64url('{"sub":"x","exp":1}')
    token = f"{header}.{payload}."
    result = run("osint/analytics/text/jwt_decode", token=token)
    text = body(result)
    assert "alg: none" in text
    assert "unsigned" in text
    assert "EXPIRED" in text
    assert result.data["alg"] == "none"


def test_jwt_decode_rejects_wrong_segment_count() -> None:
    result = run("osint/analytics/text/jwt_decode", token="one.two")
    assert not result.success
    assert "3 dot-separated segments" in (result.error or "")


def test_jwt_decode_decodes_time_claims_relative() -> None:
    import time

    exp = int(time.time()) + 90 * 86400
    header = _b64url('{"alg":"HS256"}')
    payload = _b64url('{"sub":"a","exp":' + str(exp) + "}")
    token = f"{header}.{payload}.sig"
    text = body(run("osint/analytics/text/jwt_decode", token=token))
    assert "in 90d" in text
    assert "NOT verified" in text


# --- mac_lookup (IEEE OUI cache faked) ---------------------------------------

OUI_CSV = (
    b"Registry,Assignment,Organization Name,Organization Address\r\n"
    b'MA-L,001A2B,"Ayecom Technology Co., Ltd.","Somewhere CN"\r\n'
    b"MA-L,AABBCC,Other Vendor Inc,Addr\r\n"
    b"MA-S,AABBCC001122,Private Slot Ltd,Addr\r\n"
)


def test_mac_lookup_resolves_oui_from_cached_registry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("mac_lookup")
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: OUI_CSV)
    text = body(run("osint/recon/devices/mac_lookup", mac="00:1A:2B:3C:4D:5E"))
    assert "Ayecom Technology" in text
    assert "6-digit assignment" in text


def test_mac_lookup_prefers_longer_assignment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("mac_lookup")
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: OUI_CSV)
    text = body(run("osint/recon/devices/mac_lookup", mac="AA-BB-CC-00-11-22"))
    assert "Private Slot Ltd" in text
    assert "MA-S" in text  # full 12-digit match, no partial-match note


def test_mac_lookup_flags_locally_administered_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("mac_lookup")
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: OUI_CSV)
    # Second-least-significant bit of the first octet set -> no real vendor.
    text = body(run("osint/recon/devices/mac_lookup", mac="02:1A:2B:3C:4D:5E"))
    assert "locally administered" in text


def test_mac_lookup_rejects_non_mac_input(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("mac_lookup")
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: OUI_CSV)
    result = run("osint/recon/devices/mac_lookup", mac="not-a-mac")
    assert not result.success
    assert "12 hex digits" in (result.error or "")


# --- phish_check (OpenPhish feed faked) --------------------------------------

PHISH_FEED = (
    b"https://paypal-verify.example/login\n"
    b"http://evil.test/other\n"
)


def test_phish_check_matches_exact_and_same_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("phish_check")
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: PHISH_FEED)

    exact = body(run("osint/recon/web/phish_check", url="paypal-verify.example/login"))
    assert "listed as phishing" in exact

    same = body(run("osint/recon/web/phish_check", url="https://paypal-verify.example/other"))
    assert "same host seen in the feed" in same

    clean = body(run("osint/recon/web/phish_check", url="https://safe.example/"))
    assert "not listed" in clean


def test_phish_check_survives_an_empty_feed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("phish_check")
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: b"")
    result = run("osint/recon/web/phish_check", url="https://x.example/")
    assert not result.success
    assert "empty" in (result.error or "")


# --- urlscan_search -----------------------------------------------------------


def test_urlscan_search_detects_the_query_field() -> None:
    mod = _dynamic_module("urlscan_search")
    assert mod.build_query("8.8.8.8", "auto") == "ip:8.8.8.8"
    assert mod.build_query("https://a.example/x", "auto") == "task.url:https://a.example/x"
    assert mod.build_query("example.com", "auto") == "domain:example.com"
    assert mod.build_query("example.com", "ip") == "ip:example.com"


def test_urlscan_search_renders_scans(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("urlscan_search")
    payload = (
        '{"total": 2, "results": [{"_id": "abc-123",'
        ' "task": {"time": "2026-01-01T00:00:00Z", "url": "https://a.example/"},'
        ' "page": {"url": "https://a.example/"},'
        ' "verdicts": {"overall": {"score": 100, "malicious": true}}}]}'
    )

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            assert "q=domain:example.com" in url
            return _response(200, payload)

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/web/urlscan_search", query="example.com"))
    assert "malicious (score 100)" in text
    assert "https://urlscan.io/result/abc-123/" in text


# --- greynoise_check (404 carries the answer) ---------------------------------


def test_greynoise_treats_404_as_not_observed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("greynoise_check")

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(
                404,
                '{"ip": "8.8.8.8", "noise": false, "riot": false,'
                ' "message": "IP not observed scanning the internet."}',
            )

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/network/greynoise_check", ip="8.8.8.8")
    text = body(result)
    assert "Observed scanning : no" in text
    assert result.success and result.data.get("noise") is False


# --- ioc_check ----------------------------------------------------------------


def test_ioc_check_reports_archive_hits_when_nothing_recent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("ioc_check")
    payload = (
        '{"found": false, "query": "bad.example", "window": "365d",'
        ' "records": [], "archive": {"records": [{"type": "domain",'
        ' "value": "bad.example", "first_seen": "2023-01-01",'
        ' "last_seen": "2023-01-02", "count": 3, "users": ["a", "b"],'
        ' "tags": ["c2"]}]}}'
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

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/leaks/ioc_check", value="bad.example"))
    assert "Older archive hits" in text
    assert "reported 3x" in text


def test_ioc_check_says_plainly_when_not_seen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("ioc_check")

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(
                200, '{"found": false, "query": "ok.example", "records": []}'
            )

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/leaks/ioc_check", value="ok.example"))
    assert "not seen" in text


# --- reverse_ip (HackerTarget plain-text) ------------------------------------


def test_reverse_ip_accepts_plain_hostname_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Regression: the parser demanded "host,ip" lines, but the keyless tier
    # answers with bare hostnames, so every real answer looked empty.
    mod = _dynamic_module("reverse_ip")

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(200, "b.example\na.example\nb.example\n")

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/network/reverse_ip", ip="1.2.3.4")
    assert result.success
    assert result.data["count"] == 2
    assert result.data["hostnames"] == ["a.example", "b.example"]


def test_reverse_ip_surfaces_the_tier_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("reverse_ip")

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            return _response(200, "error valid key required")

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    result = run("osint/recon/network/reverse_ip", ip="1.2.3.4")
    assert not result.success
    assert "rate-limited" in (result.error or "")


def test_reverse_ip_rejects_non_ipv4() -> None:
    result = run("osint/recon/network/reverse_ip", ip="2001:db8::1")
    assert not result.success
    assert "IPv4" in (result.error or "")


# --- username_check (WhatsMyName logic, no network) --------------------------

def _wmn_dataset() -> bytes:
    import json

    return json.dumps(
        {
            "sites": [
                {
                    "name": "sitetest",
                    "uri_check": "https://a.example/{account}/",
                    "e_code": 200,
                    "e_string": "profile-marker",
                    "m_code": 404,
                    "m_string": "no such user",
                    "cat": "social",
                },
                {
                    "name": "postsite",
                    "uri_check": "https://api.example/graphql",
                    "e_code": 200,
                    "e_string": '"id":',
                    "m_code": 404,
                    "m_string": "Not Found",
                    "post_body": '{"query":"query{User(name:\\"{account}\\"){id}}"}',
                    "cat": "tech",
                },
            ]
        }
    ).encode()


def test_username_check_classifies_statuses() -> None:
    mod = _dynamic_module("username_check")
    site = {"e_code": 200, "e_string": "marker", "m_code": 404, "m_string": "gone"}
    assert mod._classify(site, 200, "xx marker xx", "u") == "exists"
    assert mod._classify(site, 404, "xx gone xx", "u") == "missing"
    assert mod._classify(site, 404, "whatever", "u") == "missing"  # server said 404
    assert mod._classify(site, 403, "blocked", "u") == "blocked"
    assert mod._classify(site, 500, "boom", "u") == "error"
    # 200 without either marker: a soft-404, must not claim "exists"
    assert mod._classify(site, 200, "marketing page", "u") is None


def test_username_check_builds_urls_for_get_and_post_sites() -> None:
    mod = _dynamic_module("username_check")
    get_site = {"uri_check": "https://a.example/{account}/"}
    assert mod._build_url(get_site, "bob") == "https://a.example/bob/"
    post_site = {
        "uri_check": "https://api.example/graphql",
        "post_body": '{"q": "{account}"}',
    }
    assert mod._build_url(post_site, "bob") == "https://api.example/graphql"
    assert mod._build_url({"uri_check": "https://x.example/"}, "bob") is None


def test_username_check_runs_end_to_end_with_a_faked_dataset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("username_check")
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: _wmn_dataset())

    class FakeResp:
        def __init__(self, status: int, text: str) -> None:
            self.status_code = status
            self.text = text

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str) -> FakeResp:
            if "/bob/" in url:
                return FakeResp(200, "hello profile-marker here")
            return FakeResp(404, "no such user")

        def post(self, url: str, json: object = None) -> FakeResp:  # noqa: A002
            assert isinstance(json, dict)
            return FakeResp(404, "Not Found")

    monkeypatch.setattr(mod.httpx, "Client", FakeClient)
    result = run("osint/recon/usernames/username_check", username="bob")
    text = body(result)
    assert "found on 1 of 2" in text
    assert "sitetest" in text
    assert result.data["found"] == ["sitetest"]
    # the POST (GraphQL) site answered 404 -> counted as not found
    assert "postsite" in text


# --- sanction_check (local matching over faked lists) -------------------------

OFAC_CSV = (
    b'1,"PUTIN, Vladimir Vladimirovich",individual,"RUSSIA-EO14024",'
    b'"President of the Russian Federation"\r\n'
    b'2,"ACME HOLDINGS LLC",-0- ,"SDGT",-0-\r\n'
)

UN_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<CONSOLIDATED_LIST>
  <INDIVIDUALS>
    <INDIVIDUAL>
      <FIRST_NAME>Ibrahim</FIRST_NAME><SECOND_NAME>Awad</SECOND_NAME>
      <UN_LIST_TYPE>ISIL (Da'esh)</UN_LIST_TYPE><LISTED_ON>2014-03-05</LISTED_ON>
      <INDIVIDUAL_ALIAS><ALIAS_NAME>Abu Bakr al-Baghdadi</ALIAS_NAME></INDIVIDUAL_ALIAS>
    </INDIVIDUAL>
  </INDIVIDUALS>
  <ENTITIES>
    <ENTITY>
      <FIRST_NAME>Islamic State</FIRST_NAME>
      <UN_LIST_TYPE>ISIL (Da'esh)</UN_LIST_TYPE><LISTED_ON>2014-03-05</LISTED_ON>
    </ENTITY>
  </ENTITIES>
</CONSOLIDATED_LIST>
"""


def test_sanction_check_normalizes_names_order_insensitively() -> None:
    mod = _dynamic_module("sanction_check")
    q = mod.normalize("Vladímir Pútin")
    assert q == "vladimir putin"
    tokens = mod.tokens(q)
    assert mod.similarity(q, tokens, mod.normalize("PUTIN, Vladimir")) >= 0.85
    assert mod.similarity(q, tokens, mod.normalize("Pedro Sanchez")) < 0.5


def test_sanction_check_parses_ofac_and_un_lists() -> None:
    mod = _dynamic_module("sanction_check")
    ofac = mod._ofac_rows(OFAC_CSV)
    assert len(ofac) == 2
    assert ofac[0]["name"] == "PUTIN, Vladimir Vladimirovich"
    assert ofac[0]["kind"] == "individual"
    assert ofac[1]["kind"] == "entity"
    assert "RUSSIA-EO14024" in ofac[0]["detail"]

    un = mod._un_rows(UN_XML)
    names = {r["name"] for r in un}
    assert "Ibrahim Awad" in names
    assert "Abu Bakr al-Baghdadi" in names  # alias
    assert "Islamic State" in names


def test_sanction_check_screening_is_local_and_reports_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("sanction_check")

    def fake_feed(url: str, filename: str, **kwargs: object) -> bytes:
        return UN_XML if "un.org" in url else OFAC_CSV

    monkeypatch.setattr(mod, "fetch_feed", fake_feed)
    result = run("osint/recon/financial/sanction_check", name="Vladimir Putin")
    text = body(result)
    assert "PUTIN, Vladimir Vladimirovich" in text
    assert "matched locally" in text
    assert result.data["matches"] >= 1


def test_sanction_check_honours_threshold_and_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("sanction_check")
    monkeypatch.setattr(
        mod, "fetch_feed", lambda url, name, **k: UN_XML if "un.org" in url else OFAC_CSV
    )
    # source=un: the OFAC name must not appear
    text = body(
        run(
            "osint/recon/financial/sanction_check",
            name="Vladimir Putin",
            source="un",
        )
    )
    assert "PUTIN" not in text
    # a threshold above 1.0 is clamped, but a threshold of 1.0 still allows
    # an exact normalized hit only
    exact = body(
        run(
            "osint/recon/financial/sanction_check",
            name="ACME HOLDINGS LLC",
            source="ofac",
            threshold="1.0",
        )
    )
    assert "ACME HOLDINGS LLC" in exact


def test_sanction_check_rejects_symbol_only_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("sanction_check")
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: OFAC_CSV)
    result = run("osint/recon/financial/sanction_check", name="---")
    assert not result.success
    assert "letters or digits" in (result.error or "")


# --- OSV: package/CVE advisories -----------------------------------------------


def _osv_module() -> object:
    stem = "osint/recon/domains/osv_check"
    assert load_tool(TOOLS_DIR, stem) is not None
    module = sys.modules.get("sharkit._dynamic.osv_check")
    assert module is not None
    return module


def test_osv_check_package_query(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _osv_module()
    seen: dict[str, object] = {}
    payload = json.dumps(
        {
            "vulns": [
                {
                    "id": "PYSEC-2024-1",
                    "aliases": ["CVE-2024-1234", "GHSA-abcd-efgh-ijkl"],
                    "summary": "Example package vulnerability",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}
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
            seen.update(query)
            return _response(200, payload)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/domains/osv_check", target="example", version="1.0"))
    assert seen["package"] == {"name": "example", "ecosystem": "PyPI", "version": "1.0"}
    assert "PYSEC-2024-1" in text
    assert "CVE-2024-1234" in text
    assert "HIGH" in text
    assert "fixed=1.2.3" in text


def test_osv_check_uses_id_query_for_cve(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _osv_module()
    seen: dict[str, object] = {}

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def post_json(self, url: str, query: dict[str, object], timeout: float = 10) -> Response:
            seen.update(query)
            return _response(200, '{"vulns": []}')

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/domains/osv_check", target="cve-2024-1234"))
    assert seen == {"id": "CVE-2024-1234"}
    assert "0" in text


# --- enrichments: fallbacks and optional sources ------------------------------


def _fixed_client(payload: str, status: int = 200, assert_url: str | None = None):
    """A context-managed HttpClient stand-in returning one canned payload."""

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            if assert_url is not None:
                assert assert_url in url, url
            return _response(status, payload)

        def close(self) -> None:
            return None

    return FakeClient


def test_ip_info_falls_back_to_ipwho_when_ipinfo_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Regression: a rate-limited ipinfo.io used to fail the whole tool even
    # though a keyless HTTPS source could answer.
    mod = _dynamic_module("ip_info")
    ipwho = (
        '{"ip": "8.8.8.8", "success": true, "city": "Mountain View",'
        ' "region": "California", "country": "United States",'
        ' "latitude": 1.0, "longitude": 2.0,'
        ' "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC"},'
        ' "timezone": {"id": "America/Los_Angeles"}}'
    )

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            if "ipinfo.io" in url:
                return _response(429, "rate limited")
            assert "ipwho.is" in url
            return _response(200, ipwho)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/network/ip_info", ip="8.8.8.8"))
    assert "Mountain View" in text
    assert "ipwho.is data instead" in text


def test_cve_search_enriches_with_epss_kev_and_ghsa(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("cve_search")
    nvd = (
        '{"totalResults": 1, "vulnerabilities": [{"cve": {'
        '"id": "CVE-2021-44228", "published": "2021-12-10",'
        '"lastModified": "2026-01-01",'
        '"descriptions": [{"lang": "en", "value": "Log4Shell"}],'
        '"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0,'
        '"baseSeverity": "CRITICAL"}}]},'
        '"weaknesses": [{"description": [{"value": "CWE-502"}]}]}}]}'
    )
    epss = '{"data": [{"cve": "CVE-2021-44228", "epss": "0.99999", "percentile": "1.0"}]}'
    ghsa = (
        '[{"ghsa_id": "GHSA-jfh8-c2jp-5v3q", "severity": "CRITICAL",'
        ' "summary": "Remote code injection",'
        ' "cvss": {"score": 10.0, "severity": "CRITICAL"}}]'
    )
    kev = (
        '{"vulnerabilities": [{"cveID": "CVE-2021-44228",'
        ' "vendorProject": "Apache", "product": "Log4j2",'
        ' "dateAdded": "2021-12-10", "dueDate": "2021-12-24",'
        ' "knownRansomwareCampaignUse": "Known"}]}'
    )
    monkeypatch.setattr(mod, "fetch_feed", lambda *a, **k: kev.encode())

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            if "nvd.nist.gov" in url:
                return _response(200, nvd)
            if "first.org" in url:
                return _response(200, epss)
            if "api.github.com" in url:
                return _response(200, ghsa)
            raise AssertionError(f"unexpected URL {url}")

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/domains/cve_search", query="CVE-2021-44228"))
    assert "EPSS:" in text and "0.99999" in text
    assert "KEV:" in text and "ransomware use: Known" in text
    assert "GHSA:" in text and "GHSA-jfh8-c2jp-5v3q" in text


def test_cve_search_skips_enrichment_for_keyword_searches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Keyword searches fan out over many CVEs: enrichment must stay off.
    mod = _dynamic_module("cve_search")
    nvd = (
        '{"totalResults": 0, "vulnerabilities": []}'
    )
    calls: list[str] = []

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            calls.append(url)
            return _response(200, nvd)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    monkeypatch.setattr(
        mod, "fetch_feed", lambda *a, **k: (_ for _ in ()).throw(AssertionError())
    )
    result = run("osint/recon/domains/cve_search", query="log4j")
    assert result.success
    assert len(calls) == 1  # only NVD, no EPSS/GHSA fan-out


def test_dns_propagation_reports_consensus_and_dnssec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("dns_lookup")
    answer = (
        '{"Status": 0, "AD": true, "Answer": [{"name": "example.com.",'
        ' "type": 1, "TTL": 60, "data": "93.184.216.34"}]}'
    )

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            # AliDNS and doh.pub do not set AD for this record.
            ad = "false" if ("alidns" in url or "doh.pub" in url) else "true"
            return _response(200, answer.replace('"AD": true', f'"AD": {ad}'))

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(
        run("osint/recon/domains/dns_lookup", domain="example.com", type="A",
            propagation="true")
    )
    assert "identical answers from all 4 resolvers" in text
    assert "validated by cloudflare, google" in text


def test_email_security_probes_mta_sts_policy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("email_security")

    def fake_dns(client: object, record: str) -> list[str]:
        if record.startswith("_mta-sts."):
            return ["v=STSv1; id=20260101"]
        if record.startswith("_smtp._tls."):
            return ["v=TLSRPTv1; rua=mailto:postmaster@example.com"]
        if record.startswith("default._bimi."):
            return ["v=BIMI1; a=https://example.com/logo.svg"]
        if record.startswith("v=DMARC1"):
            return ["v=DMARC1; p=reject"]
        if record.startswith("v=spf1"):
            return ["v=spf1 -all"]
        return []

    policy = "version: STSv1\nmode: enforce\nmx: mail.example.com\n"

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            assert "mta-sts.example.com/.well-known/mta-sts.txt" in url
            return _response(200, policy)

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "_dns_query", fake_dns)
    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/emails/email_security", domain="example.com"))
    assert "mode: enforce" in text
    assert "TLS-RPT" in text and "Found" in text
    assert "BIMI" in text


def test_bgpv6_reports_rpki_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("bgpv6")
    payloads = {
        "network-info": (
            '{"status": "ok", "data": {"asns": [15169], "prefix": "8.8.8.0/24"}}'
        ),
        "as-overview": '{"data": {"holder": "GOOGLE - Google LLC"}}',
        "rpki-validation": (
            '{"data": {"status": "valid",'
            ' "validating_roas": [{"origin": "15169", "prefix": "8.8.8.0/24",'
            ' "validity": "valid"}]}}'
        ),
    }

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            for key, payload in payloads.items():
                if f"/{key}/" in url:
                    return _response(200, payload)
            raise AssertionError(f"unexpected URL {url}")

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    text = body(run("osint/recon/network/bgpv6", ip="8.8.8.8"))
    assert "RPKI:      valid (1 ROA(s))" in text
    assert "GOOGLE - Google LLC" in text


def test_vin_check_decodes_through_nhtsa(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _dynamic_module("vin_check")
    payload = (
        '{"Results": [{"Make": "FORD", "Model": "F-150",'
        ' "ModelYear": "2014", "Manufacturer": "FORD MOTOR COMPANY",'
        ' "VehicleType": "TRUCK", "BodyClass": "Pickup",'
        ' "EngineCylinders": "6", "DisplacementL": "3.5",'
        ' "FuelTypePrimary": "Gasoline", "DriveType": "4x4",'
        ' "PlantCity": "Dearborn", "PlantCountry": "United States",'
        ' "ErrorText": ""}]}'
    )
    monkeypatch.setattr(mod, "HttpClient", _fixed_client(payload))
    text = body(
        run("osint/recon/vehicles/vin_check", vin="1FTFW1ET4EFA12345", decode="true")
    )
    assert "NHTSA vPIC decode:" in text
    assert "FORD" in text and "F-150" in text
    assert "2014" in text


def test_crtsh_falls_back_to_certspotter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Regression: crt.sh answers 502 often; without the fallback the tool
    # had nothing to show even though a second public CT log exists.
    mod = _dynamic_module("crtsh")
    certspotter = (
        '[{"id": "1", "dns_names": ["example.com", "www.example.com"],'
        ' "not_before": "2026-01-01T00:00:00Z",'
        ' "not_after": "2027-01-01T00:00:00Z"}]'
    )

    class FakeClient:
        def __init__(self, *a: object, **k: object) -> None:
            pass

        def __enter__(self) -> FakeClient:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def get(self, url: str, timeout: float = 10, strict: bool = True) -> Response:
            if "certspotter" in url:
                return _response(200, certspotter)
            return _response(502, "bad gateway")

        def post(self, url: str, data: object = None, timeout: float = 10,
                 strict: bool = True) -> Response:
            return _response(502, "bad gateway")

        def close(self) -> None:
            return None

    monkeypatch.setattr(mod, "HttpClient", FakeClient)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    text = body(run("osint/recon/domains/crtsh", domain="example.com"))
    assert "Cert Spotter" in text
    assert "www.example.com" in text
