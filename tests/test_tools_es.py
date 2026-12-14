"""Offline tests for the Spain/EU reference tools.

Network tools (``ip_rdap`` / ``ip_ptr``) are only covered through their pure
helpers here; the live paths are exercised manually.
"""

from pathlib import Path

import pytest

from sharkit.tools.base import ExecutionContext, Result
from sharkit.tools.loader import load_tool

TOOLS_DIR = Path(__file__).resolve().parents[1] / "src" / "sharkit" / "tools"
CONFIG_DIR = Path("/tmp")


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


# --- dni_check ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("document", "valid"),
    [
        ("12345678Z", True),
        ("12.345.678-Z", True),
        ("00000000T", True),
        ("54362315K", True),
        ("12345678A", False),  # wrong letter
        ("X1234567L", True),
        ("Z1234567R", True),
        ("X1234567A", False),
        ("A12345674", True),  # digit control allowed for key A
        ("A1234567D", False),  # letter control not allowed for key A
        ("J99216582", True),  # letter control allowed for key J
        ("B12345674", True),
        ("B12345679", False),
    ],
)
def test_dni_check_validity(document: str, valid: bool) -> None:
    result = run("dni_check", document=document)
    assert result.success
    assert result.data["valid"] is valid


def test_dni_check_rejects_letter_for_digit_only_key() -> None:
    # P (corporación local) requires a letter control: "P12345674" (the digit)
    # must be flagged invalid even though the arithmetic digit is 4.
    result = run("dni_check", document="P12345674")
    assert result.success
    assert result.data["valid"] is False


def test_dni_check_reports_expected_letter() -> None:
    text = body(run("dni_check", document="12345678Z"))
    assert "Expected: 12345678Z" in text
    assert "mod 23" in text


def test_dni_check_unparseable_input() -> None:
    result = run("dni_check", document="hello")
    assert not result.success


def test_dni_check_calculates_missing_letter() -> None:
    result = run("dni_check", document="11874422")
    assert result.success
    assert result.data["type"] == "dni"
    assert result.data["computed"] == "11874422M"
    assert result.data["valid"] is True  # completed by the tool itself
    assert "calculator mode" in body(result)


def test_dni_check_calculates_missing_nie_letter() -> None:
    result = run("dni_check", document="X1234567")
    assert result.success
    assert result.data["computed"] == "X1234567L"


def test_dni_check_calculates_missing_cif_control() -> None:
    digit_key = run("dni_check", document="A1234567")
    assert digit_key.data["computed"] == "A12345674"
    letter_key = run("dni_check", document="P1234567")
    assert letter_key.data["computed"] == "P1234567D"


# --- plate_es ----------------------------------------------------------------


def test_plate_es_national() -> None:
    result = run("plate_es", plate="2500 GGT")
    assert result.success
    assert result.data["valid"] is True
    assert result.data["system"] == "national"
    text = body(result)
    assert "Number:  2500" in text
    assert "Letters: GGT" in text


def test_plate_es_national_first_block() -> None:
    result = run("plate_es", plate="0001-BBB")
    assert result.data["valid"] is True
    assert "block BBB = 1 of 8000" in body(result)


def test_plate_es_national_series_includes_s() -> None:
    # 8357 KSY: the official series uses 20 consonants (S included), which is
    # what makes 20^3 * 10000 = 80 million combinations.
    result = run("plate_es", plate="8357 KSY")
    assert result.data["valid"] is True
    text = body(result)
    assert "Letters: KSY" in text
    assert "of 8000" in text


def test_plate_es_national_rejects_vowels() -> None:
    result = run("plate_es", plate="C1234ABC")
    assert result.success
    assert result.data["valid"] is False
    assert "invalid" in body(result)


def test_plate_es_diplomatic() -> None:
    result = run("plate_es", plate="CD123456")
    assert result.data["valid"] is True
    assert result.data["system"] == "diplomatic"
    assert "diplomatic" in body(result)


def test_plate_es_provincial_1971() -> None:
    result = run("plate_es", plate="B-1234-AB")
    assert result.data["valid"] is True
    assert result.data["system"] == "provincial-alphanumeric"
    assert "Barcelona" in body(result)


def test_plate_es_provincial_numeric() -> None:
    result = run("plate_es", plate="M-123456")
    assert result.data["valid"] is True
    assert result.data["system"] == "provincial-numeric"
    assert "Madrid" in body(result)


def test_plate_es_unknown_shape() -> None:
    result = run("plate_es", plate="1234AVA")
    assert result.success
    assert result.data["valid"] is False


def test_plate_es_special_series() -> None:
    result = run("plate_es", plate="C0001GGT")
    assert result.data["valid"] is True
    assert result.data["system"] == "special"


# --- plate_eu ----------------------------------------------------------------


def test_plate_eu_candidates_for_shared_shape() -> None:
    result = run("plate_eu", plate="AB123CD")
    assert result.success
    assert result.data["valid"] is True
    assert "Candidates:" in body(result)


def test_plate_eu_strip_confirms_country() -> None:
    result = run("plate_eu", plate="E 2500 GGT")
    assert result.data["valid"] is True
    text = body(result)
    assert "Strip:   E = Spain" in text
    assert "confirmed by strip + shape" in text


def test_plate_eu_strip_keeps_hint_on_shape_mismatch() -> None:
    result = run("plate_eu", plate="E 1234 ABC")
    assert result.success
    assert result.data["valid"] is False
    text = body(result)
    assert "E = Spain" in text  # the country hint survives the bad number
    assert "shape mismatch" in text


def test_plate_eu_country_option_validates_shape() -> None:
    ok = run("plate_eu", plate="2500 GGT", country="ES")
    assert ok.data["valid"] is True
    bad = run("plate_eu", plate="AB123CD", country="DE")
    assert bad.success
    assert bad.data["valid"] is False
    assert "Looks like:" in body(bad)


def test_plate_eu_unknown_country_option() -> None:
    result = run("plate_eu", plate="2500 GGT", country="XX")
    assert not result.success


# --- iban_check --------------------------------------------------------------


def test_iban_check_valid_spanish() -> None:
    result = run("iban_check", iban="ES91 2100 0418 4502 0005 1332")
    assert result.success
    assert result.data["valid"] is True
    text = body(result)
    assert "Entity:  2100 = CaixaBank" in text
    assert "MOD-97:  valid" in text


def test_iban_check_converts_spanish_ccc() -> None:
    result = run("iban_check", iban="21000418401234567891")
    assert result.data["valid"] is True
    assert "converted to IBAN ES66" in body(result)


def test_iban_check_rejects_bad_checksum() -> None:
    result = run("iban_check", iban="ES91 2100 0418 4502 0005 1333")
    assert result.success
    assert result.data["valid"] is False


@pytest.mark.parametrize("iban", ["DE89 3704 0044 0532 0130 00", "GB29 NWBK 6016 1331 9268 19"])
def test_iban_check_foreign_countries(iban: str) -> None:
    assert run("iban_check", iban=iban).data["valid"] is True


def test_iban_check_unknown_country() -> None:
    result = run("iban_check", iban="XX11 1111 1111 1111 1111")
    assert result.success
    assert result.data["valid"] is False


# --- phone_es ----------------------------------------------------------------


def test_phone_es_mobile() -> None:
    result = run("phone_es", number="+34 612 345 678")
    assert result.data["valid"] is True
    assert result.data["kind"] == "mobile"
    assert "+34612345678" in body(result)


def test_phone_es_landline_madrid() -> None:
    result = run("phone_es", number="91 123 45 67")
    assert result.data["kind"] == "landline"
    assert "Madrid" in body(result)


def test_phone_es_landline_8xx_is_twin_of_9xx() -> None:
    result = run("phone_es", number="811234567")
    assert result.data["valid"] is True
    assert "Madrid" in body(result)


def test_phone_es_premium_rate() -> None:
    result = run("phone_es", number="900 12 34 56")
    assert result.data["kind"] == "special / premium rate"
    assert result.data["valid"] is True


def test_phone_es_short_number() -> None:
    result = run("phone_es", number="112")
    assert result.data["kind"] == "short number"
    assert "Emergencias" in body(result)


def test_phone_es_unassigned_range() -> None:
    result = run("phone_es", number="745 123 456")
    assert result.success
    assert result.data["valid"] is False


def test_phone_es_expected_type_mismatch() -> None:
    result = run("phone_es", number="91 123 45 67", type="mobile")
    assert result.success
    assert result.data["valid"] is False
    assert "MISMATCH" in body(result)


def test_phone_es_foreign_number_is_not_validated() -> None:
    result = run("phone_es", number="+351 912 345 678")
    assert result.success
    assert "Portugal" in body(result)


# --- postal_es ---------------------------------------------------------------


def test_postal_es_capital_zone() -> None:
    result = run("postal_es", postal_code="28013")
    assert result.data["valid"] is True
    text = body(result)
    assert "Madrid" in text
    assert "capital area" in text


def test_postal_es_barcelona() -> None:
    assert "Barcelona" in body(run("postal_es", postal_code="08080"))


def test_postal_es_ceuta() -> None:
    text = body(run("postal_es", postal_code="51000"))
    assert "Ceuta" in text


def test_postal_es_province_prefix_only() -> None:
    text = body(run("postal_es", postal_code="28"))
    assert "Province: Madrid" in text
    assert "28001 = Madrid" in text


def test_postal_es_unknown_prefix() -> None:
    result = run("postal_es", postal_code="99999")
    assert result.success
    assert result.data["valid"] is False


# --- cidr_calc ---------------------------------------------------------------


def test_cidr_calc_host_in_network() -> None:
    result = run("cidr_calc", cidr="192.168.1.53/24", split="4")
    assert result.success
    text = body(result)
    assert "Network: 192.168.1.0/24" in text
    assert "254 host addresses" in text
    assert "192.168.1.192/26" in text
    assert "private" in text


def test_cidr_calc_class_a() -> None:
    text = body(run("cidr_calc", cidr="10.0.0.0/8"))
    assert "16777214" in text
    assert "class A" in text


def test_cidr_calc_ipv6_documentation_range() -> None:
    text = body(run("cidr_calc", cidr="2001:db8::1/64"))
    assert "documentation" in text
    assert "IPv6" in text


def test_cidr_calc_rejects_bad_split() -> None:
    result = run("cidr_calc", cidr="10.0.0.0/8", split="1000")
    assert not result.success


def test_cidr_calc_rejects_bad_input() -> None:
    assert not run("cidr_calc", cidr="not-an-ip").success


# --- network helpers (no I/O) ------------------------------------------------


def test_ip_helpers_detect_kinds_and_reverse_pointer() -> None:
    from sharkit.tools.osint.recon.network.ip_ptr import reverse_name
    from sharkit.tools.osint.recon.network.ip_rdap import detect_kind

    assert detect_kind("8.8.8.8") == "ip"
    assert detect_kind("15169") == "asn"
    assert detect_kind("AS15169") == "asn"
    assert detect_kind("999.999.999.999") == "ip"
    assert detect_kind("example.com") == "domain"
    assert reverse_name("8.8.8.8") == "8.8.8.8.in-addr.arpa"


# --- vin_check ---------------------------------------------------------------


def test_vin_check_accepts_oracle_verified_vin() -> None:
    # Check digit confirmed against the NHTSA vPIC decoder.
    result = run("vin_check", vin="1M8GDM9A4XP000561")
    assert result.success
    assert result.data["valid"] is True
    text = body(result)
    assert "Check digit: position 9 = 4, expected 4" in text
    assert "WMI:         1M8 = Motor Coach Industries" in text
    assert "Model year:  X -> 1999 / 2029 (30-year cycle)" in text


def test_vin_check_rejects_wrong_check_digit() -> None:
    result = run("vin_check", vin="1M8GDM9A0XP000001")
    assert result.success
    assert result.data["valid"] is False
    assert "expected X" in body(result)


def test_vin_check_computes_missing_check_digit() -> None:
    # Same VIN with position 9 removed: the tool fills it back in.
    result = run("vin_check", vin="1M8GDM9AXP000001")
    assert result.success
    assert result.data["computed"] == "1M8GDM9AXXP000001"
    assert result.data["valid"] is True
    assert "yes (check digit computed from the VIN)" in body(result)


def test_vin_check_rejects_bad_shapes() -> None:
    assert not run("vin_check", vin="hola").success
    assert not run("vin_check", vin="1M8GDM9A0XP0000011").success


def test_vin_check_rejects_forbidden_letters() -> None:
    result = run("vin_check", vin="WBAIPH5I5BA123456")
    assert result.success
    assert result.data["valid"] is False
    assert "invalid" in body(result)


# --- imei_check --------------------------------------------------------------


def test_imei_check_accepts_valid_imei() -> None:
    result = run("imei_check", imei="356938035643809")
    assert result.success
    assert result.data["valid"] is True
    text = body(result)
    assert "TAC:         35693803" in text
    assert "SNR:         564380" in text
    assert "expected 9 (Luhn)" in text


def test_imei_check_detects_bad_checksum() -> None:
    result = run("imei_check", imei="356938035643800")
    assert result.success
    assert result.data["valid"] is False


def test_imei_check_computes_missing_check_digit() -> None:
    result = run("imei_check", imei="35693803564380")
    assert result.success
    assert result.data["computed"] == "356938035643809"
    assert result.data["valid"] is True
    assert "yes (check digit computed from the number)" in body(result)


def test_imei_check_ignores_separators_and_rejects_bad_length() -> None:
    assert run("imei_check", imei="35-6938 03564380 9").data["valid"] is True
    assert not run("imei_check", imei="123").success


# --- isbn_check --------------------------------------------------------------


def test_isbn_check_isbn13() -> None:
    result = run("isbn_check", isbn="978-84-376-0494-7")
    assert result.success
    assert result.data["valid"] is True
    text = body(result)
    assert "Format:      ISBN-13 (mod 10)" in text
    assert "As ISBN-10:  843760494X (valid)" in text


def test_isbn_check_isbn10() -> None:
    result = run("isbn_check", isbn="0-306-40615-2")
    assert result.success
    assert result.data["valid"] is True
    assert "As ISBN-13:  9780306406157 (valid)" in body(result)


def test_isbn_check_isbn10_check_letter_x() -> None:
    result = run("isbn_check", isbn="080442957X")
    assert result.success
    assert result.data["valid"] is True
    assert "Check char:  X, expected X" in body(result)


def test_isbn_check_plain_ean13_is_not_an_isbn() -> None:
    result = run("isbn_check", isbn="4006381333931")
    assert result.success
    assert result.data["valid"] is True
    assert "not a bookland 978/979 prefix" in body(result)


def test_isbn_check_computes_missing_check_digit() -> None:
    result = run("isbn_check", isbn="978843760494")
    assert result.success
    assert result.data["computed"] == "9788437604947"
    assert result.data["valid"] is True


def test_isbn_check_detects_bad_checksum_and_bad_length() -> None:
    bad = run("isbn_check", isbn="9788437604946")
    assert bad.success and bad.data["valid"] is False
    assert not run("isbn_check", isbn="123").success


# --- email_validate (offline: mx disabled) -----------------------------------


def test_email_validate_accepts_normal_address() -> None:
    result = run("email_validate", email="User@Example.COM", mx="no")
    assert result.success
    assert result.data["valid"] is True
    text = body(result)
    assert "Syntax:     valid" in text
    assert "Local part: user (4 chars)" in text
    assert result.data["domain"] == "example.com"


def test_email_validate_flags_role_and_disposable() -> None:
    result = run("email_validate", email="admin@mailinator.com", mx="no")
    assert result.success
    assert result.data["role"] is True
    assert result.data["disposable"] is True
    assert "Disposable: yes - throwaway service" in body(result)


def test_email_validate_known_provider() -> None:
    result = run("email_validate", email="someone@gmail.com", mx="no")
    assert result.success
    assert result.data["provider"] == "Google Gmail"


def test_email_validate_skips_mx_when_disabled() -> None:
    result = run("email_validate", email="someone@nobody.example", mx="no")
    assert result.success
    assert result.data["mx"] == []
    assert "MX:         skipped (mx disabled)" in body(result)


@pytest.mark.parametrize(
    "address",
    [
        "sin-arroba.com",
        "@vacio.com",
        "doble@@arroba.com",
        "puntos..dobles@x.com",
        "a@b",
        "x@1.2",
        "espacio en@local.com",
    ],
)
def test_email_validate_rejects_bad_syntax(address: str) -> None:
    result = run("email_validate", email=address, mx="no")
    assert result.success
    assert result.data["valid"] is False
    assert "Syntax:     invalid" in body(result)
