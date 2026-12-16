from __future__ import annotations

import csv
import difflib
import io
import re
import unicodedata
import xml.etree.ElementTree as ET
from typing import Any

from sharkit.network.feeds import FeedError, fetch_feed
from sharkit.tools.base import (
    ExecutionContext,
    OptionDefinition,
    Result,
    Tool,
    ToolMetadata,
    parse_bool,
)

# Official, public, government-published lists (read-only downloads).
# OFAC SDN: US Treasury, plain CSV. UN: Security Council consolidated XML.
OFAC_SDN_CSV = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV"
UN_CONSOLIDATED_XML = "https://scsanctions.un.org/resources/xml/en/consolidated.xml"
OFAC_CACHE = "ofac_sdn.csv"
UN_CACHE = "un_consolidated.xml"
FEED_TTL_HOURS = 24.0 * 7

DEFAULT_THRESHOLD = 0.85
DEFAULT_LIMIT = 25
NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
STOPWORDS = frozenset({"the", "of", "and", "al", "el"})


def normalize(text: str) -> str:
    """Casefold, strip accents and punctuation: 'Vladímir Pútin' -> 'vladimir putin'."""
    decomposed = unicodedata.normalize("NFKD", text)
    ascii_like = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return " ".join(NON_ALNUM_RE.sub(" ", ascii_like.lower()).split())


def tokens(text: str) -> frozenset[str]:
    return frozenset(t for t in text.split() if t not in STOPWORDS)


def similarity(query_norm: str, query_tokens: frozenset[str], candidate: str) -> float:
    """Name similarity in [0, 1].

    - identical normalized strings score 1.0;
    - one full name being a token-subset of the other (order-insensitive,
      which covers 'JOHN SMITH' vs 'SMITH, JOHN') scores 0.95;
    - otherwise the usual sequence ratio, with a cheap length prefilter.
    """
    if not candidate or not query_norm:
        return 0.0
    if candidate == query_norm:
        return 1.0
    candidate_tokens = tokens(candidate)
    if candidate_tokens and (
        query_tokens <= candidate_tokens or candidate_tokens <= query_tokens
    ):
        return 0.95
    if abs(len(candidate) - len(query_norm)) > max(len(query_norm), 8):
        return 0.0
    return difflib.SequenceMatcher(None, query_norm, candidate).ratio()


def _ofac_rows(content: bytes) -> list[dict[str, str]]:
    """Parse OFAC SDN.CSV: ent_num, name, type, program, title, ... (no header)."""
    rows: list[dict[str, str]] = []
    text = content.decode("utf-8", "replace")
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 4:
            continue
        name = row[1].strip()
        if not name or name == "SDN_Name":
            continue
        program = row[3].strip()
        title = row[4].strip() if len(row) > 4 else ""
        if title in ("", "-0-"):
            title = ""
        kind = row[2].strip().lower()
        if kind not in ("individual", "vessel", "aircraft"):
            kind = "entity"
        detail = " — ".join(p for p in (program, title) if p and p != "-0-")
        rows.append({"name": name, "kind": kind, "detail": detail, "source": "OFAC SDN"})
    return rows


def _text(element: ET.Element | None) -> str:
    if element is None or element.text is None:
        return ""
    return element.text.strip()


def _un_rows(content: bytes) -> list[dict[str, str]]:
    """Parse the UN consolidated list: individuals (FIRST..FOURTH_NAME) and
    entities (FIRST_NAME carries the entity name), plus a.k.a. aliases."""
    rows: list[dict[str, str]] = []
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return rows

    for tag, list_tag, alias_tag in (
        ("INDIVIDUAL", "INDIVIDUALS", "INDIVIDUAL_ALIAS"),
        ("ENTITY", "ENTITIES", "ENTITY_ALIAS"),
    ):
        for entry in root.findall(f".//{list_tag}/{tag}"):
            parts = [
                _text(entry.find(first))
                for first in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")
            ]
            primary = " ".join(p for p in parts if p)
            if not primary:
                continue
            list_type = _text(entry.find("UN_LIST_TYPE"))
            listed_on = _text(entry.find("LISTED_ON"))
            detail = " — ".join(p for p in (list_type, f"listed {listed_on}") if p)
            rows.append(
                {
                    "name": primary,
                    "kind": "individual" if tag == "INDIVIDUAL" else "entity",
                    "detail": detail,
                    "source": "UN",
                }
            )
            for alias in entry.findall(alias_tag):
                alias_name = _text(alias.find("ALIAS_NAME"))
                if alias_name:
                    rows.append(
                        {
                            "name": alias_name,
                            "kind": f"alias of {primary[:40]}",
                            "detail": detail,
                            "source": "UN",
                        }
                    )
    return rows


class SanctionCheckTool(Tool):
    metadata = ToolMetadata(
        name="sanction_check",
        description=(
            "Screen names on sanctions lists"
        ),
        category="osint.recon.financial",
        author="sharkit",
        version="0.1.0",
        safety="moderate",
        color="#8E44AD",
        examples=[
            "sharkit run sanction_check --name alice",
            "sharkit run sanction_check --name alice --source ofac",
        ],
        tags=["sanctions", "ofac", "watchlist", "compliance"],
    )

    def __init__(self) -> None:
        self._options: dict[str, OptionDefinition] = {
            "name": OptionDefinition(
                name="name",
                description="Person or entity name to screen (accents and order are ignored)",
                required=True,
            ),
            "source": OptionDefinition(
                name="source",
                description="Which list to screen against",
                required=False,
                default="all",
                choices=["all", "ofac", "un"],
            ),
            "threshold": OptionDefinition(
                name="threshold",
                description="Minimum similarity to report, 0.0-1.0",
                required=False,
                default=str(DEFAULT_THRESHOLD),
            ),
            "limit": OptionDefinition(
                name="limit",
                description="Maximum number of matches to display",
                required=False,
                default=str(DEFAULT_LIMIT),
            ),
            "refresh": OptionDefinition(
                name="refresh",
                description="Re-download the lists instead of using the cached copies",
                required=False,
                default="false",
                type="bool",
            ),
        }

    def get_options(self) -> dict[str, OptionDefinition]:
        return self._options

    def execute(self, context: ExecutionContext) -> Result:
        raw_name = (context.options.get("name") or "").strip()
        if not raw_name:
            return Result(success=False, error="Option 'name' is required.")
        query = normalize(raw_name)
        query_tokens = tokens(query)
        if not query:
            return Result(success=False, error="The name has no letters or digits to match on.")

        source = (context.options.get("source") or "all").strip().lower()
        if source not in ("all", "ofac", "un"):
            source = "all"
        try:
            threshold = float(context.options.get("threshold") or DEFAULT_THRESHOLD)
        except ValueError:
            threshold = DEFAULT_THRESHOLD
        threshold = min(max(threshold, 0.0), 1.0)
        try:
            limit = int(context.options.get("limit") or DEFAULT_LIMIT)
        except ValueError:
            limit = DEFAULT_LIMIT
        limit = max(1, min(limit, 200))
        ttl = 0.0 if parse_bool(context.options.get("refresh")) else FEED_TTL_HOURS

        records: list[dict[str, str]] = []
        loaded: list[str] = []
        errors: list[str] = []

        if source in ("all", "ofac"):
            try:
                raw = fetch_feed(OFAC_SDN_CSV, OFAC_CACHE, ttl_hours=ttl)
                ofac = _ofac_rows(raw)
                records.extend(ofac)
                loaded.append(f"OFAC SDN ({len(ofac)} records)")
            except (FeedError, OSError) as exc:
                errors.append(f"OFAC SDN: {exc}")
        if source in ("all", "un"):
            base = len(records)
            try:
                raw = fetch_feed(UN_CONSOLIDATED_XML, UN_CACHE, ttl_hours=ttl)
                records.extend(_un_rows(raw))
                loaded.append(f"UN ({len(records) - base} records)")
            except (FeedError, OSError) as exc:
                errors.append(f"UN: {exc}")

        if not records:
            detail = "; ".join(errors) or "no list loaded"
            return Result(success=False, error=f"Cannot screen: {detail}.")

        matches: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for record in records:
            score = similarity(query, query_tokens, normalize(record["name"]))
            if score < threshold:
                continue
            key = (record["name"], record["source"])
            if key in seen:
                continue
            seen.add(key)
            matches.append({**record, "score": round(score, 3)})
        matches.sort(key=lambda m: (-m["score"], m["name"].lower()))

        shown = matches[:limit]
        lines = [
            f'Sanctions screening for "{raw_name}" '
            f"(threshold {threshold}, source: {source}):",
            f"  Lists loaded: {', '.join(loaded)}",
            "",
        ]
        if errors:
            lines.append(f"  Partial: {'; '.join(errors)}")
            lines.append("")

        if not shown:
            lines.append("  No match above the threshold.")
            lines.append("")
        else:
            by_source: dict[str, list[dict[str, Any]]] = {}
            for match in shown:
                by_source.setdefault(match["source"], []).append(match)
            for list_name, group in by_source.items():
                lines.append(f"  {list_name} ({len(group)} of {len(matches)} match(es)):")
                for match in group:
                    kind = match["kind"]
                    detail = match["detail"]
                    suffix = f" [{kind}]" if kind else ""
                    if detail:
                        suffix += f" — {detail}"
                    lines.append(f"    {match['score']:.2f}  {match['name']}{suffix}")
                lines.append("")
            if len(matches) > len(shown):
                lines.append(f"  ... {len(matches) - len(shown)} more not shown (raise --limit).")
                lines.append("")

        lines.append(
            "  Source: OFAC SDN (US Treasury) and UN Security Council public lists, "
            "downloaded and matched locally (cached 7 days; --refresh re-downloads)."
        )
        lines.append(
            "  Similarity matches are candidates only — verify identity (date of birth, "
            "nationality, aliases) before drawing any conclusion."
        )

        return Result(
            success=True,
            data={
                "result": "\n".join(lines),
                "query": raw_name,
                "matches": len(matches),
                "shown": len(shown),
                "threshold": threshold,
            },
        )
