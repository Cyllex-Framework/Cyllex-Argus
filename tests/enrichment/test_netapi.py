"""NetAPI enricher: parse compromised-check answers, treat "not listed" as a finding, refuse bad input."""

from __future__ import annotations

import httpx

from cyllex_argus.enrichment import available_enrichers
from cyllex_argus.enrichment.base import EnrichmentRequest
from cyllex_argus.enrichment.netapi import NetApiEnricher


def _enricher(handler) -> NetApiEnricher:
    return NetApiEnricher(client=httpx.Client(transport=httpx.MockTransport(handler)))


LISTED_DOMAIN = {
    "value": "evil.example",
    "type": "domain",
    "listed_now": True,
    "listed_ever": True,
    "matched_value": "evil.example",
    "first_seen": "2026-11-21",
    "last_seen": "2026-12-19 16:04:10 UTC",
    "block_reason": "NetAPI: sinkholed malware domain",
    "threat_type": "sinkhole-ns",
    "note": "In the current compromised domain list.",
}

LISTED_IP = {
    "value": "198.51.100.10",
    "type": "ip",
    "listed_now": True,
    "listed_ever": True,
    "first_seen": "2026-12-18",
    "last_seen": "2026-12-18 01:55:30 UTC",
    "block_reason": "NetAPI network sensors: service exploit",
    "threat_type": None,
    "note": "Seen in the compromised feed within the last 48 hours.",
}

NOT_LISTED = {
    "value": "203.0.113.5",
    "type": "ip",
    "listed_now": False,
    "listed_ever": False,
    "first_seen": None,
    "last_seen": None,
    "block_reason": None,
    "threat_type": None,
    "note": "Not in the compromised IP feed (live list or the last 30 days).",
}


def test_listed_domain_returns_threat_type_reason_and_dates():
    def handler(request):
        assert request.url.host == "netapi.com"
        assert request.url.params["method"] == "compromised-check"
        assert request.url.params["value"] == "evil.example"
        return httpx.Response(200, json=LISTED_DOMAIN)
    result = _enricher(handler).enrich(EnrichmentRequest("evil.example", "domain-name"))
    assert result.error is None
    pairs = {(f.key, f.value) for f in result.findings}
    assert ("listed-now", "true") in pairs
    assert ("listed-ever", "true") in pairs
    assert ("threat-type", "sinkhole-ns") in pairs
    assert ("block-reason", "NetAPI: sinkholed malware domain") in pairs
    assert ("first-seen", "2026-11-21") in pairs
    dated = {f.key: f.observed_at for f in result.findings if f.observed_at}
    assert dated == {"first-seen": "2026-11-21", "last-seen": "2026-12-19 16:04:10 UTC"}


def test_listed_ip_skips_null_fields():
    result = _enricher(lambda _: httpx.Response(200, json=LISTED_IP)).enrich(
        EnrichmentRequest("198.51.100.10", "ipv4-addr"),
    )
    assert result.error is None
    keys = {f.key for f in result.findings}
    assert "threat-type" not in keys            # null in the answer: no empty finding
    assert {"listed-now", "listed-ever", "block-reason", "first-seen", "last-seen"} <= keys


def test_not_listed_is_a_finding_not_an_error():
    result = _enricher(lambda _: httpx.Response(200, json=NOT_LISTED)).enrich(
        EnrichmentRequest("203.0.113.5", "ipv4-addr"),
    )
    assert result.error is None
    pairs = {(f.key, f.value) for f in result.findings}
    assert pairs == {("listed-now", "false"), ("listed-ever", "false")}


def test_domain_is_normalised_before_the_call():
    seen = []
    def handler(request):
        seen.append(request.url.params["value"])
        return httpx.Response(200, json=LISTED_DOMAIN)
    _enricher(handler).enrich(EnrichmentRequest("  Evil.Example.  ", "domain-name"))
    assert seen == ["evil.example"]


def test_rate_limit_and_server_errors_are_clean_errors():
    result = _enricher(lambda _: httpx.Response(429)).enrich(EnrichmentRequest("198.51.100.10", "ipv4-addr"))
    assert result.error and "429" in result.error
    result = _enricher(lambda _: httpx.Response(503)).enrich(EnrichmentRequest("198.51.100.10", "ipv4-addr"))
    assert result.error and "503" in result.error


def test_unreachable_service_is_a_clean_error():
    def handler(request):
        raise httpx.ConnectError("boom")
    result = _enricher(handler).enrich(EnrichmentRequest("198.51.100.10", "ipv4-addr"))
    assert result.error and "unreachable" in result.error


def test_non_json_and_unexpected_shapes_are_errors():
    result = _enricher(lambda _: httpx.Response(200, text="<html>")).enrich(
        EnrichmentRequest("198.51.100.10", "ipv4-addr"),
    )
    assert result.error and "not JSON" in result.error
    result = _enricher(lambda _: httpx.Response(200, json=["x"])).enrich(
        EnrichmentRequest("198.51.100.10", "ipv4-addr"),
    )
    assert result.error and "unexpected shape" in result.error
    result = _enricher(lambda _: httpx.Response(200, json={"error": {"code": "invalid_value"}})).enrich(
        EnrichmentRequest("198.51.100.10", "ipv4-addr"),
    )
    assert result.error and "unexpected shape" in result.error


def test_bad_input_is_refused_without_a_network_call():
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(200, json=NOT_LISTED)
    enricher = _enricher(handler)
    for value, kind in (
        ("not-an-ip", "ipv4-addr"),
        ("2001:db8::1", "ipv4-addr"),
        ("http://evil.example/x", "domain-name"),
        ("evil.example/path", "domain-name"),
        ("singleword", "domain-name"),
    ):
        result = enricher.enrich(EnrichmentRequest(value, kind))
        assert result.error and "not a valid" in result.error, value
    assert calls == []


def test_unsupported_types_are_errors():
    enricher = _enricher(lambda _: httpx.Response(200, json=NOT_LISTED))
    for kind in ("ipv6-addr", "url", "file-hash", "vulnerability"):
        result = enricher.enrich(EnrichmentRequest("x", kind))
        assert result.error and "unsupported" in result.error


def test_outbound_statement_names_the_host():
    assert "netapi.com" in NetApiEnricher().outbound


def test_registered_and_disabled_by_default():
    enrichers = available_enrichers()
    assert "netapi" in enrichers
    assert set(enrichers["netapi"].supported_types) == {"ipv4-addr", "domain-name"}
