"""NetAPI enricher: is this IP or domain on NetAPI's compromised lists?

NetAPI publishes free compromised-indicator lists (CC BY 4.0, no key):

- IPv4 addresses that attacked NetAPI's own honeypot sensors in the last 48 hours, refreshed hourly.
- Domains seen in the last 48 hours: malware domains held by sinkhole name servers, phishing
  domains related to known phishing by shared name servers, addresses and redirects, and the
  CERT Polska phishing list.

The `compromised-check` method of the JSON API answers one lookup per call. The answer says
whether the value is listed now, whether it was ever listed, the first and last time it was seen,
the reason and the threat type. No API key is needed.

Like GreyNoise, "not listed" is a finding and not an error: an address that is absent from a
list of live attackers is information for the analyst. The answer only covers what NetAPI's
sensors and detections saw, so absence is not proof that an indicator is clean.

API reference: https://netapi.com/help/api/#json-api
"""

from __future__ import annotations

import ipaddress
import json
import time
from urllib.parse import quote

import httpx

from cyllex_argus.enrichment.base import (
    EnrichedIndicatorType,
    EnrichmentFinding,
    EnrichmentRequest,
    EnrichmentResult,
)
from cyllex_argus.enrichment.detect import detect_observable_type

CHECK_URL = "https://netapi.com/api-json/?method=compromised-check&value={value}"
MAX_RESPONSE_BYTES = 2_000_000


class NetApiEnricher:
    name: str = "netapi"
    description: str = "NetAPI compromised lists: is this IP or domain listed as attacker, malware or phishing?"
    outbound: str = (
        "The exact IP or domain is sent as a query parameter to netapi.com (free JSON API, no key). "
        "Each lookup is one HTTPS GET; nothing else about the investigation is sent."
    )
    supported_types: tuple[EnrichedIndicatorType, ...] = ("ipv4-addr", "domain-name")

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client if client is not None else httpx.Client(timeout=15.0)

    def enrich(self, request: EnrichmentRequest) -> EnrichmentResult:
        start = time.monotonic()
        if request.indicator_type not in self.supported_types:
            return _done(request, start, error=f"unsupported indicator type {request.indicator_type!r}")
        candidate = request.indicator.strip().lower().rstrip(".")
        if request.indicator_type == "ipv4-addr":
            try:
                valid = isinstance(ipaddress.ip_address(candidate), ipaddress.IPv4Address)
            except ValueError:
                valid = False
            if not valid:
                return _done(request, start, error=f"not a valid IPv4 address: {request.indicator!r}")
        elif detect_observable_type(candidate) != "domain-name":
            return _done(request, start, error=f"not a valid domain name: {request.indicator!r}")
        try:
            response = self._client.get(CHECK_URL.format(value=quote(candidate, safe="")))
            body = response.content[:MAX_RESPONSE_BYTES]
        except httpx.HTTPError as exc:
            return _done(request, start, error=f"NetAPI unreachable: {exc}")
        if response.status_code == 429:
            return _done(request, start, error="NetAPI rate limit (HTTP 429)")
        if response.status_code != 200:
            return _done(request, start, error=f"NetAPI HTTP {response.status_code}")
        try:
            payload = json.loads(body) if body else {}
        except json.JSONDecodeError as exc:
            return _done(request, start, error=f"NetAPI answer was not JSON: {exc}")
        if not isinstance(payload, dict) or "listed_now" not in payload:
            return _done(request, start, error="NetAPI answer had an unexpected shape")
        return _done(request, start, findings=list(_findings(payload, NetApiEnricher.name)))


def _findings(payload: dict, source: str):
    note = payload.get("note")
    yield EnrichmentFinding(
        source=source, key="listed-now", value=str(bool(payload.get("listed_now"))).lower(),
        detail=note if isinstance(note, str) and note else None,
    )
    yield EnrichmentFinding(source=source, key="listed-ever", value=str(bool(payload.get("listed_ever"))).lower())
    for key_in, key_out in (
        ("threat_type", "threat-type"),
        ("block_reason", "block-reason"),
        ("first_seen", "first-seen"),
        ("last_seen", "last-seen"),
    ):
        value = payload.get(key_in)
        if not isinstance(value, str) or not value:
            continue
        yield EnrichmentFinding(
            source=source, key=key_out, value=value,
            observed_at=value if key_out in ("first-seen", "last-seen") else None,
        )


def _done(request, start, *, findings=None, error=None):
    return EnrichmentResult(
        request=request, findings=findings or [], error=error,
        duration_ms=int((time.monotonic() - start) * 1000),
    )
