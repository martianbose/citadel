import ipaddress
import re
from dataclasses import dataclass
from typing import Callable, List, Optional
from urllib.parse import urlparse

SUSPICIOUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
RISKY_TLDS = {".zip", ".mov", ".tk", ".ml", ".ga", ".cf", ".gq", ".top"}
LOGIN_TOKENS = ("login", "verify", "update", "secure", "account", "wallet", "signin")


@dataclass
class UrlVerdict:
    url: str
    score: float
    flagged: bool
    reasons: List[str]


def _is_ip_host(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def evaluate_url(
    url: str,
    threshold: float = 0.65,
    reputation_lookup: Optional[Callable[[str], List[str]]] = None,
) -> UrlVerdict:
    raw = url if isinstance(url, str) else ""
    cleaned = raw.strip()
    reasons: List[str] = []
    score = 0.0

    if not cleaned or any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        reasons.append("malformed_or_control_chars")
        score += 0.9

    try:
        parsed = urlparse(cleaned)
    except ValueError:
        reasons.append("url_parse_error")
        return UrlVerdict(url=raw, score=1.0, flagged=True, reasons=reasons)

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()

    if scheme in SUSPICIOUS_SCHEMES:
        reasons.append(f"disallowed_scheme:{scheme}")
        score += 0.9

    if not host:
        reasons.append("missing_host")
        score += 0.5
        if not scheme or "://" not in cleaned:
            reasons.append("malformed_url_syntax")
            score += 0.25
    else:
        if _is_ip_host(host):
            reasons.append("ip_literal_host")
            score += 0.45
        if "xn--" in host:
            reasons.append("punycode_idn_homoglyph")
            score += 0.4
        if host.count(".") >= 4:
            reasons.append("excessive_subdomains")
            score += 0.25
        if "@" in cleaned:
            reasons.append("userinfo_at_redirect_trick")
            score += 0.45
        if any(host.endswith(tld) for tld in RISKY_TLDS):
            reasons.append("high_risk_tld")
            score += 0.25

    if len(cleaned) > 120:
        reasons.append("long_url")
        score += 0.15

    if re.search(r"https?://[^/]+/https?://", cleaned.lower()):
        reasons.append("embedded_url_redirect")
        score += 0.4

    token_hits = sum(1 for tok in LOGIN_TOKENS if tok in path_and_query)
    if token_hits >= 2 and scheme != "https":
        reasons.append("credential_lure_non_https")
        score += 0.35

    if reputation_lookup is not None:
        ext_hits = reputation_lookup(cleaned)
        if ext_hits:
            reasons.extend(ext_hits)
            score += 0.8

    score = min(score, 1.0)
    return UrlVerdict(url=raw, score=round(score, 3), flagged=score >= threshold, reasons=reasons)
