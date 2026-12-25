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
    reasons: List[str] = []
    score = 0.0
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()

    if scheme in SUSPICIOUS_SCHEMES:
        reasons.append(f"disallowed_scheme:{scheme}")
        score += 0.9

    if not host:
        reasons.append("missing_host")
        score += 0.5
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
        if "@" in url:
            reasons.append("userinfo_at_redirect_trick")
            score += 0.45
        if any(host.endswith(tld) for tld in RISKY_TLDS):
            reasons.append("high_risk_tld")
            score += 0.25

    if len(url) > 120:
        reasons.append("long_url")
        score += 0.15

    if re.search(r"https?://[^/]+/https?://", url.lower()):
        reasons.append("embedded_url_redirect")
        score += 0.4

    token_hits = sum(1 for tok in LOGIN_TOKENS if tok in path_and_query)
    if token_hits >= 2 and scheme != "https":
        reasons.append("credential_lure_non_https")
        score += 0.35

    if reputation_lookup is not None:
        ext_hits = reputation_lookup(url)
        if ext_hits:
            reasons.extend(ext_hits)
            score += 0.8

    score = min(score, 1.0)
    return UrlVerdict(url=url, score=round(score, 3), flagged=score >= threshold, reasons=reasons)
