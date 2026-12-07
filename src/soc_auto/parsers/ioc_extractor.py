"""Indicator of Compromise (IOC) extraction and classification utilities."""

from __future__ import annotations

import ipaddress
import re

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\]\)]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b"
)

_IGNORED_EXTENSIONS = {
    "log",
    "txt",
    "json",
    "jsonl",
    "yml",
    "yaml",
    "xml",
    "csv",
    "py",
    "js",
    "ts",
    "html",
    "css",
    "php",
    "jsp",
    "asp",
    "aspx",
    "exe",
    "dll",
    "sh",
    "ps1",
    "bat",
    "bin",
    "tar",
    "gz",
    "zip",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "ico",
    "db",
    "conf",
    "cfg",
    "ini",
    "local",
    "so",
}


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)


def is_internal_ip(ip_str: str) -> bool:
    """Return True if IP belongs to RFC1918, loopback, link-local, or ULA ranges."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return any(ip_obj in net for net in _RFC1918_NETS) or ip_obj.is_multicast
    except ValueError:
        return False


def is_public_ip(ip_str: str) -> bool:
    """Return True if IP is non-internal and valid."""
    try:
        ipaddress.ip_address(ip_str)
        return not is_internal_ip(ip_str)
    except ValueError:
        return False


def classify_ioc(ioc: str) -> str:
    """Infer IOC type from string value."""
    val = ioc.strip()
    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        pass
    if _URL_RE.fullmatch(val):
        return "url"
    if _SHA256_RE.fullmatch(val):
        return "sha256"
    if _SHA1_RE.fullmatch(val):
        return "sha1"
    if _MD5_RE.fullmatch(val):
        return "md5"
    if _EMAIL_RE.fullmatch(val):
        return "email"
    if _CVE_RE.fullmatch(val):
        return "cve"
    if _DOMAIN_RE.fullmatch(val):
        return "domain"
    return "unknown"


def extract_iocs(text: str, include_private_ips: bool = False) -> dict[str, list[str]]:
    """Extract deduplicated IOCs categorized by type from arbitrary text."""
    if not text:
        return {}

    urls = sorted(set(_URL_RE.findall(text)))
    emails = sorted(set(e.lower() for e in _EMAIL_RE.findall(text)))
    cves = sorted(set(c.upper() for c in _CVE_RE.findall(text)))

    sha256s = sorted(set(h.lower() for h in _SHA256_RE.findall(text)))
    sha1s = sorted(set(h.lower() for h in _SHA1_RE.findall(text)))
    # Filter md5s that aren't substrings of longer hashes already captured
    raw_md5s = {h.lower() for h in _MD5_RE.findall(text)}
    md5s = sorted(h for h in raw_md5s if not any(h in longer for longer in (*sha256s, *sha1s)))

    ips: list[str] = []
    seen_ips: set[str] = set()
    for candidate in _IPV4_RE.findall(text):
        if candidate in seen_ips:
            continue
        try:
            ip_obj = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if include_private_ips or not is_internal_ip(candidate):
            seen_ips.add(candidate)
            ips.append(candidate)

    domains: list[str] = []
    seen_domains: set[str] = set()
    email_domains = {e.split("@", 1)[1] for e in emails}
    for dom in _DOMAIN_RE.findall(text):
        d = dom.lower().rstrip(".")
        tld = d.rsplit(".", 1)[-1]
        if tld in _IGNORED_EXTENSIONS:
            continue
        if d in seen_domains or d in seen_ips:
            continue
        if d in email_domains:
            continue
        seen_domains.add(d)
        domains.append(d)

    result: dict[str, list[str]] = {}
    if ips:
        result["ips"] = sorted(ips)
    if domains:
        result["domains"] = sorted(domains)
    if urls:
        result["urls"] = urls
    if sha256s:
        result["sha256"] = sha256s
    if sha1s:
        result["sha1"] = sha1s
    if md5s:
        result["md5"] = md5s
    if emails:
        result["emails"] = emails
    if cves:
        result["cves"] = cves
    return result


def merge_iocs(*ioc_dicts: dict[str, list[str]]) -> dict[str, list[str]]:
    """Merge multiple IOC dictionaries cleanly without duplicates."""
    merged: dict[str, set[str]] = {}
    for d in ioc_dicts:
        if not d:
            continue
        for k, values in d.items():
            if not values:
                continue
            merged.setdefault(k, set()).update(values)
    return {k: sorted(v) for k, v in merged.items() if v}
