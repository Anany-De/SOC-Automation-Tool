"""Log parsing and IOC extraction subpackage."""

from soc_auto.parsers.base import LogParser, LogParserRegistry
from soc_auto.parsers.firewall import FirewallParser
from soc_auto.parsers.ioc_extractor import classify_ioc, extract_iocs, is_internal_ip, is_public_ip, merge_iocs
from soc_auto.parsers.json_events import JsonEventParser
from soc_auto.parsers.syslog_auth import SyslogAuthParser
from soc_auto.parsers.web_access import WebAccessParser

__all__ = [
    "FirewallParser",
    "JsonEventParser",
    "LogParser",
    "LogParserRegistry",
    "SyslogAuthParser",
    "WebAccessParser",
    "classify_ioc",
    "extract_iocs",
    "is_internal_ip",
    "is_public_ip",
    "merge_iocs",
]
