"""Configuration management for AegisSOC."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path


def load_dotenv_if_present(env_path: Path | None = None) -> None:
    """Load key=value pairs from a .env file into os.environ without overwriting existing vars."""
    path = env_path or Path(".env")
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _watch_paths_from_env() -> tuple[Path, ...]:
    raw = os.getenv("SOC_WATCH_PATHS", "[]")
    try:
        paths = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError("SOC_WATCH_PATHS must be a JSON array of file paths") from exc
    if not isinstance(paths, list) or any(
        not isinstance(path, str) or not path.strip() or "\x00" in path for path in paths
    ):
        raise ValueError("SOC_WATCH_PATHS must be a JSON array of file paths")
    return tuple(Path(path) for path in paths)


@dataclass(slots=True)
class SOCConfig:
    """Runtime settings for AegisSOC."""

    db_path: Path = field(default_factory=lambda: Path("data/soc_auto.db"))
    rules_dir: Path = field(default_factory=lambda: Path("rules"))
    playbooks_dir: Path = field(default_factory=lambda: Path("playbooks"))
    threat_feeds_file: Path = field(default_factory=lambda: Path("config/threat_feeds.yml"))
    blocked_ips_file: Path = field(default_factory=lambda: Path("data/blocked_ips.json"))
    dry_run: bool = True
    offline_enrich: bool = False
    log_level: str = "INFO"

    # API settings
    api_host: str = "127.0.0.1"
    api_port: int = 8080
    api_token: str = ""
    watch_paths: tuple[Path, ...] = ()
    watch_from_start: bool = False

    # Threat Intelligence keys
    vt_api_key: str = ""
    abuseipdb_api_key: str = ""
    otx_api_key: str = ""
    ioc_cache_ttl_seconds: int = 3600

    containment_webhook_url: str = ""
    containment_webhook_token: str = ""

    # Alerting sinks
    slack_webhook_url: str = ""
    discord_webhook_url: str = ""
    generic_webhook_url: str = ""
    alert_sink_file: Path = field(default_factory=lambda: Path("data/dispatched_alerts.jsonl"))

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "soc-alerts@example.local"
    smtp_to: str = ""
    smtp_use_tls: bool = True

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> SOCConfig:
        """Build configuration from environment variables and optional .env file."""
        load_dotenv_if_present((base_dir / ".env") if base_dir else None)

        def resolve(env_var: str, default_rel: str) -> Path:
            val = Path(os.getenv(env_var, default_rel))
            if base_dir and not val.is_absolute():
                return base_dir / val
            return val

        return cls(
            db_path=resolve("SOC_DB_PATH", "data/soc_auto.db"),
            rules_dir=resolve("SOC_RULES_DIR", "rules"),
            playbooks_dir=resolve("SOC_PLAYBOOKS_DIR", "playbooks"),
            threat_feeds_file=resolve("SOC_THREAT_FEEDS_FILE", "config/threat_feeds.yml"),
            blocked_ips_file=resolve("SOC_BLOCKED_IPS_FILE", "data/blocked_ips.json"),
            dry_run=_env_bool("SOC_DRY_RUN", True),
            offline_enrich=_env_bool("SOC_OFFLINE_ENRICH", False),
            log_level=os.getenv("SOC_LOG_LEVEL", "INFO").upper(),
            api_host=os.getenv("SOC_API_HOST", "127.0.0.1"),
            api_port=int(os.getenv("SOC_API_PORT", "8080")),
            api_token=os.getenv("SOC_API_TOKEN", ""),
            watch_paths=_watch_paths_from_env(),
            watch_from_start=_env_bool("SOC_WATCH_FROM_START", False),
            vt_api_key=os.getenv("VT_API_KEY", ""),
            abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY", ""),
            otx_api_key=os.getenv("OTX_API_KEY", ""),
            ioc_cache_ttl_seconds=int(os.getenv("SOC_IOC_CACHE_TTL", "3600")),
            containment_webhook_url=os.getenv("SOC_CONTAINMENT_WEBHOOK_URL", ""),
            containment_webhook_token=os.getenv("SOC_CONTAINMENT_WEBHOOK_TOKEN", ""),
            slack_webhook_url=os.getenv("SLACK_WEBHOOK_URL", ""),
            discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL", ""),
            generic_webhook_url=os.getenv("GENERIC_WEBHOOK_URL", ""),
            alert_sink_file=resolve("SOC_ALERT_SINK_FILE", "data/dispatched_alerts.jsonl"),
            smtp_host=os.getenv("SMTP_HOST", ""),
            smtp_port=int(os.getenv("SMTP_PORT", "587")),
            smtp_user=os.getenv("SMTP_USER", ""),
            smtp_password=os.getenv("SMTP_PASSWORD", ""),
            smtp_from=os.getenv("SMTP_FROM", "soc-alerts@example.local"),
            smtp_to=os.getenv("SMTP_TO", ""),
            smtp_use_tls=_env_bool("SMTP_USE_TLS", True),
        )
