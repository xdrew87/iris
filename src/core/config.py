# IRIS - Threat Intelligence Correlator & Alert Engine
"""Configuration loader — reads config.yaml and overrides with environment variables."""

import os
import logging
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = Path("config.yaml")

# Mapping of env var -> dot-path in config dict
ENV_OVERRIDES = {
    "IRIS_VT_API_KEY":          "feeds.virustotal.api_key",
    "IRIS_SHODAN_API_KEY":      "feeds.shodan.api_key",
    "IRIS_ABUSEIPDB_API_KEY":   "feeds.abuseipdb.api_key",
    "IRIS_PHISHTANK_API_KEY":   "feeds.phishtank.api_key",
    "IRIS_CENSYS_API_ID":       "feeds.censys.api_id",
    "IRIS_CENSYS_API_SECRET":   "feeds.censys.api_secret",
    "IRIS_DB_URL":              "database.postgresql_url",
    "IRIS_SMTP_PASSWORD":       "alerting.email.password",
    "IRIS_SLACK_WEBHOOK":       "alerting.slack.webhook_url",
    "IRIS_DISCORD_WEBHOOK":     "alerting.discord.webhook_url",
}


def _set_nested(d: dict, path: str, value: Any) -> None:
    """Set a value in a nested dict using a dot-separated path."""
    keys = path.split(".")
    for key in keys[:-1]:
        d = d.setdefault(key, {})
    d[keys[-1]] = value


def load_config(config_path: Path = DEFAULT_CONFIG_PATH) -> dict:
    """Load configuration from YAML file, then apply env var overrides.

    Args:
        config_path: Path to the config YAML file.

    Returns:
        Merged configuration dictionary.
    """
    config = {}
    if config_path.exists():
        with open(config_path, "r") as f:
            config = yaml.safe_load(f) or {}
        logger.debug(f"Loaded config from {config_path}")
    else:
        logger.warning(f"Config file not found at {config_path} — using defaults and env vars only.")

    for env_var, dot_path in ENV_OVERRIDES.items():
        value = os.environ.get(env_var)
        if value:
            _set_nested(config, dot_path, value)
            logger.debug(f"Override applied: {env_var} -> {dot_path}")

    return config
