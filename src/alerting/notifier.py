# IRIS - Threat Intelligence Correlator & Alert Engine
"""Multi-channel alerting system — Email, Slack, Discord, syslog."""

import json
import logging
import smtplib
import socket
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional

import aiohttp

logger = logging.getLogger(__name__)


class Notifier:
    """Dispatches alerts to configured notification channels."""

    def __init__(self, config: dict):
        """Initialize notifier with alerting config section.

        Args:
            config: Full IRIS config dict.
        """
        self.cfg = config.get("alerting", {})
        self.threshold = config.get("monitoring", {}).get("confidence_threshold", 50)

    async def notify(self, indicator: str, results: list[dict], correlations: list[dict] = None) -> None:
        """Send alerts for a flagged indicator.

        Args:
            indicator: The indicator that triggered.
            results: Feed results for this indicator.
            correlations: Any correlations detected.
        """
        malicious = [r for r in results if r.get("malicious")]
        if not malicious:
            return

        avg_confidence = sum(r.get("confidence", 0) for r in malicious) / len(malicious)
        if avg_confidence < self.threshold:
            return

        message = self._build_message(indicator, malicious, correlations or [])

        await self._send_slack(message)
        await self._send_discord(message)
        self._send_email(message, indicator)
        self._send_syslog(message)

    def _build_message(self, indicator: str, results: list[dict], correlations: list[dict]) -> str:
        """Build a human-readable alert message."""
        lines = [
            f"🚨 IRIS ALERT — {indicator}",
            f"Feeds: {', '.join(r['feed'] for r in results)}",
            f"Confidence: {round(sum(r.get('confidence',0) for r in results)/len(results), 1)}%",
        ]
        tags = list({t for r in results for t in r.get("tags", [])})
        if tags:
            lines.append(f"Tags: {', '.join(tags[:8])}")
        if correlations:
            lines.append(f"Correlations: {len(correlations)} found")
        return "\n".join(lines)

    async def _send_slack(self, message: str) -> None:
        """Post alert to Slack webhook."""
        cfg = self.cfg.get("slack", {})
        if not cfg.get("enabled") or not cfg.get("webhook_url"):
            return
        try:
            async with aiohttp.ClientSession() as session:
                await session.post(cfg["webhook_url"], json={"text": message})
            logger.info("Slack alert sent")
        except Exception as e:
            logger.error(f"Slack alert failed: {e}")

    async def _send_discord(self, message: str) -> None:
        """Post alert to Discord webhook."""
        cfg = self.cfg.get("discord", {})
        if not cfg.get("enabled") or not cfg.get("webhook_url"):
            return
        try:
            async with aiohttp.ClientSession() as session:
                await session.post(cfg["webhook_url"], json={"content": message})
            logger.info("Discord alert sent")
        except Exception as e:
            logger.error(f"Discord alert failed: {e}")

    def _send_email(self, message: str, subject_indicator: str) -> None:
        """Send alert email via SMTP."""
        cfg = self.cfg.get("email", {})
        if not cfg.get("enabled") or not cfg.get("smtp_host"):
            return
        try:
            msg = MIMEMultipart()
            msg["From"] = cfg.get("from_addr", "iris@localhost")
            msg["To"] = ", ".join(cfg.get("to_addrs", []))
            msg["Subject"] = f"IRIS Alert — {subject_indicator}"
            msg.attach(MIMEText(message, "plain"))

            with smtplib.SMTP(cfg["smtp_host"], cfg.get("smtp_port", 587)) as server:
                server.starttls()
                if cfg.get("username"):
                    server.login(cfg["username"], cfg.get("password", ""))
                server.sendmail(msg["From"], cfg.get("to_addrs", []), msg.as_string())
            logger.info("Email alert sent")
        except Exception as e:
            logger.error(f"Email alert failed: {e}")

    def _send_syslog(self, message: str) -> None:
        """Send alert via UDP syslog."""
        cfg = self.cfg.get("syslog", {})
        if not cfg.get("enabled"):
            return
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            data = f"<134>IRIS: {message}".encode("utf-8")
            sock.sendto(data, (cfg.get("host", "localhost"), cfg.get("port", 514)))
            sock.close()
            logger.info("Syslog alert sent")
        except Exception as e:
            logger.error(f"Syslog alert failed: {e}")
