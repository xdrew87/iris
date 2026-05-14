# IRIS - Threat Intelligence Correlator & Alert Engine
"""CLI command tests using Click's test runner."""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest
from click.testing import CliRunner
from unittest.mock import patch, AsyncMock

from cli.commands import cli


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture(autouse=True)
def mock_db(tmp_path):
    config_content = f"""
database:
  type: sqlite
  sqlite_path: {tmp_path / 'test.db'}
feeds:
  virustotal:
    enabled: false
  shodan:
    enabled: false
  abuseipdb:
    enabled: false
  urlhaus:
    enabled: false
  abusech:
    enabled: false
  phishtank:
    enabled: false
  tor:
    enabled: false
  censys:
    enabled: false
alerting: {{}}
monitoring:
  interval: 3600
  confidence_threshold: 50
"""
    config_file = tmp_path / "config.yaml"
    config_file.write_text(config_content)
    return str(config_file)


def test_init_command(runner, mock_db):
    result = runner.invoke(cli, ["--config", mock_db, "init"])
    assert result.exit_code == 0
    assert "IRIS" in result.output


def test_scan_command_no_feeds(runner, mock_db):
    result = runner.invoke(cli, ["--config", mock_db, "scan", "1.2.3.4"])
    assert result.exit_code == 0
    # With all feeds disabled, should get no results message
    assert "No results" in result.output or "Scanning" in result.output


def test_report_empty(runner, mock_db):
    result = runner.invoke(cli, ["--config", mock_db, "report"])
    assert result.exit_code == 0
    assert "No scan results" in result.output
