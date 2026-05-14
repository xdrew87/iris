# IRIS - Threat Intelligence Correlator & Alert Engine
"""SQLAlchemy ORM models and database session management. Supports SQLite and PostgreSQL."""

import json
import logging
from datetime import datetime
from typing import Generator

from sqlalchemy import (
    Column, String, Integer, Float, Boolean, DateTime, Text, ForeignKey, create_engine
)
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Session, relationship

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    pass


class Indicator(Base):
    """A threat indicator (IP, domain, hash, URL)."""
    __tablename__ = "indicators"

    id = Column(Integer, primary_key=True, autoincrement=True)
    type = Column(String(16), nullable=False)        # ip | domain | hash | url
    value = Column(String(512), nullable=False, unique=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    sources = Column(Text, default="[]")             # JSON list of feed names
    confidence = Column(Float, default=0.0)
    tags = Column(Text, default="[]")                # JSON list of tag strings
    alerts = relationship("Alert", back_populates="indicator", cascade="all, delete")
    scan_results = relationship("ScanResult", back_populates="indicator", cascade="all, delete")

    def get_sources(self) -> list:
        return json.loads(self.sources or "[]")

    def get_tags(self) -> list:
        return json.loads(self.tags or "[]")


class Correlation(Base):
    """Relationship between two indicators detected across feeds."""
    __tablename__ = "correlations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    indicator1_id = Column(Integer, ForeignKey("indicators.id"), nullable=False)
    indicator2_id = Column(Integer, ForeignKey("indicators.id"), nullable=False)
    correlation_type = Column(String(64))            # asn | registrant | temporal | infra
    strength = Column(Float, default=0.0)            # 0.0 - 1.0
    created_at = Column(DateTime, default=datetime.utcnow)


class FeedStatus(Base):
    """Health and last-run status for each TI feed."""
    __tablename__ = "feed_status"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(64), unique=True, nullable=False)
    last_checked = Column(DateTime)
    status = Column(String(16), default="unknown")   # ok | error | disabled
    results_count = Column(Integer, default=0)
    error_message = Column(Text, default="")


class Alert(Base):
    """Alert generated when a monitored indicator triggers."""
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    indicator_id = Column(Integer, ForeignKey("indicators.id"), nullable=True)
    indicator = relationship("Indicator", back_populates="alerts")
    alert_type = Column(String(64))                  # new_finding | high_confidence | correlation
    message = Column(Text)
    sources = Column(Text, default="[]")             # JSON list of feed names that triggered
    acknowledged = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    def get_sources(self) -> list:
        return json.loads(self.sources or "[]")


class WatchTarget(Base):
    """A target being continuously monitored."""
    __tablename__ = "watch_targets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    value = Column(String(512), nullable=False, unique=True)
    type = Column(String(16), nullable=False)        # ip | domain | hash | url
    label = Column(String(256), default="")
    added_at = Column(DateTime, default=datetime.utcnow)
    last_checked = Column(DateTime)


class ScanResult(Base):
    """Raw result from a single feed for a single indicator."""
    __tablename__ = "scan_results"

    id = Column(Integer, primary_key=True, autoincrement=True)
    indicator_id = Column(Integer, ForeignKey("indicators.id"), nullable=True)
    indicator = relationship("Indicator", back_populates="scan_results")
    feed_name = Column(String(64))
    raw_result = Column(Text, default="{}")          # JSON blob from feed
    scanned_at = Column(DateTime, default=datetime.utcnow)

    def get_result(self) -> dict:
        return json.loads(self.raw_result or "{}")


# --- Session Management ---

_engine = None
_SessionLocal = None


def init_db(config: dict) -> None:
    """Initialize database engine from config dict."""
    global _engine, _SessionLocal

    db_cfg = config.get("database", {})
    db_type = db_cfg.get("type", "sqlite")

    if db_type == "postgresql":
        url = db_cfg.get("postgresql_url", "")
        if not url:
            raise ValueError("postgresql_url is required for PostgreSQL backend")
        _engine = create_engine(url)
    else:
        sqlite_path = db_cfg.get("sqlite_path", "iris.db")
        _engine = create_engine(f"sqlite:///{sqlite_path}", connect_args={"check_same_thread": False})

    Base.metadata.create_all(_engine)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, autocommit=False)
    logger.info(f"Database initialized ({db_type})")


def get_session() -> Generator[Session, None, None]:
    """Yield a database session, closing it after use."""
    if _SessionLocal is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    db = _SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_db() -> Session:
    """Get a direct database session (caller responsible for closing)."""
    if _SessionLocal is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    return _SessionLocal()
