from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from .config import DATABASE_URL


def utcnow():
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    mode: Mapped[str] = mapped_column(String(16), default="lab")
    status: Mapped[str] = mapped_column(String(16), default="running")
    summary: Mapped[dict] = mapped_column(JSON, default=dict)


class Evidence(Base):
    """Append-only ledger. A finding without evidence rows is not allowed to exist."""
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    source: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(64))
    subject: Mapped[str] = mapped_column(String(255), index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    raw: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), default="")
    hash: Mapped[str] = mapped_column(String(64), default="")


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    kind: Mapped[str] = mapped_column(String(16), default="host")
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    asn: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resolves: Mapped[bool] = mapped_column(Boolean, default=True)
    historical: Mapped[bool] = mapped_column(Boolean, default=False)
    declared: Mapped[bool] = mapped_column(Boolean, default=False)
    shadow: Mapped[bool] = mapped_column(Boolean, default=False)
    attribution: Mapped[float] = mapped_column(Float, default=0.0)
    attribution_reasons: Mapped[list] = mapped_column(JSON, default=list)
    env: Mapped[str] = mapped_column(String(24), default="unknown")
    env_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    env_reasons: Mapped[list] = mapped_column(JSON, default=list)
    tls: Mapped[dict] = mapped_column(JSON, default=dict)
    infra: Mapped[dict] = mapped_column(JSON, default=dict)   # cdn/waf hints, ports, headers of interest, cert
    services: Mapped[list] = mapped_column(JSON, default=list)  # business services behind this asset
    criticality: Mapped[float] = mapped_column(Float, default=0.1)
    owned: Mapped[bool] = mapped_column(Boolean, default=False)
    risk: Mapped[float] = mapped_column(Float, default=0.0)
    risk_explanation: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class Technology(Base):
    __tablename__ = "technologies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    asset: Mapped[str] = mapped_column(String(255), index=True)
    product: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(32), default="server")
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    context: Mapped[dict] = mapped_column(JSON, default=dict)  # os hint, distro, etc.
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class ApiEndpoint(Base):
    __tablename__ = "apis"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    asset: Mapped[str] = mapped_column(String(255), index=True)
    kind: Mapped[str] = mapped_column(String(16))  # rest | soap | graphql
    url: Mapped[str] = mapped_column(String(512))
    version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    auth: Mapped[str] = mapped_column(String(64), default="unknown")
    doc_exposed: Mapped[bool] = mapped_column(Boolean, default=False)
    risk_notes: Mapped[list] = mapped_column(JSON, default=list)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    asset: Mapped[str] = mapped_column(String(255), index=True)
    source: Mapped[str] = mapped_column(String(16), default="cve")  # cve | osv
    cve: Mapped[str] = mapped_column(String(64), index=True)
    product: Mapped[str] = mapped_column(String(64))
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    title: Mapped[str] = mapped_column(Text, default="")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    rules_status: Mapped[str] = mapped_column(String(16), default="matched")   # version-range match only
    status: Mapped[str] = mapped_column(String(16), default="likely")          # confirmed|likely|uncertain|rejected
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    reasoning: Mapped[list] = mapped_column(JSON, default=list)
    judge: Mapped[dict] = mapped_column(JSON, default=dict)
    risk: Mapped[float] = mapped_column(Float, default=0.0)
    risk_explanation: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class ThirdParty(Base):
    __tablename__ = "third_parties"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    domain: Mapped[str] = mapped_column(String(255), index=True)
    category: Mapped[str] = mapped_column(String(32), default="unknown")
    used_by: Mapped[list] = mapped_column(JSON, default=list)       # [{asset, kind, sri}]
    signals: Mapped[list] = mapped_column(JSON, default=list)       # [{signal, weight, detail}]
    blast_radius: Mapped[float] = mapped_column(Float, default=0.0)
    risk: Mapped[float] = mapped_column(Float, default=0.0)
    risk_explanation: Mapped[str] = mapped_column(Text, default="")
    attack_paths: Mapped[list] = mapped_column(JSON, default=list)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class Change(Base):
    __tablename__ = "changes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    prev_scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kind: Mapped[str] = mapped_column(String(32))
    subject: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(8), default="info")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


engine = create_engine(DATABASE_URL, future=True,
                       connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False, future=True)


def init_db(eng=None):
    Base.metadata.create_all(eng or engine)
