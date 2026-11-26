from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Column, Integer, String, Boolean, DateTime, Float, ForeignKey, Text, JSON, Enum as SQLEnum
)
from sqlalchemy.orm import relationship, declarative_base
import enum

Base = declarative_base()

class UserRole(str, enum.Enum):
    ADMIN = "ADMIN"
    ANALYST = "ANALYST"
    VIEWER = "VIEWER"

class CaptureStatus(str, enum.Enum):
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    STOPPED = "STOPPED"
    FAILED = "FAILED"

class ProcessingStatus(str, enum.Enum):
    UPLOADED = "UPLOADED"
    PENDING = "PENDING"
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"

class AlertSeverity(str, enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"

class AlertStatus(str, enum.Enum):
    NEW = "NEW"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    email = Column(String(128), unique=True, index=True, nullable=False)
    hashed_password = Column(String(256), nullable=False)
    full_name = Column(String(128), nullable=True)
    role = Column(SQLEnum(UserRole), default=UserRole.ANALYST, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_login = Column(DateTime, nullable=True)

    captures = relationship("CaptureSession", back_populates="creator")
    pcap_files = relationship("PcapFile", back_populates="uploader")

class CaptureSession(Base):
    __tablename__ = "capture_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(64), unique=True, index=True, default=lambda: f"cap_{uuid.uuid4().hex[:12]}")
    name = Column(String(128), nullable=False)
    interface = Column(String(64), nullable=False)
    status = Column(SQLEnum(CaptureStatus), default=CaptureStatus.STARTING, nullable=False)
    pcap_path = Column(String(512), nullable=True)
    packet_count = Column(Integer, default=0)
    byte_count = Column(Integer, default=0)
    duration_seconds = Column(Float, default=0.0)
    start_time = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    end_time = Column(DateTime, nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    creator = relationship("User", back_populates="captures")
    flows = relationship("NetworkFlow", back_populates="capture_session")
    alerts = relationship("SecurityAlert", back_populates="capture_session")

class PcapFile(Base):
    __tablename__ = "pcap_files"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(256), nullable=False)
    original_name = Column(String(256), nullable=False)
    file_path = Column(String(512), nullable=False)
    file_size = Column(Integer, default=0)
    file_hash = Column(String(64), index=True, nullable=False)  # SHA-256
    packet_count = Column(Integer, default=0)
    byte_count = Column(Integer, default=0)
    upload_time = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    status = Column(SQLEnum(ProcessingStatus), default=ProcessingStatus.UPLOADED, nullable=False)
    error_message = Column(Text, nullable=True)
    uploaded_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    uploader = relationship("User", back_populates="pcap_files")
    processing_jobs = relationship("ProcessingJob", back_populates="pcap_file", cascade="all, delete-orphan")
    flows = relationship("NetworkFlow", back_populates="pcap_file", cascade="all, delete-orphan")
    alerts = relationship("SecurityAlert", back_populates="pcap_file", cascade="all, delete-orphan")

class ProcessingJob(Base):
    __tablename__ = "processing_jobs"

    id = Column(Integer, primary_key=True, index=True)
    pcap_file_id = Column(Integer, ForeignKey("pcap_files.id"), nullable=False)
    status = Column(SQLEnum(ProcessingStatus), default=ProcessingStatus.PENDING, nullable=False)
    progress_percent = Column(Float, default=0.0)
    packets_processed = Column(Integer, default=0)
    flows_created = Column(Integer, default=0)
    alerts_generated = Column(Integer, default=0)
    start_time = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    completion_time = Column(DateTime, nullable=True)
    error_details = Column(Text, nullable=True)

    pcap_file = relationship("PcapFile", back_populates="processing_jobs")

class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(Integer, primary_key=True, index=True)
    flow_id = Column(String(64), index=True, nullable=False)  # 5-tuple hash
    pcap_file_id = Column(Integer, ForeignKey("pcap_files.id"), nullable=True)
    capture_session_id = Column(Integer, ForeignKey("capture_sessions.id"), nullable=True)
    src_ip = Column(String(45), index=True, nullable=False)
    dst_ip = Column(String(45), index=True, nullable=False)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, index=True, nullable=True)
    protocol = Column(String(16), index=True, nullable=False)
    packet_count = Column(Integer, default=0)
    byte_count = Column(Integer, default=0)
    start_time = Column(DateTime, nullable=False)
    end_time = Column(DateTime, nullable=False)
    duration_sec = Column(Float, default=0.0)
    avg_packet_size = Column(Float, default=0.0)
    packets_per_sec = Column(Float, default=0.0)
    bytes_per_sec = Column(Float, default=0.0)
    tcp_flags_summary = Column(String(64), default="")

    pcap_file = relationship("PcapFile", back_populates="flows")
    capture_session = relationship("CaptureSession", back_populates="flows")

class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(64), unique=True, index=True, default=lambda: f"ALT-{uuid.uuid4().hex[:8].upper()}")
    pcap_file_id = Column(Integer, ForeignKey("pcap_files.id"), nullable=True)
    capture_session_id = Column(Integer, ForeignKey("capture_sessions.id"), nullable=True)
    detection_type = Column(String(64), index=True, nullable=False)
    severity = Column(SQLEnum(AlertSeverity), default=AlertSeverity.MEDIUM, index=True, nullable=False)
    title = Column(String(256), nullable=False)
    description = Column(Text, nullable=False)
    src_ip = Column(String(45), index=True, nullable=True)
    dst_ip = Column(String(45), index=True, nullable=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(16), nullable=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    evidence = Column(JSON, nullable=True)
    status = Column(SQLEnum(AlertStatus), default=AlertStatus.NEW, index=True, nullable=False)
    resolution_notes = Column(Text, nullable=True)
    resolved_by = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    pcap_file = relationship("PcapFile", back_populates="alerts")
    capture_session = relationship("CaptureSession", back_populates="alerts")
    notes = relationship("AlertNote", back_populates="alert", cascade="all, delete-orphan")

class AlertNote(Base):
    __tablename__ = "alert_notes"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("security_alerts.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    author_name = Column(String(64), nullable=False)
    note = Column(Text, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    alert = relationship("SecurityAlert", back_populates="notes")

class SearchHistory(Base):
    __tablename__ = "search_history"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    query_string = Column(String(512), nullable=False)
    filter_params = Column(JSON, nullable=True)
    result_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class ApplicationSetting(Base):
    __tablename__ = "application_settings"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(64), unique=True, index=True, nullable=False)
    value = Column(Text, nullable=False)
    description = Column(String(256), nullable=True)
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))
