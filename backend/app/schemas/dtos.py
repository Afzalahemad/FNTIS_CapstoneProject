from datetime import datetime
from typing import List, Optional, Any, Dict
from pydantic import BaseModel, EmailStr, Field
from app.models.entities import UserRole, CaptureStatus, ProcessingStatus, AlertSeverity, AlertStatus

# --- Auth Schemas ---
class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    username: str

class TokenData(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None

class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(..., min_length=6)
    full_name: Optional[str] = None
    role: Optional[UserRole] = UserRole.ANALYST

class UserRegisterRequest(BaseModel):
    username: Optional[str] = Field(None, min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(..., min_length=6)
    confirm_password: Optional[str] = None
    full_name: Optional[str] = None
    name: Optional[str] = None
    role: Optional[UserRole] = None

class UserLogin(BaseModel):
    username: str
    password: str

class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: Optional[str]
    role: UserRole
    is_active: bool
    created_at: Optional[datetime]
    last_login: Optional[datetime]

    class Config:
        from_attributes = True

class UserUpdate(BaseModel):
    full_name: Optional[str] = None
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None
    password: Optional[str] = None

# --- Capture Schemas ---
class NetworkInterfaceOut(BaseModel):
    name: str
    description: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    is_up: bool = True

class CaptureStartRequest(BaseModel):
    interface: str
    name: Optional[str] = None
    filter_bpf: Optional[str] = None
    packet_limit: Optional[int] = 0
    duration_limit_sec: Optional[int] = 0

class CaptureSessionOut(BaseModel):
    id: int
    session_id: str
    name: str
    interface: str
    status: CaptureStatus
    packet_count: int
    byte_count: int
    duration_seconds: float
    start_time: datetime
    end_time: Optional[datetime]
    created_by: Optional[int]

    class Config:
        from_attributes = True

class CaptureStatusOut(BaseModel):
    is_capturing: bool
    current_session: Optional[CaptureSessionOut] = None
    packet_count: int = 0
    byte_count: int = 0
    duration_seconds: float = 0.0

# --- PCAP Schemas ---
class PcapFileOut(BaseModel):
    id: int
    filename: str
    original_name: str
    file_size: int
    file_hash: str
    packet_count: int
    byte_count: int
    upload_time: datetime
    status: ProcessingStatus
    error_message: Optional[str] = None
    uploaded_by: Optional[int] = None

    class Config:
        from_attributes = True

class ProcessingJobOut(BaseModel):
    id: int
    pcap_file_id: int
    status: ProcessingStatus
    progress_percent: float
    packets_processed: int
    flows_created: int
    alerts_generated: int
    start_time: datetime
    completion_time: Optional[datetime]
    error_details: Optional[str]

    class Config:
        from_attributes = True

# --- Packet & Flow Schemas ---
class PacketMetadata(BaseModel):
    packet_id: int
    pcap_file_id: Optional[int] = None
    capture_session_id: Optional[int] = None
    timestamp: float
    datetime_iso: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    packet_length: int
    ttl: Optional[int] = None
    tcp_flags: Optional[str] = None
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    ip_version: Optional[int] = 4
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    dns_query: Optional[str] = None
    dns_qtype: Optional[str] = None
    http_method: Optional[str] = None
    http_host: Optional[str] = None
    http_path: Optional[str] = None
    tls_sni: Optional[str] = None
    info: Optional[str] = None

class PacketDetailOut(PacketMetadata):
    layers: List[str] = []
    payload_hex_preview: Optional[str] = None

class NetworkFlowOut(BaseModel):
    id: int
    flow_id: str
    pcap_file_id: Optional[int]
    capture_session_id: Optional[int]
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    packet_count: int
    byte_count: int
    start_time: datetime
    end_time: datetime
    duration_sec: float
    avg_packet_size: float
    packets_per_sec: float
    bytes_per_sec: float
    tcp_flags_summary: str

    class Config:
        from_attributes = True

# --- Search Schemas ---
class SearchRequest(BaseModel):
    query: Optional[str] = ""
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    min_length: Optional[int] = None
    max_length: Optional[int] = None
    tcp_flag: Optional[str] = None
    dns_query: Optional[str] = None
    time_start: Optional[datetime] = None
    time_end: Optional[datetime] = None
    pcap_file_id: Optional[int] = None
    capture_session_id: Optional[int] = None
    page: int = 1
    page_size: int = 50
    sort_by: str = "timestamp"
    sort_dir: str = "desc"

class SearchResponse(BaseModel):
    total: int
    page: int
    page_size: int
    results: List[PacketMetadata]

# --- Alert Schemas ---
class SecurityAlertOut(BaseModel):
    id: int
    alert_id: str
    pcap_file_id: Optional[int]
    capture_session_id: Optional[int]
    detection_type: str
    severity: AlertSeverity
    title: str
    description: str
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: Optional[str]
    timestamp: datetime
    evidence: Optional[Dict[str, Any]]
    status: AlertStatus
    resolution_notes: Optional[str]
    resolved_by: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True

class AlertUpdateStatus(BaseModel):
    status: AlertStatus
    resolution_notes: Optional[str] = None

class AlertNoteCreate(BaseModel):
    note: str

class AlertNoteOut(BaseModel):
    id: int
    alert_id: int
    author_name: str
    note: str
    created_at: datetime

    class Config:
        from_attributes = True

# --- Analytics Schemas ---
class AnalyticsOverviewOut(BaseModel):
    total_packets: int
    total_bytes: int
    total_flows: int
    total_captures: int
    active_captures: int = 0
    total_pcaps: int
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    info_alerts: int

class DistributionItem(BaseModel):
    name: str
    value: int
    percentage: float = 0.0

class ProtocolDistributionOut(BaseModel):
    protocols: List[DistributionItem]
    tcp_vs_udp: List[DistributionItem]
    ip_versions: List[DistributionItem]

class TopIpOut(BaseModel):
    top_sources: List[DistributionItem]
    top_destinations: List[DistributionItem]
    top_destination_ports: List[DistributionItem]

class TimelinePoint(BaseModel):
    timestamp: str
    packets: int
    bytes: int
    alerts: int = 0

class TrafficTimelineOut(BaseModel):
    timeline: List[TimelinePoint]

# --- Report Schemas ---
class ReportGenerateRequest(BaseModel):
    title: str = "Network Security Analytics Report"
    format: str = "pdf" # "pdf" or "csv"
    pcap_file_id: Optional[int] = None
    capture_session_id: Optional[int] = None
    time_start: Optional[datetime] = None
    time_end: Optional[datetime] = None

# --- Settings Schemas ---
class SettingOut(BaseModel):
    key: str
    value: str
    description: Optional[str]
    updated_at: Optional[datetime]

    class Config:
        from_attributes = True

class SettingUpdate(BaseModel):
    value: str
