import os
from typing import List, Optional
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    PROJECT_NAME: str = "NetPulse - Full-Capture Network Traffic Indexing & Security Analytics"
    API_V1_STR: str = "/api"
    SECRET_KEY: str = "netpulse-super-secret-jwt-key-2026-production-grade"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours

    # Database
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL", 
        "postgresql://postgres:postgres@localhost:5432/netpulse_db"
    )
    SQLITE_FALLBACK_URL: str = "sqlite:///./data/netpulse.db"

    # OpenSearch
    OPENSEARCH_HOST: str = os.getenv("OPENSEARCH_HOST", "localhost")
    OPENSEARCH_PORT: int = int(os.getenv("OPENSEARCH_PORT", "9200"))
    OPENSEARCH_USER: str = os.getenv("OPENSEARCH_USER", "admin")
    OPENSEARCH_PASSWORD: str = os.getenv("OPENSEARCH_PASSWORD", "admin")
    OPENSEARCH_USE_SSL: bool = os.getenv("OPENSEARCH_USE_SSL", "False").lower() in ("true", "1")
    OPENSEARCH_VERIFY_CERTS: bool = False

    # Storage Paths
    BASE_DIR: str = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    PCAP_STORAGE_DIR: str = os.path.join(BASE_DIR, "data", "pcaps")
    REPORTS_STORAGE_DIR: str = os.path.join(BASE_DIR, "data", "reports")
    MAX_UPLOAD_SIZE_MB: int = 500  # 500MB PCAP upload max size

    # Detection Heuristics Thresholds
    PORT_SCAN_THRESHOLD: int = 15          # Distinct destination ports from single src in time window
    PORT_SCAN_WINDOW_SEC: int = 60
    SYN_FLOOD_THRESHOLD: int = 100         # SYN packets per sec threshold
    TRAFFIC_SPIKE_PACKETS_PER_SEC: int = 500
    DNS_BURST_THRESHOLD: int = 30          # DNS queries in 10s
    SUSPICIOUS_DOMAIN_LENGTH: int = 45     # Potential DGA or DNS Tunneling
    SUSPICIOUS_PORTS: List[int] = [
        1337, 31337, 4444, 5555, 6667, 8888, 9999, 12345, 2323, 5038
    ]

    class Config:
        case_sensitive = True
        env_file = ".env"

settings = Settings()

# Ensure directories exist
os.makedirs(settings.PCAP_STORAGE_DIR, exist_ok=True)
os.makedirs(settings.REPORTS_STORAGE_DIR, exist_ok=True)
os.makedirs(os.path.join(settings.BASE_DIR, "data"), exist_ok=True)
