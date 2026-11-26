import logging
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from app.core.config import settings
from app.models.entities import Base, User, UserRole, ApplicationSetting
from app.core.security import get_password_hash

logger = logging.getLogger(__name__)

# Try PostgreSQL first; if fails or connection refused, fallback to SQLite
engine = None
SessionLocal = None

def init_engine():
    global engine, SessionLocal
    try:
        if settings.DATABASE_URL.startswith("postgresql"):
            test_engine = create_engine(
                settings.DATABASE_URL, 
                pool_pre_ping=True, 
                connect_args={"connect_timeout": 3}
            )
            # Test connection
            with test_engine.connect() as conn:
                pass
            engine = test_engine
            logger.info("Connected to PostgreSQL database successfully.")
        else:
            engine = create_engine(
                settings.SQLITE_FALLBACK_URL, 
                connect_args={"check_same_thread": False}
            )
            logger.info("Using SQLite database.")
    except Exception as e:
        logger.warning(f"Could not connect to PostgreSQL ({e}). Falling back to SQLite database.")
        engine = create_engine(
            settings.SQLITE_FALLBACK_URL, 
            connect_args={"check_same_thread": False}
        )

    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    seed_initial_data()

def get_db_session() -> Session:
    global SessionLocal
    if SessionLocal is None:
        init_engine()
    return SessionLocal()

def get_db():
    db = get_db_session()
    try:
        yield db
    finally:
        db.close()

def seed_initial_data():
    db = SessionLocal()
    try:
        # Check users
        admin_user = db.query(User).filter(User.username == "admin").first()
        if not admin_user:
            admin = User(
                username="admin",
                email="admin@netpulse.security",
                hashed_password=get_password_hash("Admin@123"),
                full_name="NetPulse Administrator",
                role=UserRole.ADMIN,
                is_active=True
            )
            analyst = User(
                username="analyst",
                email="analyst@netpulse.security",
                hashed_password=get_password_hash("Analyst@123"),
                full_name="SOC Lead Analyst",
                role=UserRole.ANALYST,
                is_active=True
            )
            viewer = User(
                username="viewer",
                email="viewer@netpulse.security",
                hashed_password=get_password_hash("Viewer@123"),
                full_name="Security Auditor",
                role=UserRole.VIEWER,
                is_active=True
            )
            db.add_all([admin, analyst, viewer])
            logger.info("Default users seeded (admin, analyst, viewer).")

        # Check default settings
        default_settings = [
            ("retention_days", "30", "PCAP and network traffic retention period in days"),
            ("port_scan_threshold", "15", "Minimum distinct destination ports to flag port scan"),
            ("syn_flood_threshold", "100", "SYN packets per second threshold"),
            ("suspicious_ports", "1337,31337,4444,5555,6667,8888,9999", "Comma separated suspicious ports"),
            ("max_pcap_upload_mb", "500", "Maximum PCAP upload file size in Megabytes"),
            ("auto_index_opensearch", "true", "Automatically index extracted metadata into OpenSearch")
        ]
        for key, val, desc in default_settings:
            existing = db.query(ApplicationSetting).filter(ApplicationSetting.key == key).first()
            if not existing:
                db.add(ApplicationSetting(key=key, value=val, description=desc))

        db.commit()
    except Exception as e:
        logger.error(f"Error seeding initial data: {e}")
        db.rollback()
    finally:
        db.close()
