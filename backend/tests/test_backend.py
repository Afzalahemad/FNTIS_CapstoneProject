import os
import pytest
from fastapi.testclient import TestClient
from scapy.all import wrpcap, Ether, IP, TCP, UDP, DNS, DNSQR, Raw
from app.main import app
from app.core.database import get_db_session, init_engine
from app.core.config import settings
from app.models.entities import User, PcapFile, SecurityAlert, NetworkFlow

client = TestClient(app)

@pytest.fixture(scope="session", autouse=True)
def setup_database():
    init_engine()
    yield

def test_healthcheck():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}

def test_auth_login_admin():
    response = client.post("/api/auth/login", json={
        "username": "admin",
        "password": "Admin@123"
    })
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["role"] == "ADMIN"
    assert data["username"] == "admin"

def test_auth_register_and_login_analyst():
    import uuid
    rand_u = f"analyst_{uuid.uuid4().hex[:6]}"
    # Register new analyst
    reg_resp = client.post("/api/auth/register", json={
        "username": rand_u,
        "email": f"{rand_u}@netpulse.security",
        "password": "SecurePassword123!",
        "full_name": "Test Analyst",
        "role": "ANALYST"
    })
    assert reg_resp.status_code == 201
    
    # Login
    login_resp = client.post("/api/auth/login", json={
        "username": rand_u,
        "password": "SecurePassword123!"
    })
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]

    # Access /api/auth/me
    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == rand_u

def test_interfaces_list():
    login_resp = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
    token = login_resp.json()["access_token"]
    
    response = client.get("/api/interfaces", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert isinstance(response.json(), list)
    assert len(response.json()) > 0

def test_live_capture_and_download():
    import time
    login_resp = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
    token = login_resp.json()["access_token"]

    # Start live capture session
    start_resp = client.post(
        "/api/capture/start",
        headers={"Authorization": f"Bearer {token}"},
        json={"interface": "Loopback", "name": "Automated Test Session"}
    )
    assert start_resp.status_code == 200
    session_data = start_resp.json()
    session_id = session_data["id"]

    # Let capture run for 1 second
    time.sleep(1)

    # Stop live capture
    stop_resp = client.post(
        "/api/capture/stop",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert stop_resp.status_code == 200

    # Download live captured PCAP
    dl_resp = client.get(
        f"/api/capture/sessions/{session_id}/download",
        headers={"Authorization": f"Bearer {token}"}
    )
    assert dl_resp.status_code == 200
    assert dl_resp.headers["content-type"] == "application/vnd.tcpdump.pcap"
    assert len(dl_resp.content) > 0

def test_synthetic_pcap_upload_processing_and_detection():
    import uuid
    uid = uuid.uuid4().hex[:6]
    test_pcap_path = os.path.join(settings.PCAP_STORAGE_DIR, f"test_synthetic_{uid}.pcap")
    packets = []

    # Normal DNS packet
    packets.append(Ether()/IP(src="192.168.1.50", dst="8.8.8.8")/UDP(sport=54321, dport=53)/DNS(rd=1, qd=DNSQR(qname=f"google-{uid}.com")))
    
    # Normal HTTP packet
    packets.append(Ether()/IP(src="192.168.1.50", dst="93.184.216.34")/TCP(sport=54322, dport=80, flags="PA")/Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"))
    
    # Port scan activity (Source 10.0.0.99 scanning ports 20 through 45)
    for port in range(20, 40):
        packets.append(Ether()/IP(src="10.0.0.99", dst="192.168.1.1")/TCP(sport=40000+port, dport=port, flags="S"))

    # Threat feed IP communication (198.51.100.23 is known C2 in watchlist)
    packets.append(Ether()/IP(src="192.168.1.50", dst="198.51.100.23")/TCP(sport=55555, dport=443, flags="PA")/Raw(b"POST /beacon HTTP/1.1\r\nHost: c2.attacker.net\r\n\r\n"))

    # Suspicious port traffic (port 4444 - Metasploit default)
    packets.append(Ether()/IP(src="192.168.1.50", dst="172.16.0.4")/TCP(sport=55556, dport=4444, flags="PA")/Raw(b"SHELL-CONNECT"))

    # Abnormally long DNS query (DNS tunneling indicator)
    tunnel_domain = "a"*50 + ".attacker-tunnel.com"
    packets.append(Ether()/IP(src="192.168.1.50", dst="8.8.8.8")/UDP(sport=55557, dport=53)/DNS(rd=1, qd=DNSQR(qname=tunnel_domain)))

    wrpcap(test_pcap_path, packets)
    assert os.path.exists(test_pcap_path)

    # 2. Upload the PCAP via API
    login_resp = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
    token = login_resp.json()["access_token"]

    with open(test_pcap_path, "rb") as f:
        upload_resp = client.post(
            "/api/pcap/upload",
            headers={"Authorization": f"Bearer {token}"},
            files={"file": ("test_synthetic.pcap", f, "application/vnd.tcpdump.pcap")}
        )
    assert upload_resp.status_code == 201
    pcap_data = upload_resp.json()
    pcap_id = pcap_data["id"]

    # 3. Process the PCAP synchronously for test verification
    from app.processing.pcap_processor import pcap_processor
    db = get_db_session()
    proc_res = pcap_processor.process_pcap_file(pcap_file_id=pcap_id, file_path=test_pcap_path, db=db)
    db.close()

    assert proc_res["packet_count"] > 0
    assert proc_res["flows_count"] > 0
    assert proc_res["alerts_count"] > 0

    # 4. Search indexed packets
    search_resp = client.post(
        "/api/search/packets",
        headers={"Authorization": f"Bearer {token}"},
        json={"query": "source_ip:10.0.0.99"}
    )
    assert search_resp.status_code == 200
    search_results = search_resp.json()
    assert search_results["total"] >= 20

    # 5. Verify Security Alerts
    alerts_resp = client.get("/api/alerts", headers={"Authorization": f"Bearer {token}"})
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()
    assert len(alerts) > 0
    
    # Check for specific detection types
    detection_types = [a["detection_type"] for a in alerts]
    assert "PORT_SCAN" in detection_types
    assert "SUSPICIOUS_PORT_ACTIVITY" in detection_types
    assert "SUSPICIOUS_IP_ACTIVITY" in detection_types
    assert "DNS_ANOMALY" in detection_types

    # 6. Test Alert Management (update status & add analyst note)
    first_alert_id = alerts[0]["id"]
    patch_resp = client.patch(
        f"/api/alerts/{first_alert_id}",
        headers={"Authorization": f"Bearer {token}"},
        json={"status": "ACKNOWLEDGED", "resolution_notes": "Under analyst triage"}
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "ACKNOWLEDGED"

    note_resp = client.post(
        f"/api/alerts/{first_alert_id}/notes",
        headers={"Authorization": f"Bearer {token}"},
        json={"note": "Verified anomalous beacon behavior matching lateral movement profile."}
    )
    assert note_resp.status_code == 200

    # 7. Test Analytics Endpoints
    analytics_resp = client.get("/api/analytics/overview", headers={"Authorization": f"Bearer {token}"})
    assert analytics_resp.status_code == 200
    overview = analytics_resp.json()
    assert overview["total_packets"] > 0
    assert overview["total_flows"] > 0
    assert overview["total_alerts"] > 0

    # 8. Test Reports Generation (CSV & PDF)
    csv_rep = client.post(
        "/api/reports/generate",
        headers={"Authorization": f"Bearer {token}"},
        json={"title": "Test Executive Report", "format": "csv"}
    )
    assert csv_rep.status_code == 200
    assert "filename" in csv_rep.json()

    pdf_rep = client.post(
        "/api/reports/generate",
        headers={"Authorization": f"Bearer {token}"},
        json={"title": "Test Executive Report", "format": "pdf"}
    )
    assert pdf_rep.status_code == 200
    assert "filename" in pdf_rep.json()


def test_rbac_permissions_matrix():
    # 1. Login as VIEWER
    viewer_resp = client.post("/api/auth/login", json={"username": "viewer", "password": "Viewer@123"})
    assert viewer_resp.status_code == 200
    viewer_token = viewer_resp.json()["access_token"]
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    # Viewer can access analytics, search, and reports
    assert client.get("/api/analytics/overview", headers=viewer_headers).status_code == 200
    assert client.get("/api/reports/summary", headers=viewer_headers).status_code == 200
    assert client.post("/api/search/packets", headers=viewer_headers, json={"query": "*"}).status_code == 200

    # Viewer CANNOT start capture (403 Forbidden)
    assert client.post("/api/capture/start", headers=viewer_headers, json={"interface": "Loopback"}).status_code == 403

    # Viewer CANNOT upload PCAP (403 Forbidden)
    assert client.post("/api/pcap/upload", headers=viewer_headers, files={"file": ("test.pcap", b"dummy", "application/vnd.tcpdump.pcap")}).status_code == 403

    # Viewer CANNOT access user management (403 Forbidden)
    assert client.get("/api/users", headers=viewer_headers).status_code == 403

    # 2. Login as ANALYST
    analyst_resp = client.post("/api/auth/login", json={"username": "analyst", "password": "Analyst@123"})
    assert analyst_resp.status_code == 200
    analyst_token = analyst_resp.json()["access_token"]
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    # Analyst can view interfaces and manage alerts
    assert client.get("/api/interfaces", headers=analyst_headers).status_code == 200
    assert client.get("/api/alerts", headers=analyst_headers).status_code == 200

    # Analyst CANNOT manage users (403 Forbidden)
    assert client.get("/api/users", headers=analyst_headers).status_code == 403

    # Analyst CANNOT modify system settings (403 Forbidden)
    assert client.put("/api/settings/retention_days", headers=analyst_headers, json={"value": "60"}).status_code == 403

    # 3. Login as ADMIN
    admin_resp = client.post("/api/auth/login", json={"username": "admin", "password": "Admin@123"})
    assert admin_resp.status_code == 200
    admin_token = admin_resp.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Admin CAN access user management and update settings
    assert client.get("/api/users", headers=admin_headers).status_code == 200
    settings_put = client.put("/api/settings/retention_days", headers=admin_headers, json={"value": "45"})
    assert settings_put.status_code == 200
    assert settings_put.json()["value"] == "45"


def test_registration_comprehensive_workflow():
    import uuid
    uid = uuid.uuid4().hex[:6]
    test_username = f"user_{uid}"
    test_email = f"user_{uid}@corp.security"
    test_password = "SecurePassword@123"

    # 1. Normal valid registration with confirmation password
    reg_resp = client.post("/api/auth/register", json={
        "full_name": "Auditor User",
        "username": test_username,
        "email": test_email,
        "password": test_password,
        "confirm_password": test_password
    })
    assert reg_resp.status_code == 201
    user_data = reg_resp.json()
    assert user_data["username"] == test_username
    assert user_data["email"] == test_email
    assert user_data["role"] == "VIEWER"

    # 2. Verify password is encrypted in database (never stored in plaintext)
    db = get_db_session()
    db_user = db.query(User).filter(User.username == test_username).first()
    assert db_user is not None
    assert db_user.hashed_password != test_password
    assert db_user.hashed_password.startswith("$2b$")
    db.close()

    # 3. Reject duplicate email (HTTP 409 Conflict)
    dup_email_resp = client.post("/api/auth/register", json={
        "full_name": "Another User",
        "username": f"other_{uid}",
        "email": test_email,
        "password": test_password,
        "confirm_password": test_password
    })
    assert dup_email_resp.status_code == 409
    assert "email already registered" in dup_email_resp.json()["detail"].lower()

    # 4. Reject duplicate username (HTTP 409 Conflict)
    dup_user_resp = client.post("/api/auth/register", json={
        "full_name": "Duplicate User",
        "username": test_username,
        "email": f"different_{uid}@corp.security",
        "password": test_password,
        "confirm_password": test_password
    })
    assert dup_user_resp.status_code == 409
    assert "username already registered" in dup_user_resp.json()["detail"].lower()

    # 5. Reject mismatching password confirmation (HTTP 422)
    mismatch_resp = client.post("/api/auth/register", json={
        "full_name": "Mismatch User",
        "username": f"mismatch_{uid}",
        "email": f"mismatch_{uid}@corp.security",
        "password": test_password,
        "confirm_password": "WrongPassword123"
    })
    assert mismatch_resp.status_code == 422
    assert "passwords do not match" in mismatch_resp.json()["detail"].lower()

    # 6. Prevent privilege escalation (public registration cannot create admin)
    hacker_resp = client.post("/api/auth/register", json={
        "full_name": "Hacker Trying Admin",
        "username": f"hacker_{uid}",
        "email": f"hacker_{uid}@corp.security",
        "password": test_password,
        "confirm_password": test_password,
        "role": "ADMIN"
    })
    assert hacker_resp.status_code == 201
    assert hacker_resp.json()["role"] == "VIEWER"

    # 7. Log in using Username
    login_user_resp = client.post("/api/auth/login", json={
        "username": test_username,
        "password": test_password
    })
    assert login_user_resp.status_code == 200
    token = login_user_resp.json()["access_token"]
    assert token is not None

    # 8. Log in using Email
    login_email_resp = client.post("/api/auth/login", json={
        "username": test_email,
        "password": test_password
    })
    assert login_email_resp.status_code == 200
    assert "access_token" in login_email_resp.json()

    # 9. Verify access to protected route /api/auth/me
    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == test_email


def test_pcap_download_authentication_matrix():
    import uuid
    uid = uuid.uuid4().hex[:6]
    test_pcap_filename = f"auth_download_test_{uid}.pcap"
    test_pcap_path = os.path.join(settings.PCAP_STORAGE_DIR, test_pcap_filename)

    # Create dummy PCAP on disk
    pkts = [Ether()/IP(src="10.0.0.1", dst="10.0.0.2")/TCP(sport=1234, dport=80)/Raw(b"TEST-AUTH-DOWNLOAD")]
    wrpcap(test_pcap_path, pkts)
    assert os.path.exists(test_pcap_path)

    # Insert PCAP file record into DB
    db = get_db_session()
    pcap_rec = PcapFile(
        filename=test_pcap_filename,
        original_name="audit_capture_2026.pcap",
        file_path=test_pcap_path,
        file_size=os.path.getsize(test_pcap_path),
        file_hash=f"hash_{uid}",
        packet_count=1,
        status="COMPLETED"
    )
    db.add(pcap_rec)
    db.commit()
    db.refresh(pcap_rec)
    file_id = pcap_rec.id
    db.close()

    # 1. Download attempt WITHOUT authentication token -> 401 Unauthorized
    anon_resp = client.get(f"/api/pcap/files/{file_id}/download")
    assert anon_resp.status_code == 401
    assert "session expired or authentication required" in anon_resp.json()["detail"].lower()

    # 2. Download attempt WITH invalid token -> 401 Unauthorized
    invalid_resp = client.get(
        f"/api/pcap/files/{file_id}/download",
        headers={"Authorization": "Bearer invalid.jwt.token"}
    )
    assert invalid_resp.status_code == 401

    # 3. Download attempt as VIEWER with Bearer token -> 200 OK
    viewer_login = client.post("/api/auth/login", json={"username": "viewer", "password": "Viewer@123"})
    viewer_token = viewer_login.json()["access_token"]
    viewer_resp = client.get(
        f"/api/pcap/files/{file_id}/download",
        headers={"Authorization": f"Bearer {viewer_token}"}
    )
    assert viewer_resp.status_code == 200
    assert viewer_resp.headers["content-type"] == "application/vnd.tcpdump.pcap"
    assert "attachment; filename=\"audit_capture_2026.pcap\"" in viewer_resp.headers["content-disposition"]
    assert len(viewer_resp.content) > 0

    # 4. Download attempt using query param token fallback (?token=...) -> 200 OK
    query_resp = client.get(f"/api/pcap/files/{file_id}/download?token={viewer_token}")
    assert query_resp.status_code == 200
    assert len(query_resp.content) > 0

    # 5. Non-existent file ID -> 404 Not Found
    notfound_resp = client.get(
        "/api/pcap/files/999999/download",
        headers={"Authorization": f"Bearer {viewer_token}"}
    )
    assert notfound_resp.status_code == 404


