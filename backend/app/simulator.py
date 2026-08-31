import random
from datetime import datetime
from sqlalchemy.orm import Session
from .models import AttackEvent, HoneypotNode

# Predefined realistic attack scenario templates
ATTACK_SCENARIOS = [
    {
        "service_name": "SSH",
        "logtype": "ssh.logon.failed",
        "dst_port": 22,
        "risk_level": "HIGH",
        "logs": [
            "SSH login failed for user 'root' with password '123456'",
            "SSH login failed for user 'admin' with password 'admin123'",
            "SSH key exchange failed from unauthorized client",
            "Brute force attempt detected: 15 failed logins in 10s"
        ]
    },
    {
        "service_name": "HTTP",
        "logtype": "http.page.view",
        "dst_port": 80,
        "risk_level": "MEDIUM",
        "logs": [
            "GET /admin/login.php HTTP/1.1 404 - User-Agent: Nikto/2.1.6",
            "GET /.env HTTP/1.1 404 - Sensitive config file probe",
            "POST /wp-login.php HTTP/1.1 403 - WordPress admin brute force",
            "GET /phpmyadmin/index.php HTTP/1.1 404 - Database portal scan"
        ]
    },
    {
        "service_name": "FTP",
        "logtype": "ftp.login.failed",
        "dst_port": 21,
        "risk_level": "MEDIUM",
        "logs": [
            "FTP Anonymous login attempt blocked",
            "FTP login failed for user 'user1'",
            "FTP directory listing attempt on /pub/confidential"
        ]
    },
    {
        "service_name": "SMB",
        "logtype": "smb.file.access",
        "dst_port": 445,
        "risk_level": "CRITICAL",
        "logs": [
            "SMB Session Setup Request failed for \\\\CANARY-NODE\\C$",
            "EternalBlue (MS17-010) exploit probe pattern detected",
            "SMB Tree Connect failed for share \\\\CANARY-NODE\\IPC$"
        ]
    },
    {
        "service_name": "MySQL",
        "logtype": "mysql.login.failed",
        "dst_port": 3306,
        "risk_level": "HIGH",
        "logs": [
            "Access denied for user 'root'@'%' (using password: YES)",
            "SQL Injection attempt detected: SELECT * FROM users WHERE '1'='1'",
            "MySQL port scan & authentication payload received"
        ]
    },
    {
        "service_name": "RDP",
        "logtype": "rdp.connection.failed",
        "dst_port": 3389,
        "risk_level": "HIGH",
        "logs": [
            "RDP CredSSP negotiation failed",
            "NLA authentication failed for domain 'WORKGROUP\\Administrator'",
            "RDP session initiated from non-standard port"
        ]
    }
]

# Sample realistic attacker IP pools with country/city and lat/lng metadata
ATTACKER_IPS = [
    {"ip": "185.220.101.5", "country": "Germany", "city": "Frankfurt", "lat": 50.1109, "lng": 8.6821},
    {"ip": "194.26.29.112", "country": "Russia", "city": "Moscow", "lat": 55.7558, "lng": 37.6173},
    {"ip": "45.155.205.233", "country": "Netherlands", "city": "Amsterdam", "lat": 52.3676, "lng": 4.9041},
    {"ip": "103.152.220.18", "country": "China", "city": "Beijing", "lat": 39.9042, "lng": 116.4074},
    {"ip": "198.51.100.44", "country": "United States", "city": "Ashburn", "lat": 39.0438, "lng": -77.4874},
    {"ip": "91.240.118.172", "country": "Ukraine", "city": "Kyiv", "lat": 50.4501, "lng": 30.5234},
    {"ip": "185.156.177.20", "country": "France", "city": "Paris", "lat": 48.8566, "lng": 2.3522},
    {"ip": "118.193.39.10", "country": "Japan", "city": "Tokyo", "lat": 35.6762, "lng": 139.6503},
    {"ip": "190.217.15.8", "country": "Brazil", "city": "São Paulo", "lat": -23.5505, "lng": -46.6333},
    {"ip": "41.203.78.2", "country": "Egypt", "city": "Cairo", "lat": 30.0444, "lng": 31.2357}
]

def generate_simulated_attack(db: Session, attack_type: str = "random") -> AttackEvent:
    """Generates a realistic attack event and saves it to DB."""
    if attack_type == "random":
        scenario = random.choice(ATTACK_SCENARIOS)
    else:
        filtered = [s for s in ATTACK_SCENARIOS if s["service_name"].lower() == attack_type.lower()]
        scenario = filtered[0] if filtered else random.choice(ATTACK_SCENARIOS)

    attacker = random.choice(ATTACKER_IPS)
    raw_log = random.choice(scenario["logs"])
    src_port = random.randint(30000, 65535)

    event = AttackEvent(
        node_id="canary-node-01",
        src_ip=attacker["ip"],
        src_port=src_port,
        dst_port=scenario["dst_port"],
        logtype=scenario["logtype"],
        service_name=scenario["service_name"],
        raw_log=raw_log,
        risk_level=scenario["risk_level"],
        country=attacker["country"],
        city=attacker["city"],
        latitude=attacker["lat"],
        longitude=attacker["lng"],
        created_at=datetime.utcnow()
    )

    db.add(event)
    
    # Update HoneypotNode stats
    node = db.query(HoneypotNode).filter(HoneypotNode.node_id == "canary-node-01").first()
    if node:
        node.total_attacks += 1
        node.last_heartbeat = datetime.utcnow()
    else:
        node = HoneypotNode(
            node_id="canary-node-01",
            ip_address="192.168.1.150",
            status="ONLINE",
            total_attacks=1
        )
        db.add(node)

    db.commit()
    db.refresh(event)
    return event
