from datetime import datetime
from sqlalchemy.orm import Session
from .models import AttackEvent, HoneypotNode

PORT_SERVICE_MAP = {
    21: ("FTP", "MEDIUM"),
    22: ("SSH", "HIGH"),
    23: ("Telnet", "HIGH"),
    80: ("HTTP", "MEDIUM"),
    443: ("HTTPS", "MEDIUM"),
    445: ("SMB", "CRITICAL"),
    1433: ("MSSQL", "HIGH"),
    3306: ("MySQL", "HIGH"),
    3389: ("RDP", "HIGH"),
    6379: ("Redis", "HIGH")
}

def process_raw_log(db: Session, log_data: dict) -> AttackEvent:
    """
    Parses OpenCanary raw log JSON dict, extracts IP/port, maps protocol,
    determines severity risk level, and saves to database.
    """
    src_ip = log_data.get("src_host", log_data.get("src_ip", "0.0.0.0"))
    src_port = log_data.get("src_port", None)
    dst_port = log_data.get("dst_port", 0)
    logtype = log_data.get("logtype", "general.event")
    node_id = log_data.get("node_id", "canary-node-01")
    raw_log = str(log_data.get("logdata", log_data))

    service_name, default_risk = PORT_SERVICE_MAP.get(dst_port, ("OTHER", "LOW"))
    
    # Customize risk level based on keywords
    risk_level = default_risk
    if "brute" in raw_log.lower() or "exploit" in raw_log.lower():
        risk_level = "CRITICAL"
    elif "failed" in raw_log.lower() or "denied" in raw_log.lower():
        risk_level = "HIGH"

    event = AttackEvent(
        node_id=node_id,
        src_ip=src_ip,
        src_port=src_port,
        dst_port=dst_port,
        logtype=logtype,
        service_name=service_name,
        raw_log=raw_log,
        risk_level=risk_level,
        country=log_data.get("country", "Unknown"),
        city=log_data.get("city", "Unknown"),
        created_at=datetime.utcnow()
    )

    db.add(event)
    
    # Update node stats
    node = db.query(HoneypotNode).filter(HoneypotNode.node_id == node_id).first()
    if node:
        node.total_attacks += 1
        node.last_heartbeat = datetime.utcnow()
    else:
        node = HoneypotNode(
            node_id=node_id,
            ip_address="127.0.0.1",
            status="ONLINE",
            total_attacks=1
        )
        db.add(node)

    db.commit()
    db.refresh(event)
    return event
