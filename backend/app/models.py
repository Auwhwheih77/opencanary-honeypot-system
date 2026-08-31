from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Boolean, Text, Float
from .database import Base

class AttackEvent(Base):
    __tablename__ = "attack_events"

    id = Column(Integer, primary_key=True, index=True)
    node_id = Column(String, default="canary-node-01", index=True)
    src_ip = Column(String, index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, index=True)
    logtype = Column(String, index=True)  # e.g., ssh.logon, http.get, smb.access
    service_name = Column(String, index=True)  # e.g., SSH, HTTP, FTP, SMB
    raw_log = Column(Text)
    risk_level = Column(String, default="MEDIUM")  # LOW, MEDIUM, HIGH, CRITICAL
    country = Column(String, default="Unknown")
    city = Column(String, default="Unknown")
    latitude = Column(Float, default=0.0)
    longitude = Column(Float, default=0.0)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

class HoneypotNode(Base):
    __tablename__ = "honeypot_nodes"

    id = Column(Integer, primary_key=True, index=True)
    node_id = Column(String, unique=True, index=True)
    ip_address = Column(String, default="127.0.0.1")
    status = Column(String, default="ONLINE")  # ONLINE, OFFLINE, WARNING
    last_heartbeat = Column(DateTime, default=datetime.utcnow)
    total_attacks = Column(Integer, default=0)

class ServiceConfig(Base):
    __tablename__ = "service_configs"

    id = Column(Integer, primary_key=True, index=True)
    service_name = Column(String, unique=True, index=True)  # SSH, FTP, HTTP, SMB, MySQL, RDP
    port = Column(Integer)
    enabled = Column(Boolean, default=True)
    description = Column(String)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
