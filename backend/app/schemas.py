from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel

class AttackEventCreate(BaseModel):
    node_id: Optional[str] = "canary-node-01"
    src_ip: str
    src_port: Optional[int] = None
    dst_port: int
    logtype: str
    service_name: str
    raw_log: Optional[str] = ""
    risk_level: Optional[str] = "MEDIUM"
    country: Optional[str] = "Unknown"
    city: Optional[str] = "Unknown"
    latitude: Optional[float] = 0.0
    longitude: Optional[float] = 0.0

class AttackEventOut(BaseModel):
    id: int
    node_id: str
    src_ip: str
    src_port: Optional[int]
    dst_port: int
    logtype: str
    service_name: str
    raw_log: Optional[str]
    risk_level: str
    country: str
    city: str
    latitude: Optional[float] = 0.0
    longitude: Optional[float] = 0.0
    created_at: datetime

    class Config:
        from_attributes = True

class ServiceConfigOut(BaseModel):
    id: int
    service_name: str
    port: int
    enabled: bool
    description: str

    class Config:
        from_attributes = True

class ServiceToggleRequest(BaseModel):
    service_name: str
    enabled: bool

class SystemStats(BaseModel):
    total_attacks: int
    active_nodes: int
    critical_threats: int
    unique_attackers: int
    top_ports: List[Dict[str, Any]]
    protocol_distribution: List[Dict[str, Any]]
    top_attackers: List[Dict[str, Any]]
    recent_trend: List[Dict[str, Any]]
    map_markers: List[Dict[str, Any]]

class SimulatorRequest(BaseModel):
    count: Optional[int] = 5
    attack_type: Optional[str] = "random" # random, ssh_bruteforce, http_probe, smb_exploit, sql_injection
