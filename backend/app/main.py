import os
import json
import csv
import asyncio
from io import StringIO
from typing import List, Optional
from datetime import datetime, timedelta

from fastapi import FastAPI, Depends, WebSocket, WebSocketDisconnect, HTTPException, Query, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, StreamingResponse
from sqlalchemy.orm import Session
from sqlalchemy import func, desc

from .database import Base, engine, get_db
from .models import AttackEvent, HoneypotNode, ServiceConfig
from .schemas import (
    AttackEventOut, AttackEventCreate, SystemStats,
    ServiceConfigOut, ServiceToggleRequest, SimulatorRequest
)
from .simulator import generate_simulated_attack
from .collector import process_raw_log

# Create tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="CanaryGuard Honeypot Management & Dashboard",
    description="Full-stack SOC Honeypot System powered by OpenCanary",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Active WebSocket Connection Manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                pass

manager = ConnectionManager()

# Seed default service configurations
def seed_default_services(db: Session):
    defaults = [
        {"service_name": "SSH", "port": 22, "enabled": True, "description": "Secure Shell Decoy Login"},
        {"service_name": "HTTP", "port": 80, "enabled": True, "description": "Web Server Admin Portal Trap"},
        {"service_name": "FTP", "port": 21, "enabled": True, "description": "FTP File Server Trap"},
        {"service_name": "SMB", "port": 445, "enabled": True, "description": "Windows File Sharing Share Trap"},
        {"service_name": "MySQL", "port": 3306, "enabled": True, "description": "Database Auth Honeypot"},
        {"service_name": "RDP", "port": 3389, "enabled": False, "description": "Remote Desktop Protocol Trap"}
    ]
    for d in defaults:
        existing = db.query(ServiceConfig).filter(ServiceConfig.service_name == d["service_name"]).first()
        if not existing:
            sc = ServiceConfig(**d)
            db.add(sc)
    db.commit()

@app.on_event("startup")
def startup_event():
    db = next(get_db())
    seed_default_services(db)
    # Ensure default node exists
    node = db.query(HoneypotNode).filter(HoneypotNode.node_id == "canary-node-01").first()
    if not node:
        db.add(HoneypotNode(
            node_id="canary-node-01",
            ip_address="192.168.1.150",
            status="ONLINE",
            total_attacks=0
        ))
        db.commit()

# WebSocket Endpoint for Real-Time Live Feed
@app.websocket("/ws/attacks")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()  # Keep connection alive
    except WebSocketDisconnect:
        manager.disconnect(websocket)

# REST API ENDPOINTS

@app.get("/api/stats", response_model=SystemStats)
def get_system_stats(db: Session = Depends(get_db)):
    total_attacks = db.query(AttackEvent).count()
    active_nodes = db.query(HoneypotNode).filter(HoneypotNode.status == "ONLINE").count()
    critical_threats = db.query(AttackEvent).filter(AttackEvent.risk_level.in_(["HIGH", "CRITICAL"])).count()
    unique_attackers = db.query(func.count(func.distinct(AttackEvent.src_ip))).scalar() or 0

    # Top Targeted Ports
    top_ports_query = db.query(
        AttackEvent.dst_port,
        AttackEvent.service_name,
        func.count(AttackEvent.id).label("count")
    ).group_by(AttackEvent.dst_port, AttackEvent.service_name).order_by(desc("count")).limit(5).all()

    top_ports = [{"port": p[0], "service": p[1], "count": p[2]} for p in top_ports_query]

    # Protocol Distribution
    proto_query = db.query(
        AttackEvent.service_name,
        func.count(AttackEvent.id).label("count")
    ).group_by(AttackEvent.service_name).order_by(desc("count")).all()

    protocol_distribution = [{"service": p[0], "count": p[1]} for p in proto_query]

    # Top Attacker IPs
    top_attackers_query = db.query(
        AttackEvent.src_ip,
        AttackEvent.country,
        func.count(AttackEvent.id).label("count")
    ).group_by(AttackEvent.src_ip, AttackEvent.country).order_by(desc("count")).limit(5).all()

    top_attackers = [{"ip": a[0], "country": a[1], "count": a[2]} for a in top_attackers_query]

    # Recent Trend (last 7 data points)
    recent_trend_query = db.query(
        func.strftime('%H:%M', AttackEvent.created_at).label('time_slot'),
        func.count(AttackEvent.id).label('count')
    ).group_by('time_slot').order_by(desc(AttackEvent.id)).limit(10).all()

    recent_trend = [{"time": t[0], "count": t[1]} for t in reversed(recent_trend_query)]

    # Map Markers aggregation
    map_query = db.query(
        AttackEvent.src_ip,
        AttackEvent.country,
        AttackEvent.city,
        AttackEvent.latitude,
        AttackEvent.longitude,
        AttackEvent.risk_level,
        func.count(AttackEvent.id).label("count")
    ).filter(AttackEvent.latitude != 0.0).group_by(
        AttackEvent.src_ip, AttackEvent.country, AttackEvent.city, AttackEvent.latitude, AttackEvent.longitude, AttackEvent.risk_level
    ).all()

    map_markers = [
        {
            "ip": m[0], "country": m[1], "city": m[2],
            "lat": m[3], "lng": m[4], "risk_level": m[5], "count": m[6]
        } for m in map_query
    ]

    return SystemStats(
        total_attacks=total_attacks,
        active_nodes=active_nodes,
        critical_threats=critical_threats,
        unique_attackers=unique_attackers,
        top_ports=top_ports,
        protocol_distribution=protocol_distribution,
        top_attackers=top_attackers,
        recent_trend=recent_trend,
        map_markers=map_markers
    )

@app.get("/api/events", response_model=List[AttackEventOut])
def get_attack_events(
    limit: int = Query(50, le=200),
    service: Optional[str] = None,
    risk: Optional[str] = None,
    search: Optional[str] = None,
    db: Session = Depends(get_db)
):
    query = db.query(AttackEvent)
    if service and service != "ALL":
        query = query.filter(AttackEvent.service_name == service)
    if risk and risk != "ALL":
        query = query.filter(AttackEvent.risk_level == risk)
    if search:
        query = query.filter(
            (AttackEvent.src_ip.like(f"%{search}%")) |
            (AttackEvent.raw_log.like(f"%{search}%")) |
            (AttackEvent.country.like(f"%{search}%"))
        )
    events = query.order_by(desc(AttackEvent.created_at)).limit(limit).all()
    return events

@app.get("/api/services", response_model=List[ServiceConfigOut])
def get_services(db: Session = Depends(get_db)):
    return db.query(ServiceConfig).all()

@app.post("/api/services/toggle")
def toggle_service(req: ServiceToggleRequest, db: Session = Depends(get_db)):
    sc = db.query(ServiceConfig).filter(ServiceConfig.service_name == req.service_name).first()
    if not sc:
        raise HTTPException(status_code=404, detail="Service not found")
    sc.enabled = req.enabled
    db.commit()
    return {"status": "success", "service": sc.service_name, "enabled": sc.enabled}

@app.post("/api/log")
async def receive_opencanary_log(log_data: dict, db: Session = Depends(get_db)):
    """OpenCanary JSON log collector endpoint"""
    event = process_raw_log(db, log_data)
    event_dict = {
        "id": event.id,
        "node_id": event.node_id,
        "src_ip": event.src_ip,
        "src_port": event.src_port,
        "dst_port": event.dst_port,
        "logtype": event.logtype,
        "service_name": event.service_name,
        "raw_log": event.raw_log,
        "risk_level": event.risk_level,
        "country": event.country,
        "city": event.city,
        "latitude": event.latitude,
        "longitude": event.longitude,
        "created_at": event.created_at.strftime("%Y-%m-%d %H:%M:%S")
    }
    await manager.broadcast({"type": "NEW_ATTACK", "event": event_dict})
    return {"status": "received", "event_id": event.id}

@app.post("/api/simulate")
async def trigger_simulator(req: SimulatorRequest, db: Session = Depends(get_db)):
    """Triggers simulated attacks and broadcasts to live WebSockets"""
    created_events = []
    for _ in range(req.count):
        event = generate_simulated_attack(db, req.attack_type)
        event_dict = {
            "id": event.id,
            "node_id": event.node_id,
            "src_ip": event.src_ip,
            "src_port": event.src_port,
            "dst_port": event.dst_port,
            "logtype": event.logtype,
            "service_name": event.service_name,
            "raw_log": event.raw_log,
            "risk_level": event.risk_level,
            "country": event.country,
            "city": event.city,
            "latitude": event.latitude,
            "longitude": event.longitude,
            "created_at": event.created_at.strftime("%Y-%m-%d %H:%M:%S")
        }
        await manager.broadcast({"type": "NEW_ATTACK", "event": event_dict})
        created_events.append(event_dict)
    return {"status": "success", "count": len(created_events)}


@app.get("/api/export")
def export_logs_csv(db: Session = Depends(get_db)):
    events = db.query(AttackEvent).order_by(desc(AttackEvent.created_at)).limit(1000).all()
    output = StringIO()
    # UTF-8 BOM & sep=; directive for Arabic Microsoft Excel automatic column splitting
    output.write('\ufeff')
    output.write('sep=;\n')
    writer = csv.writer(output, delimiter=';')
    writer.writerow(["ID", "Timestamp", "Node ID", "Attacker IP", "Src Port", "Dst Port", "Service", "Risk Level", "Country", "Raw Log"])
    for e in events:
        raw_clean = str(e.raw_log or "").replace(';', ' ').replace('\n', ' ')
        writer.writerow([e.id, e.created_at, e.node_id, e.src_ip, e.src_port or '', e.dst_port, e.service_name, e.risk_level, e.country, raw_clean])
    output.seek(0)
    headers = {"Content-Disposition": "attachment; filename=honeypot_attacks_export.csv"}
    return StreamingResponse(iter([output.getvalue()]), media_type="text/csv", headers=headers)




# Serve Frontend static files
def get_frontend_dir():
    candidates = [
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "frontend"),
        os.path.join(os.getcwd(), "frontend"),
        r"C:\Users\abdurhman\opencanary-honeypot-system\frontend",
        "/app/frontend"
    ]
    for c in candidates:
        if c and os.path.exists(os.path.join(c, "index.html")):
            return c
    return None

frontend_path = get_frontend_dir()
if frontend_path:
    app.mount("/static", StaticFiles(directory=frontend_path), name="static")

@app.get("/", response_class=HTMLResponse)
def serve_index():
    f_dir = get_frontend_dir()
    if f_dir:
        index_path = os.path.join(f_dir, "index.html")
        if os.path.exists(index_path):
            with open(index_path, "r", encoding="utf-8") as f:
                return f.read()
    return "<h1>CanaryGuard API is running. Frontend static directory not found.</h1>"


