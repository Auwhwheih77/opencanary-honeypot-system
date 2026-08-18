# CanaryGuard 🛡️ - Full-Stack OpenCanary Honeypot & SOC Dashboard

CanaryGuard is a modern, full-stack **Honeypot Management System & SOC Security Dashboard** powered by [OpenCanary](https://github.com/thinkst/opencanary), FastAPI, WebSockets, and a responsive Cyber-Dark UI.

It functions as an internal network tripwire—simulating decoy services (SSH, FTP, HTTP, SMB, MySQL, RDP) to lure attackers and broadcast high-fidelity, real-time security alerts over WebSockets.

---

## ✨ Features

- **📊 Live SOC Command Dashboard**: Real-time metric cards, active decoy node indicators, critical threat tallies, and unique attacker IP counters.
- **⚡ Real-Time WebSocket Attack Stream**: Incoming honeypot alerts are pushed instantly to connected browser clients without page reloads.
- **📈 Interactive Visual Analytics**: Real-Time Attack Velocity line charts and Protocol Distribution doughnut charts (Chart.js).
- **🎛️ Honeypot Decoy Service Manager**: Dynamically toggle and inspect simulated services (SSH, FTP, HTTP, SMB, MySQL, RDP).
- **🧪 Built-in Attack Simulator**: One-click attack generator for testing dashboard analytics and alert flows offline.
- **🔍 Searchable Log Inspector & Export**: Multi-criteria event filtering by protocol, risk severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), search queries, and CSV export.
- **🐳 Container Ready**: Includes `Dockerfile` and `docker-compose.yml` for single-command deployment.

---

## 🏗️ Architecture

```
 ┌─────────────────────────────────────────────────────────────┐
 │                      Attacker / Traffic                     │
 └──────────────────────────────┬──────────────────────────────┘
                                │ Attacks (SSH, HTTP, FTP, SMB...)
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │             OpenCanary Honeypot Daemon (Decoys)            │
 └──────────────────────────────┬──────────────────────────────┘
                                │ JSON / Syslog Events
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │         FastAPI Backend Collector & Log Correlator          │
 │  - Log Ingestion Engine       - SQLite Database (SQLAlchemy) │
 │  - Real-Time WebSocket Server - Risk Score & Geolocation     │
 │  - Honeypot Attack Simulator                                │
 └──────────────────────────────┬──────────────────────────────┘
                                │ REST API + WebSockets
                                ▼
 ┌─────────────────────────────────────────────────────────────┐
 │       CanaryGuard Web Dashboard (SOC / SIEM Interface)      │
 │  - Real-Time Attack Feed      - Interactive Analytics       │
 │  - Node & Service Manager     - Log Viewer & Export (CSV)   │
 └─────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### Option 1: Native Python

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/opencanary-honeypot-system.git
cd opencanary-honeypot-system

# 2. Run the master launcher
python run_system.py
```

The master launcher automatically installs dependencies, seeds demo database events, starts the FastAPI server at `http://127.0.0.1:8000`, and opens the dashboard in your default browser.

### Option 2: Docker Compose

```bash
docker-compose up -d
```

Access the dashboard at `http://localhost:8000`.

---

## 📂 Project Structure

```text
opencanary-honeypot-system/
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI application & WebSockets
│   │   ├── database.py      # SQLAlchemy DB engine
│   │   ├── models.py        # Database ORM models
│   │   ├── schemas.py       # Pydantic schemas
│   │   ├── collector.py     # OpenCanary log collector & parser
│   │   └── simulator.py     # Attack Simulator module
│   └── requirements.txt
├── frontend/
│   ├── index.html           # SOC Dashboard SPA
│   ├── styles.css           # Cyber Dark Theme styling
│   └── app.js               # WebSocket client & Chart.js logic
├── config/
│   └── opencanary.conf      # OpenCanary configuration template
├── Dockerfile
├── docker-compose.yml
└── run_system.py            # Master launcher script
```

---

## 🛡️ License

MIT License. Developed for cybersecurity research, threat detection, and honeypot demonstration purposes.
