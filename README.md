# CanaryGuard - OpenCanary Honeypot & SOC Dashboard

CanaryGuard is a honeypot management system and SOC security dashboard built on top of OpenCanary, FastAPI, WebSockets, and a custom web dashboard interface.

It acts as an internal network tripwire by simulating decoy services (SSH, FTP, HTTP, SMB, MySQL, RDP) to catch unauthorized access attempts and stream live security events over WebSockets.

## Features

- Real-time SOC dashboard displaying intercepted attack counts, active decoy nodes, critical threat alerts, and unique attacker IPs.
- Live GeoIP Threat Map visualizing global attack coordinates with pulsing indicators.
- Live attack event feed powered by WebSockets.
- Interactive velocity line chart and protocol distribution doughnut chart using Chart.js.
- Honeypot service toggles to enable or disable decoy services on demand.
- Integrated attack simulator for testing event streams and analytics offline.
- Filterable log inspector supporting search queries, risk level filters, and CSV export.
- Docker and Docker Compose support for containerized deployment.


## Architecture

1. **Traffic & Attackers**: Connects to simulated honeypot ports (SSH 22, HTTP 80, FTP 21, SMB 445, MySQL 3306, RDP 3389).
2. **OpenCanary Daemon**: Emulates decoy network services and generates JSON security event logs.
3. **FastAPI Collector**: Parses incoming log data, enriches events with risk levels and geolocation info, saves records to SQLite, and broadcasts events over WebSockets.
4. **Web Dashboard**: Single-page web client receiving live WebSocket feeds, rendering metrics, protocol charts, and searchable log history.

## Getting Started

### Option 1: Python Launcher

```bash
git clone https://github.com/Auwhwheih77/opencanary-honeypot-system.git
cd opencanary-honeypot-system

python run_system.py
```

The launcher installs missing dependencies, seeds initial database events, starts the FastAPI server on `http://127.0.0.1:8000`, and opens the dashboard in your default browser.

### Option 2: Docker Compose

```bash
docker-compose up -d
```

Open `http://localhost:8000` to view the dashboard.

## Project Structure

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
│   ├── styles.css           # Custom dark theme
│   └── app.js               # WebSocket client & Chart.js logic
├── config/
│   └── opencanary.conf      # OpenCanary configuration template
├── Dockerfile
├── docker-compose.yml
└── run_system.py            # Master launcher script
```

## License

MIT License
