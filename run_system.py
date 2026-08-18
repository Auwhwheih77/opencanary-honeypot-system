import os
import sys
import subprocess
import webbrowser
import time

PYTHON313_PATH = r"C:\Users\abdurhman\AppData\Local\Programs\Python\Python313\python.exe"

# Auto-fallback: If running under Python 3.14 (or any Python without packages) and Python 3.13 exists, re-launch using Python 3.13
try:
    import fastapi
    import sqlalchemy
    import uvicorn
    import pydantic
    import websockets
    import requests
except ImportError:
    if os.path.exists(PYTHON313_PATH) and os.path.abspath(sys.executable).lower() != os.path.abspath(PYTHON313_PATH).lower():
        print(f"[*] Re-launching using Python 3.13 environment where dependencies are installed...")
        completed = subprocess.run([PYTHON313_PATH, __file__] + sys.argv[1:])
        sys.exit(completed.returncode)

def check_and_install_dependencies():
    """Checks and installs missing Python dependencies automatically."""
    required = ["fastapi", "uvicorn", "sqlalchemy", "pydantic", "websockets", "requests"]
    missing = []
    
    for pkg in required:
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)

    if missing:
        print(f"[*] Installing missing dependencies: {', '.join(missing)}...")
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install"] + missing)
            print("[+] All dependencies installed successfully.")
        except Exception as e:
            print(f"[!] Pip install failed via sys.executable: {e}")

def initialize_database():
    """Seed initial sample attack events so the dashboard displays live metrics instantly."""
    print("[*] Initializing Honeypot Database...")
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from backend.app.database import Base, engine, SessionLocal
    from backend.app.models import AttackEvent, HoneypotNode
    from backend.app.main import seed_default_services
    from backend.app.simulator import generate_simulated_attack

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        seed_default_services(db)
        
        # Check if DB has existing events
        count = db.query(AttackEvent).count()
        if count == 0:
            print("[*] Generating initial simulated attack data for demonstration...")
            for _ in range(12):
                generate_simulated_attack(db, attack_type="random")
            print("[+] Generated 12 sample attacks across SSH, HTTP, FTP, SMB, and MySQL.")
    finally:
        db.close()

def main():
    print("=" * 70)
    print("  CANARYGUARD - Full-Stack Honeypot & SOC Dashboard")
    print("=" * 70)
    
    check_and_install_dependencies()
    initialize_database()

    host = "127.0.0.1"
    port = 8000
    url = f"http://{host}:{port}"

    print(f"\n[+] Starting CanaryGuard SOC Command Center at: {url}")
    print("[+] Live Attack Feed WebSockets at: ws://127.0.0.1:8000/ws/attacks")
    print("[+] Press Ctrl+C to stop the server.\n")

    # Open browser after a brief delay
    time.sleep(1)
    try:
        webbrowser.open(url)
    except Exception:
        pass

    import uvicorn
    uvicorn.run("backend.app.main:app", host=host, port=port, reload=True)

if __name__ == "__main__":
    main()
