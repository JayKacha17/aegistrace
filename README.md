# AegisTrace — Multi-Stage Threat Detection Platform

End-to-end AI threat detection, multi-format log normalization, cross-source correlation, attack-path reconstruction, and persistent investigation history covering all 5 log sources (`auth_logs`, `web_logs`, `endpoint_logs`, `cloud_logs`, `database_logs`).

## Quick Start

```powershell
cd "c:\Users\Jay Kacha\Desktop\antigravity\aegistrace"

# 1. Train & save the 5 AI models
.\.venv\Scripts\python.exe train.py

# 2. Run automated tests
.\.venv\Scripts\python.exe -m pytest -v

# 3. Start the FastAPI server & interactive dashboard
.\.venv\Scripts\python.exe -m uvicorn src.api:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`, enable **Live Feed: ON**, and optionally run the real-time stream simulator in another terminal:

```powershell
.\.venv\Scripts\python.exe scripts\simulate_realtime.py
```
