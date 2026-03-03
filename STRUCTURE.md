# NetWatch — Project Structure

## Overview

NetWatch is a MikroTik Network Configuration Analyzer with two interfaces:
- **Web Dashboard** (`run_web.py`) — Flask-based multi-tenant web UI
- **CLI Workflow** (`mikrotik_main.py`) — Interactive terminal workflow

It also includes the original Linux-based WiFi/network scanning modules in `core/`.

## Directory Layout

```
netwatch/
├── run_web.py                     # Web dashboard entry point
├── mikrotik_main.py               # CLI entry point
├── requirements.txt               # Python dependencies
├── .gitignore                     # Git ignore rules
│
├── mikrotik/                      # MikroTik analysis engine
│   ├── __init__.py
│   ├── scanner.py                 # Network discovery for MikroTik devices
│   ├── connector.py               # SSH connector (paramiko)
│   ├── config_parser.py           # RouterOS export parser & feature extraction
│   ├── analyzer.py                # Rule-based + ML configuration analysis
│   ├── knowledge_base.py          # 20+ best-practice security rules
│   ├── fix_applier.py             # Auto-apply fixes via SSH
│   ├── report_generator.py        # Human-readable report generation
│   ├── chat_engine.py             # Natural-language config assistant
│   ├── live_monitor.py            # Real-time device monitoring (SSE)
│   └── ml_model.py                # ML anomaly model (scikit-learn)
│
├── ml/                            # Deep-learning anomaly engine
│   ├── __init__.py
│   ├── autoencoder.py             # Pure-NumPy autoencoder
│   ├── trainer.py                 # Training pipeline (sklearn + autoencoder)
│   └── harvester.py               # Config feature harvester for training
│
├── webapp/                        # Flask web application
│   ├── __init__.py
│   ├── app.py                     # Flask routes & REST API
│   ├── auth.py                    # SQLite user auth (hashed passwords)
│   ├── templates/                 # Jinja2 HTML templates
│   │   ├── base.html
│   │   ├── auth.html
│   │   └── dashboard.html
│   └── static/                    # Frontend assets
│       ├── css/style.css
│       ├── js/app.js
│       └── images/logo.png
│
├── core/                          # Original Linux scanning modules
│   ├── netwatch_unified.py        # Unified scan script (Linux)
│   ├── WifiScanner.py             # WiFi scanning & interference detection
│   ├── Netdiscover.py             # Network device discovery & SNMP
│   └── logs/                      # Runtime credentials (gitignored)
│       └── user_credentials.example.json
│
├── ai_model/                      # WiFi AI model training
│   └── train_model.py             # Train interference detection model
│
├── scripts/                       # Shell scripts (Linux)
│   ├── run/
│   │   └── netwatch_unified.sh    # Main Linux runner
│   ├── enable_monitor_ai.sh       # Enable WiFi monitor mode
│   └── scan_runner.sh             # Full scan workflow
│
├── output/                        # Runtime output (gitignored contents)
│   ├── analysis/                  # Configuration analysis results
│   ├── device_data/               # Raw device exports (.rsc, .json)
│   ├── dl_model/                  # Trained autoencoder weights
│   ├── fixes/                     # Fix logs & pre-fix backups
│   ├── models/                    # ML model files (.joblib)
│   ├── reports/                   # Generated reports
│   └── scans/                     # Network scan results
│
├── data/                          # Data files
│   └── captures/                  # PCAP capture files
│
├── logs/                          # Log files (gitignored contents)
│   ├── wifi_log.csv               # WiFi scan logs
│   └── ai_model/                  # Trained AI models
│
├── docs/                          # Additional documentation
│   └── *.md                       # Guides & references
│
├── README.md                      # Main documentation
├── MIKROTIK_SETUP.md              # MikroTik setup guide
├── QUICKSTART.md                  # Quick start guide
├── PROJECT_REPORT.md              # Detailed project report
└── STRUCTURE.md                   # This file
```

## Entry Points

| Command | Description |
|---------|-------------|
| `python run_web.py` | Start web dashboard (http://localhost:5000) |
| `python mikrotik_main.py` | Interactive CLI analyzer |
| `python mikrotik_main.py --ip 192.168.88.1` | Target a specific device |

## Output Directories

All runtime output goes into `output/` (contents are gitignored):
- `analysis/` — JSON analysis results per device
- `device_data/` — Raw RouterOS exports and parsed data
- `dl_model/` — Autoencoder weights (.npy) and metadata
- `fixes/` — Fix application logs and pre-fix backups
- `models/` — Trained sklearn models (.joblib)
- `reports/` — Generated text/JSON reports
- `scans/` — Network scan discovery results

## Security

- **Credentials file** (`core/logs/user_credentials.json`) is gitignored
- **SQLite user DB** (`output/netwatch_users.db`) is gitignored
- **No hardcoded secrets** — all connection credentials are provided at runtime
- **Passwords hashed** — webapp uses PBKDF2 with per-user salts
