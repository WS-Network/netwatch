#!/usr/bin/env python3
"""
NetWatch Web — Launch the web dashboard.

Usage:
    python run_web.py                          # Default: http://localhost:5000
    python run_web.py --port 8080              # Custom port
    python run_web.py --source-ip 192.168.88.10  # Bind SSH to this local IP
    python run_web.py --host 0.0.0.0           # Listen on all interfaces
"""

import argparse
import sys
import os
import webbrowser
import threading

# Ensure project root is on path
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)


def main():
    parser = argparse.ArgumentParser(description="NetWatch Web Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Port (default 5000)")
    parser.add_argument("--source-ip", help="Bind SSH connections to this local IP")
    parser.add_argument("--no-browser", action="store_true", help="Don't open browser automatically")
    parser.add_argument("--debug", action="store_true", help="Enable Flask debug mode")
    args = parser.parse_args()

    from webapp.app import create_app

    app = create_app(source_ip=args.source_ip)

    url = f"http://{args.host}:{args.port}"
    if args.host == "0.0.0.0":
        url = f"http://127.0.0.1:{args.port}"

    print()
    print("=" * 60)
    print("  NetWatch — MikroTik Network Configuration Analyzer")
    print("=" * 60)
    print(f"  Dashboard:   {url}")
    if args.source_ip:
        print(f"  Source IP:    {args.source_ip}")
    print(f"  Debug:        {'ON' if args.debug else 'OFF'}")
    print("=" * 60)
    print()

    if not args.no_browser:
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()

    app.run(host=args.host, port=args.port, debug=args.debug, use_reloader=False)


if __name__ == "__main__":
    main()
