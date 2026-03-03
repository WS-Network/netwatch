"""
NetWatch Web Application — Flask Backend
==========================================
REST API + page routes for the MikroTik Network Configuration Analyzer.

All scanning, analysis, ML, and fix logic runs LOCALLY — no external AI.
Multi-tenant: each user has isolated device/analysis/credential data.
"""

import os
import sys
import json
import threading
import time
import uuid
import functools
from datetime import datetime

from flask import (
    Flask, render_template, request, jsonify, send_from_directory, Response,
    session, redirect, url_for,
)

# ── Project imports ────────────────────────────────────────────────────────
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from mikrotik.scanner import discover_mikrotik_devices
from mikrotik.connector import MikroTikConnector, save_device_data
from mikrotik.config_parser import parse_export, extract_config_features
from mikrotik.analyzer import analyze_device, save_analysis, DeviceAnalysis
from mikrotik.knowledge_base import build_rules, infer_setup_intent
from mikrotik.report_generator import (
    generate_network_paragraph, generate_fix_summary, generate_detailed_report,
)
from mikrotik.fix_applier import FixApplier
from ml.trainer import get_pipeline
from ml.harvester import ConfigHarvester
from mikrotik.live_monitor import get_monitor_manager
from mikrotik.chat_engine import (
    process_chat_message, build_commands_from_form,
    describe_device, list_setup_profiles, build_setup_profile,
)
from webapp.auth import (
    init_db, create_user, authenticate, get_user, list_users,
    update_user, delete_user, user_count,
)

# ── Output directories ────────────────────────────────────────────────────
OUTPUT_DIR = os.path.join(PROJECT_ROOT, "output")
for sub in ("scans", "device_data", "analysis", "reports", "fixes", "dl_model"):
    os.makedirs(os.path.join(OUTPUT_DIR, sub), exist_ok=True)

# ── Initialize user database ──────────────────────────────────────────────
init_db()

# ── Flask app ─────────────────────────────────────────────────────────────
app = Flask(
    __name__,
    template_folder=os.path.join(os.path.dirname(__file__), "templates"),
    static_folder=os.path.join(os.path.dirname(__file__), "static"),
)
app.secret_key = os.urandom(24)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["PERMANENT_SESSION_LIFETIME"] = 86400 * 7  # 7 days

# ── In-memory state (multi-tenant) ────────────────────────────────────────
state = {
    "source_ip": None,       # global routing workaround
    "jobs": {},              # job_id -> {user_id, status, result, ...}
    "user_data": {},         # user_id -> {devices, device_data, analyses, credentials, ...}
}
lock = threading.Lock()


def _udata(user_id):
    """Get or create per-user data namespace."""
    uid = str(user_id)
    if uid not in state["user_data"]:
        state["user_data"][uid] = {
            "devices": {},           # ip -> device scan info
            "device_data": {},       # ip -> raw collected data
            "analyses": {},          # ip -> DeviceAnalysis.to_dict()
            "credentials": {},       # ip -> {username, password}
            "scan_running": False,
            "scan_progress": "",
            "last_scan_time": None,
        }
    return state["user_data"][uid]


# ── Authentication decorator ──────────────────────────────────────────────

def login_required(f):
    """Decorator: redirect to /login if not authenticated."""
    @functools.wraps(f)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            if request.is_json or request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required", "redirect": "/login"}), 401
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapped


def admin_required(f):
    """Decorator: require admin role."""
    @functools.wraps(f)
    @login_required
    def wrapped(*args, **kwargs):
        user = get_user(session["user_id"])
        if not user or user.get("role") != "admin":
            return jsonify({"error": "Admin privileges required"}), 403
        return f(*args, **kwargs)
    return wrapped


def current_user():
    """Get current user dict (or None)."""
    uid = session.get("user_id")
    return get_user(uid) if uid else None


def current_uid():
    """Get current user ID as string."""
    return str(session.get("user_id", ""))

# ── Helper: run background job ────────────────────────────────────────────

def _create_job(job_type, user_id=None):
    job_id = str(uuid.uuid4())[:8]
    state["jobs"][job_id] = {
        "id": job_id,
        "type": job_type,
        "user_id": str(user_id) if user_id else None,
        "status": "running",
        "progress": 0,
        "message": "",
        "result": None,
        "started": datetime.now().isoformat(),
    }
    return job_id

def _update_job(job_id, **kw):
    if job_id in state["jobs"]:
        state["jobs"][job_id].update(kw)

# ══════════════════════════════════════════════════════════════════════════
#   AUTH ROUTES
# ══════════════════════════════════════════════════════════════════════════

@app.route("/login")
def login_page():
    if "user_id" in session:
        return redirect("/")
    return render_template("auth.html")


@app.route("/api/auth/needs-setup")
def api_auth_needs_setup():
    """Check if this is a fresh install (no users yet)."""
    return jsonify({"needs_setup": user_count() == 0})


@app.route("/api/auth/register", methods=["POST"])
def api_auth_register():
    """Create a new account."""
    data = request.get_json(force=True)
    try:
        user = create_user(
            username=data.get("username", ""),
            email=data.get("email", ""),
            password=data.get("password", ""),
            full_name=data.get("full_name", ""),
        )
        session.permanent = True
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        return jsonify({"ok": True, "user": user})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    """Authenticate and start session."""
    data = request.get_json(force=True)
    try:
        user = authenticate(
            data.get("username", ""),
            data.get("password", ""),
            client_ip=request.remote_addr,
        )
        session.permanent = True
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        return jsonify({"ok": True, "user": user})
    except ValueError as e:
        return jsonify({"error": str(e)}), 401


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    """Clear session."""
    session.clear()
    return jsonify({"ok": True})


@app.route("/api/auth/me")
def api_auth_me():
    """Get current user info."""
    uid = session.get("user_id")
    if not uid:
        return jsonify({"error": "Not logged in"}), 401
    user = get_user(uid)
    if not user:
        session.clear()
        return jsonify({"error": "User not found"}), 401
    return jsonify({"user": user})


@app.route("/api/auth/change-password", methods=["POST"])
@login_required
def api_auth_change_password():
    """Change own password."""
    data = request.get_json(force=True)
    old_pw = data.get("old_password", "")
    new_pw = data.get("new_password", "")
    if not new_pw or len(new_pw) < 6:
        return jsonify({"error": "New password must be at least 6 characters."}), 400
    try:
        user = get_user(session["user_id"])
        authenticate(user["username"], old_pw)
    except ValueError:
        return jsonify({"error": "Current password is incorrect."}), 400
    update_user(session["user_id"], password=new_pw)
    return jsonify({"ok": True})


# ══════════════════════════════════════════════════════════════════════════
#   ADMIN: User management
# ══════════════════════════════════════════════════════════════════════════

@app.route("/api/admin/users")
@admin_required
def api_admin_users():
    """List all users."""
    return jsonify(list_users())


@app.route("/api/admin/users/<int:uid>", methods=["PATCH"])
@admin_required
def api_admin_update_user(uid):
    """Update a user (role, is_active, etc.)."""
    data = request.get_json(force=True)
    user = update_user(uid, **data)
    if not user:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"ok": True, "user": user})


@app.route("/api/admin/users/<int:uid>", methods=["DELETE"])
@admin_required
def api_admin_delete_user(uid):
    """Delete a user."""
    if uid == session["user_id"]:
        return jsonify({"error": "Cannot delete your own account"}), 400
    delete_user(uid)
    # Also clean up their in-memory data
    state["user_data"].pop(str(uid), None)
    return jsonify({"ok": True})


# ══════════════════════════════════════════════════════════════════════════
#   PAGE ROUTES
# ══════════════════════════════════════════════════════════════════════════

@app.route("/")
@login_required
def index():
    return render_template("dashboard.html")

# ══════════════════════════════════════════════════════════════════════════
#   REST API
# ══════════════════════════════════════════════════════════════════════════

# ── System status ─────────────────────────────────────────────────────────

@app.route("/api/status")
@login_required
def api_status():
    ud = _udata(current_uid())
    pipeline = get_pipeline()
    user = current_user()
    return jsonify({
        "devices_discovered": len(ud["devices"]),
        "devices_analyzed": len(ud["analyses"]),
        "scan_running": ud["scan_running"],
        "source_ip": state["source_ip"],
        "last_scan": ud["last_scan_time"],
        "dl_model_trained": pipeline.model.trained,
        "dl_real_samples": len(pipeline.real_samples),
        "user": {
            "username": user["username"],
            "role": user["role"],
            "full_name": user.get("full_name", ""),
        } if user else None,
    })

# ── Configuration ─────────────────────────────────────────────────────────

@app.route("/api/config", methods=["POST"])
@login_required
def api_config():
    """Set global config like source_ip."""
    data = request.get_json(force=True)
    if "source_ip" in data:
        state["source_ip"] = data["source_ip"] or None
    return jsonify({"ok": True, "source_ip": state["source_ip"]})

# ── Network scan ──────────────────────────────────────────────────────────

@app.route("/api/scan", methods=["POST"])
@login_required
def api_scan():
    """Start a network scan (background)."""
    uid = current_uid()
    ud = _udata(uid)
    if ud["scan_running"]:
        return jsonify({"error": "Scan already running"}), 409

    data = request.get_json(force=True) if request.is_json else {}
    subnet = data.get("subnet")
    target_ip = data.get("ip")

    job_id = _create_job("scan", uid)

    def _do_scan():
        try:
            ud["scan_running"] = True

            if target_ip:
                _update_job(job_id, message=f"Direct target: {target_ip}", progress=50)
                dev = {
                    "ip": target_ip, "mac": "", "is_mikrotik": True,
                    "mikrotik_confidence": 100, "open_ports": {},
                    "identification_methods": ["User-specified"],
                    "routeros_version": "",
                }
                with lock:
                    ud["devices"][target_ip] = dev
                _update_job(job_id, progress=100, status="done",
                            result={"mikrotik": [dev], "total": 1})
            else:
                _update_job(job_id, message="Scanning network...", progress=10)
                mk_devs, all_devs = discover_mikrotik_devices(subnet=subnet)
                with lock:
                    for d in mk_devs:
                        ud["devices"][d["ip"]] = d
                _update_job(job_id, progress=100, status="done",
                            result={"mikrotik": mk_devs, "total": len(all_devs)})

            ud["last_scan_time"] = datetime.now().isoformat()
        except Exception as e:
            _update_job(job_id, status="error", message=str(e))
        finally:
            ud["scan_running"] = False

    threading.Thread(target=_do_scan, daemon=True).start()
    return jsonify({"job_id": job_id})

# ── Connect & collect ─────────────────────────────────────────────────────

@app.route("/api/connect", methods=["POST"])
@login_required
def api_connect():
    """Connect to a device, collect config, analyse, run DL."""
    data = request.get_json(force=True)
    ip = data.get("ip")
    username = data.get("username", "admin")
    password = data.get("password", "")

    if not ip:
        return jsonify({"error": "ip is required"}), 400

    uid = current_uid()
    ud = _udata(uid)
    job_id = _create_job("connect", uid)

    def _do_connect():
        try:
            source_ip = state["source_ip"]
            _update_job(job_id, message=f"Connecting to {ip}...", progress=10)

            connector = MikroTikConnector(ip, username=username, password=password,
                                          source_ip=source_ip)
            if not connector.connect():
                _update_job(job_id, status="error",
                            message=f"SSH connection to {ip} failed. Check credentials.")
                return

            with lock:
                ud["credentials"][ip] = {"username": username, "password": password}

            _update_job(job_id, message="Collecting configuration...", progress=30)
            device_data = connector.collect_all_data()
            connector.disconnect()

            save_device_data(device_data, os.path.join(OUTPUT_DIR, "device_data"))
            with lock:
                ud["device_data"][ip] = device_data

            # ── Analyse ───────────────────────────────────────────────
            _update_job(job_id, message="Running rule-based analysis...", progress=60)
            creds = ud["credentials"].get(ip)
            analysis = analyze_device(device_data, creds)
            save_analysis(analysis, os.path.join(OUTPUT_DIR, "analysis"))

            # ── DL analysis ───────────────────────────────────────────
            _update_job(job_id, message="Running deep-learning analysis...", progress=80)
            pipeline = get_pipeline()
            pipeline.add_real_sample(analysis.features, ip)
            dl_result = pipeline.analyze(analysis.features)

            analysis_dict = analysis.to_dict()
            analysis_dict["dl_result"] = dl_result

            # ── Report ────────────────────────────────────────────────
            paragraph = generate_network_paragraph(
                [analysis],
                mikrotik_devices_info=list(ud["devices"].values()),
                all_network_devices=[],
            )
            analysis_dict["report_paragraph"] = paragraph

            fix_summary = generate_fix_summary([analysis])
            analysis_dict["fix_summary"] = fix_summary

            with lock:
                ud["analyses"][ip] = analysis_dict

            _update_job(job_id, progress=100, status="done",
                        result={"ip": ip, "score": analysis.overall_score,
                                "issues": len(analysis.issues)})
        except Exception as e:
            import traceback
            _update_job(job_id, status="error", message=f"{e}\n{traceback.format_exc()}")

    threading.Thread(target=_do_connect, daemon=True).start()
    return jsonify({"job_id": job_id})

# ── Job status ────────────────────────────────────────────────────────────

@app.route("/api/job/<job_id>")
def api_job(job_id):
    job = state["jobs"].get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify(job)

# ── Devices ───────────────────────────────────────────────────────────────

@app.route("/api/devices")
@login_required
def api_devices():
    ud = _udata(current_uid())
    return jsonify(list(ud["devices"].values()))

@app.route("/api/device/<ip>")
@login_required
def api_device(ip):
    ud = _udata(current_uid())
    dev = ud["devices"].get(ip)
    if not dev:
        return jsonify({"error": "Device not found"}), 404
    analysis = ud["analyses"].get(ip)
    return jsonify({"device": dev, "analysis": analysis})

# ── Analysis ──────────────────────────────────────────────────────────────

@app.route("/api/analyses")
@login_required
def api_analyses():
    ud = _udata(current_uid())
    return jsonify(ud["analyses"])

@app.route("/api/analysis/<ip>")
@login_required
def api_analysis(ip):
    ud = _udata(current_uid())
    a = ud["analyses"].get(ip)
    if not a:
        return jsonify({"error": "No analysis for this device"}), 404
    return jsonify(a)

# ── Fixes ─────────────────────────────────────────────────────────────────

@app.route("/api/fixes/<ip>")
@login_required
def api_fixes(ip):
    """Get fixable issues for a device."""
    ud = _udata(current_uid())
    a = ud["analyses"].get(ip)
    if not a:
        return jsonify({"error": "No analysis"}), 404
    return jsonify(a.get("fix_summary", []))

@app.route("/api/fix/apply", methods=["POST"])
@login_required
def api_fix_apply():
    """Apply selected (or all) fixes to a device."""
    data = request.get_json(force=True)
    ip = data.get("ip")
    rule_ids = data.get("rule_ids")  # optional filter; None = all

    if not ip:
        return jsonify({"error": "ip required"}), 400

    uid = current_uid()
    ud = _udata(uid)
    creds = ud["credentials"].get(ip)
    if not creds:
        return jsonify({"error": "No stored credentials for this device. Connect first."}), 400

    backup_dir = data.get("backup_dir")  # optional custom backup directory

    job_id = _create_job("fix", uid)

    def _do_fix():
        try:
            source_ip = state["source_ip"]
            _update_job(job_id, message="Connecting for fix application...", progress=10)

            connector = MikroTikConnector(
                ip, username=creds["username"], password=creds["password"],
                source_ip=source_ip,
            )
            if not connector.connect():
                _update_job(job_id, status="error", message="Could not reconnect to device.")
                return

            fixes_dir = backup_dir if backup_dir else os.path.join(OUTPUT_DIR, "fixes")
            os.makedirs(fixes_dir, exist_ok=True)
            applier = FixApplier(connector, fixes_dir)

            # Get fix list from stored analysis
            fix_list = ud["analyses"].get(ip, {}).get("fix_summary", [])
            if rule_ids:
                fix_list = [f for f in fix_list if f["rule_id"] in rule_ids]

            if not fix_list:
                _update_job(job_id, status="done", message="No fixes to apply.", result={"applied": 0, "failed": 0, "fixes": []})
                connector.disconnect()
                return

            _update_job(job_id, message=f"Creating backup & applying {len(fix_list)} fixes...", progress=30)
            result = applier.apply_fixes(fix_list, create_backup=True)

            _update_job(job_id, progress=60, message="Verifying...")
            verification = {}
            if result.get("succeeded", 0) > 0:
                verification = applier.verify_fixes()

            # Build detailed per-fix results for the frontend
            fix_details = []
            for r in result.get("results", []):
                fix_details.append({
                    "rule_id": r.get("rule_id", "?"),
                    "title": r.get("title", ""),
                    "success": r.get("success", False),
                    "commands": [
                        {
                            "cmd": c.get("command", ""),
                            "output": c.get("output", ""),
                            "success": c.get("success", False),
                        }
                        for c in r.get("results", [])
                    ],
                })

            # ── Re-analyse after fixes to update the score ────────────
            new_score = None
            old_score = ud["analyses"].get(ip, {}).get("overall_score")
            if result.get("succeeded", 0) > 0:
                try:
                    _update_job(job_id, progress=70, message="Re-collecting configuration after fixes...")
                    time.sleep(1)  # Give RouterOS a moment to settle
                    device_data = connector.collect_all_data()

                    _update_job(job_id, progress=80, message="Re-analysing configuration...")
                    creds_info = ud["credentials"].get(ip)
                    analysis = analyze_device(device_data, creds_info)
                    save_analysis(analysis, os.path.join(OUTPUT_DIR, "analysis"))

                    # DL analysis
                    _update_job(job_id, progress=90, message="Running deep-learning re-analysis...")
                    pipeline = get_pipeline()
                    pipeline.add_real_sample(analysis.features, ip)
                    dl_result = pipeline.analyze(analysis.features)

                    analysis_dict = analysis.to_dict()
                    analysis_dict["dl_result"] = dl_result

                    paragraph = generate_network_paragraph(
                        [analysis],
                        mikrotik_devices_info=list(ud["devices"].values()),
                        all_network_devices=[],
                    )
                    analysis_dict["report_paragraph"] = paragraph
                    analysis_dict["fix_summary"] = generate_fix_summary([analysis])

                    with lock:
                        ud["device_data"][ip] = device_data
                        ud["analyses"][ip] = analysis_dict

                    new_score = analysis.overall_score
                    print(f"[+] Post-fix re-analysis complete: score {old_score} -> {new_score}")
                except Exception as re_err:
                    print(f"[!] Re-analysis after fix failed: {re_err}")

            connector.disconnect()

            _update_job(job_id, progress=100, status="done",
                        result={
                            "applied": result.get("succeeded", 0),
                            "failed": result.get("failed", 0),
                            "backup_name": result.get("backup_name"),
                            "log_file": result.get("log_file"),
                            "backup_dir": fixes_dir,
                            "fixes": fix_details,
                            "old_score": old_score,
                            "new_score": new_score,
                        })
        except Exception as e:
            _update_job(job_id, status="error", message=str(e))

    threading.Thread(target=_do_fix, daemon=True).start()
    return jsonify({"job_id": job_id})

# ── ML / DL ───────────────────────────────────────────────────────────────

@app.route("/api/ml/status")
@login_required
def api_ml_status():
    pipeline = get_pipeline()
    return jsonify(pipeline.get_status())

@app.route("/api/ml/train", methods=["POST"])
@login_required
def api_ml_train():
    """Trigger DL model training."""
    uid = current_uid()
    job_id = _create_job("train", uid)

    def _do_train():
        try:
            pipeline = get_pipeline()
            _update_job(job_id, message="Training deep-learning autoencoder...", progress=20)
            result = pipeline.incremental_train(verbose=False)
            _update_job(job_id, progress=100, status="done", result=result)
        except Exception as e:
            _update_job(job_id, status="error", message=str(e))

    threading.Thread(target=_do_train, daemon=True).start()
    return jsonify({"job_id": job_id})

@app.route("/api/ml/analyze", methods=["POST"])
@login_required
def api_ml_analyze():
    """Run DL analysis on a device's features (already collected)."""
    data = request.get_json(force=True)
    ip = data.get("ip")
    ud = _udata(current_uid())
    a = ud["analyses"].get(ip)
    if not a:
        return jsonify({"error": "No analysis data for device"}), 404

    pipeline = get_pipeline()
    dl_result = pipeline.analyze(a.get("features", {}))
    return jsonify(dl_result)


@app.route("/api/ml/import", methods=["POST"])
@login_required
def api_ml_import():
    """Import a RouterOS /export config text as a training sample."""
    data = request.get_json(force=True)
    config_text = data.get("config_text", "")
    label = data.get("label", "manual_import")

    if not config_text or len(config_text.strip()) < 20:
        return jsonify({"error": "Config text too short or empty"}), 400

    pipeline = get_pipeline()
    result = pipeline.import_config_text(config_text, label=label)
    return jsonify(result)


@app.route("/api/ml/augment", methods=["POST"])
@login_required
def api_ml_augment():
    """Generate augmented training samples from existing real data."""
    data = request.get_json(force=True) if request.data else {}
    multiplier = data.get("multiplier", 5)
    noise = data.get("noise_std", 0.05)

    pipeline = get_pipeline()
    result = pipeline.augment_samples(multiplier=multiplier, noise_std=noise)
    return jsonify(result)


@app.route("/api/ml/harvest", methods=["POST"])
@login_required
def api_ml_harvest():
    """Harvest MikroTik configs from GitHub repos for training data."""
    data = request.get_json(force=True) if request.data else {}
    mode = data.get("mode", "builtin")  # builtin | repos | search | all
    github_token = data.get("github_token")

    uid = current_uid()
    job_id = _create_job("harvest", uid)

    def _do_harvest():
        try:
            pipeline = get_pipeline()
            harvester = ConfigHarvester(pipeline, github_token=github_token)

            def progress(step, total, msg):
                pct = int(step / max(total, 1) * 100)
                _update_job(job_id, progress=pct, message=str(msg))

            if mode == "builtin":
                _update_job(job_id, message="Importing built-in config templates...", progress=10)
                result = harvester.harvest_builtin()
            elif mode == "repos":
                _update_job(job_id, message="Fetching configs from GitHub repos...", progress=10)
                result = harvester.harvest_known_repos(progress_callback=progress)
            elif mode == "search":
                query = data.get("query", "mikrotik routeros extension:rsc")
                _update_job(job_id, message=f"Searching GitHub: {query}", progress=10)
                result = harvester.harvest_search(query=query, progress_callback=progress)
            else:  # all
                _update_job(job_id, message="Running full harvest...", progress=5)
                result = harvester.harvest_all(progress_callback=progress)

            result["total_real_samples"] = len(pipeline.real_samples)
            _update_job(job_id, progress=100, status="done", result=result)
        except Exception as e:
            import traceback
            _update_job(job_id, status="error", message=f"{e}\n{traceback.format_exc()}")

    threading.Thread(target=_do_harvest, daemon=True).start()
    return jsonify({"job_id": job_id})


@app.route("/api/ml/samples")
@login_required
def api_ml_samples():
    """Return summary of all training samples."""
    pipeline = get_pipeline()
    samples = pipeline.real_samples

    summary = {
        "total": len(samples),
        "by_source": {},
        "recent": [],
    }

    for s in samples:
        ip = s.get("ip", "unknown")
        prefix = ip.split(":")[0] if ":" in ip else ip
        summary["by_source"][prefix] = summary["by_source"].get(prefix, 0) + 1

    # Last 20 samples
    for s in samples[-20:]:
        summary["recent"].append({
            "ip": s.get("ip", "?"),
            "timestamp": s.get("timestamp", ""),
            "features_count": sum(1 for v in s.get("features", {}).values() if v),
        })

    return jsonify(summary)

# ── Live Monitor / SSE ────────────────────────────────────────────────────

@app.route("/api/monitor/start", methods=["POST"])
@login_required
def api_monitor_start():
    """Start live monitoring for a device (persistent SSH connection)."""
    data = request.get_json(force=True)
    ip = data.get("ip")
    if not ip:
        return jsonify({"error": "ip required"}), 400

    ud = _udata(current_uid())
    creds = ud["credentials"].get(ip)
    if not creds:
        return jsonify({"error": "No stored credentials. Connect to device first."}), 400

    mgr = get_monitor_manager()
    mon = mgr.start_monitor(
        ip,
        username=creds["username"],
        password=creds["password"],
        source_ip=state["source_ip"],
    )
    if not mon:
        return jsonify({"error": f"Could not connect to {ip}"}), 502

    return jsonify({"ok": True, "ip": ip})


@app.route("/api/monitor/stop", methods=["POST"])
@login_required
def api_monitor_stop():
    """Stop live monitoring for a device."""
    data = request.get_json(force=True)
    ip = data.get("ip")
    mgr = get_monitor_manager()
    mgr.stop_monitor(ip)
    return jsonify({"ok": True})


@app.route("/api/monitor/active")
@login_required
def api_monitor_active():
    """List devices currently being monitored."""
    mgr = get_monitor_manager()
    return jsonify(mgr.list_active())


@app.route("/api/monitor/poll/<ip>")
@login_required
def api_monitor_poll(ip):
    """Single poll — fetch current snapshot (non-streaming)."""
    mgr = get_monitor_manager()
    mon = mgr.get_monitor(ip)
    if not mon:
        return jsonify({"error": "Monitor not active for this device"}), 404
    try:
        data = mon.poll_all()
        return jsonify(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/monitor/stream/<ip>")
@login_required
def api_monitor_stream(ip):
    """SSE stream — pushes live metrics every N seconds."""
    interval = request.args.get("interval", 3, type=int)
    interval = max(1, min(interval, 30))  # clamp 1–30s

    ud = _udata(current_uid())
    mgr = get_monitor_manager()
    mon = mgr.get_monitor(ip)
    if not mon:
        # Auto-start if credentials exist
        creds = ud["credentials"].get(ip)
        if creds:
            mon = mgr.start_monitor(
                ip, username=creds["username"], password=creds["password"],
                source_ip=state["source_ip"],
            )
        if not mon:
            def err_stream():
                yield f"data: {{\"error\": \"No monitor for {ip}\"}}\n\n"
            return Response(err_stream(), mimetype="text/event-stream")

    def generate():
        try:
            while True:
                try:
                    snapshot = mon.poll_all()
                    payload = json.dumps(snapshot)
                    yield f"data: {payload}\n\n"
                except Exception as e:
                    yield f"data: {{\"error\": \"{e}\"}}\n\n"
                    break
                time.sleep(interval)
        except GeneratorExit:
            pass

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


# ── Reports ───────────────────────────────────────────────────────────────

@app.route("/api/report/<ip>")
@login_required
def api_report(ip):
    ud = _udata(current_uid())
    a = ud["analyses"].get(ip)
    if not a:
        return jsonify({"error": "No analysis"}), 404
    return jsonify({
        "paragraph": a.get("report_paragraph", ""),
        "analysis": a,
    })

# ── Chat / Assistant ──────────────────────────────────────────────────────

@app.route("/api/chat", methods=["POST"])
@login_required
def api_chat():
    """Process a natural-language chat message and return an action plan."""
    data = request.get_json(force=True)
    message = data.get("message", "")
    ip = data.get("ip")  # optional: target device

    uid = current_uid()
    ud = _udata(uid)

    # If a device IP is given, include its analysis context
    device_analysis = ud["analyses"].get(ip) if ip else None

    result = process_chat_message(message, device_analysis=device_analysis)
    result["device_ip"] = ip
    return jsonify(result)


@app.route("/api/chat/apply", methods=["POST"])
@login_required
def api_chat_apply():
    """
    Apply commands from the chat plan.

    Accepts:
      ip:        target device IP
      commands:  list of {rule_id, commands: [str]} for auto-fixes
      forms:     list of {rule_id, values: {field: val}} for manual-input fixes
    """
    data = request.get_json(force=True)
    ip = data.get("ip")
    auto_cmds = data.get("commands", [])   # [{rule_id, commands}]
    form_cmds = data.get("forms", [])      # [{rule_id, values}]

    if not ip:
        return jsonify({"error": "ip required"}), 400

    uid = current_uid()
    ud = _udata(uid)
    creds = ud["credentials"].get(ip)
    if not creds:
        return jsonify({"error": "No stored credentials for this device. Connect first."}), 400

    # Build combined fix list
    fix_list = []
    for item in auto_cmds:
        fix_list.append({
            "rule_id": item["rule_id"],
            "title": item.get("title", item["rule_id"]),
            "commands": item["commands"],
        })

    # Resolve manual forms into commands
    form_errors = []
    new_password = None  # track if SEC-001 password change is included
    for item in form_cmds:
        rid = item["rule_id"]
        values = item.get("values", {})
        try:
            cmds = build_commands_from_form(rid, values)
            fix_list.append({
                "rule_id": rid,
                "title": item.get("title", rid),
                "commands": cmds,
            })
            # If this is a password change, remember the new password
            if rid == "SEC-001" and values.get("password"):
                new_password = values["password"]
        except ValueError as e:
            form_errors.append({"rule_id": rid, "error": str(e)})

    if form_errors and not fix_list:
        return jsonify({"error": "Validation failed", "form_errors": form_errors}), 400

    if not fix_list:
        return jsonify({"error": "No commands to apply"}), 400

    job_id = _create_job("chat_fix", uid)

    def _do_chat_fix():
        try:
            _update_job(job_id, message="Connecting to device...", progress=10)

            connector = MikroTikConnector(
                ip, username=creds["username"], password=creds["password"],
                source_ip=state["source_ip"],
            )
            if not connector.connect():
                _update_job(job_id, status="error", message="Could not connect to device.")
                return

            fixes_dir = os.path.join(OUTPUT_DIR, "fixes")
            os.makedirs(fixes_dir, exist_ok=True)
            applier = FixApplier(connector, fixes_dir)

            _update_job(job_id, message=f"Creating backup & applying {len(fix_list)} fixes...", progress=25)
            result = applier.apply_fixes(fix_list, create_backup=True)

            _update_job(job_id, progress=60, message="Verifying...")
            verification = {}
            if result.get("succeeded", 0) > 0:
                verification = applier.verify_fixes()

            fix_details = []
            for r in result.get("results", []):
                fix_details.append({
                    "rule_id": r.get("rule_id", "?"),
                    "title": r.get("title", ""),
                    "success": r.get("success", False),
                    "commands": [
                        {
                            "cmd": c.get("command", ""),
                            "output": c.get("output", ""),
                            "success": c.get("success", False),
                        }
                        for c in r.get("results", [])
                    ],
                })

            # Re-analyse after fixes
            new_score = None
            old_score = ud["analyses"].get(ip, {}).get("overall_score")
            if result.get("succeeded", 0) > 0:
                try:
                    _update_job(job_id, progress=70, message="Re-collecting config...")
                    time.sleep(1)
                    device_data = connector.collect_all_data()

                    _update_job(job_id, progress=80, message="Re-analysing...")
                    creds_info = ud["credentials"].get(ip)
                    analysis = analyze_device(device_data, creds_info)
                    save_analysis(analysis, os.path.join(OUTPUT_DIR, "analysis"))

                    _update_job(job_id, progress=90, message="DL re-analysis...")
                    pipeline = get_pipeline()
                    pipeline.add_real_sample(analysis.features, ip)
                    dl_result = pipeline.analyze(analysis.features)

                    analysis_dict = analysis.to_dict()
                    analysis_dict["dl_result"] = dl_result
                    paragraph = generate_network_paragraph(
                        [analysis],
                        mikrotik_devices_info=list(ud["devices"].values()),
                        all_network_devices=[],
                    )
                    analysis_dict["report_paragraph"] = paragraph
                    analysis_dict["fix_summary"] = generate_fix_summary([analysis])

                    with lock:
                        ud["device_data"][ip] = device_data
                        ud["analyses"][ip] = analysis_dict

                    new_score = analysis.overall_score
                except Exception as re_err:
                    print(f"[!] Chat fix re-analysis failed: {re_err}")

            connector.disconnect()

            # Update stored credentials if password was changed
            if new_password and result.get("succeeded", 0) > 0:
                # Check if SEC-001 was among the successful fixes
                sec001_ok = any(
                    r.get("rule_id") == "SEC-001" and r.get("success")
                    for r in result.get("results", [])
                )
                if sec001_ok:
                    with lock:
                        ud["credentials"][ip]["password"] = new_password
                    print(f"[+] Updated stored password for {ip}")

            _update_job(job_id, progress=100, status="done",
                        result={
                            "applied": result.get("succeeded", 0),
                            "failed": result.get("failed", 0),
                            "backup_name": result.get("backup_name"),
                            "fixes": fix_details,
                            "form_errors": form_errors,
                            "old_score": old_score,
                            "new_score": new_score,
                        })
        except Exception as e:
            _update_job(job_id, status="error", message=str(e))

    threading.Thread(target=_do_chat_fix, daemon=True).start()
    return jsonify({"job_id": job_id})


@app.route("/api/chat/describe", methods=["POST"])
@login_required
def api_chat_describe():
    """Return a full description of what a device is configured to do."""
    data = request.get_json(force=True)
    ip = data.get("ip")

    uid = current_uid()
    ud = _udata(uid)
    device_analysis = ud["analyses"].get(ip) if ip else None

    result = describe_device(device_analysis)
    result["device_ip"] = ip
    return jsonify(result)


@app.route("/api/chat/profiles")
@login_required
def api_chat_profiles():
    """List available device setup profiles."""
    return jsonify(list_setup_profiles())


@app.route("/api/chat/setup", methods=["POST"])
@login_required
def api_chat_setup():
    """Preview or apply a setup profile.

    Body: { profile: "home_router", params: {...}, preview: true/false }
    If preview=true, returns the command list without applying.
    """
    data = request.get_json(force=True)
    profile_name = data.get("profile")
    params = data.get("params", {})
    preview = data.get("preview", True)

    if not profile_name:
        return jsonify({"error": "profile is required"}), 400

    try:
        result = build_setup_profile(profile_name, params)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    return jsonify(result)


# ── Export saved files ────────────────────────────────────────────────────

@app.route("/api/files/<subdir>")
@login_required
def api_files(subdir):
    target = os.path.join(OUTPUT_DIR, subdir)
    if not os.path.isdir(target):
        return jsonify({"error": "Directory not found"}), 404
    files = sorted(os.listdir(target), reverse=True)
    return jsonify(files)

@app.route("/api/files/<subdir>/<filename>")
@login_required
def api_file_content(subdir, filename):
    target = os.path.join(OUTPUT_DIR, subdir)
    return send_from_directory(target, filename)


# ══════════════════════════════════════════════════════════════════════════
#   Entry point (for direct run)
# ══════════════════════════════════════════════════════════════════════════

def create_app(source_ip=None):
    """Factory function. Set source_ip for routing workaround."""
    state["source_ip"] = source_ip
    return app


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
