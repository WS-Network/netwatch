"""Quick test script for chat engine endpoints.

Usage:
    python test_chat.py <device_ip> <device_user> <device_pass>
    python test_chat.py 192.168.88.2 admin qwerty123456
"""
import requests, json, time, sys, argparse

parser = argparse.ArgumentParser(description="Test chat engine against a MikroTik device")
parser.add_argument("device_ip", help="IP address of the MikroTik device")
parser.add_argument("device_user", help="SSH username for the device")
parser.add_argument("device_pass", help="SSH password for the device")
parser.add_argument("--base", default="http://127.0.0.1:5000", help="Base URL of the web app")
parser.add_argument("--web-user", default="chattest", help="Web app username")
parser.add_argument("--web-pass", default="ChatTest1!", help="Web app password")
args = parser.parse_args()

BASE = args.base
DEVICE_IP = args.device_ip
s = requests.Session()

# Login
r = s.post(f"{BASE}/api/auth/login", json={"username": args.web_user, "password": args.web_pass})
if r.status_code != 200:
    print("Login failed:", r.text)
    sys.exit(1)
print("Logged in OK")

# Connect to device
r = s.post(f"{BASE}/api/connect", json={"ip": DEVICE_IP, "username": args.device_user, "password": args.device_pass})
print("Connect:", r.status_code, r.text[:200])
job_id = r.json().get("job_id", "")

# Poll job
for i in range(30):
    time.sleep(2)
    r = s.get(f"{BASE}/api/job/{job_id}")
    j = r.json()
    status = j.get("status", "")
    msg = j.get("message", "")[:80]
    pct = j.get("progress", 0)
    print(f"  [{i}] {status} - {msg} ({pct}%)")
    if status in ("done", "error"):
        if j.get("result"):
            print("Result:", json.dumps(j["result"], indent=2))
        else:
            print("Error:", msg)
        break

print()

# Test describe device with analysis data
r = s.post(f"{BASE}/api/chat", json={"message": "describe my device", "ip": DEVICE_IP})
d = r.json()
print("=== Describe Device ===")
print("Type:", d.get("type"))
print("Message:", d.get("message", "")[:1000])
print()

# Test setup as home router
r = s.post(f"{BASE}/api/chat", json={"message": "set up as home router", "ip": DEVICE_IP})
d = r.json()
print("=== Setup Home Router ===")
print("Type:", d.get("type"))
print("Message:", d.get("message", "")[:300])
if d.get("actions"):
    a = d["actions"][0]
    if a.get("form"):
        print("Fields:", [f["name"] for f in a["form"]["fields"]])
print()

# Test configure DHCP
r = s.post(f"{BASE}/api/chat", json={"message": "setup dhcp server", "ip": DEVICE_IP})
d = r.json()
print("=== DHCP Server ===")
print("Type:", d.get("type"))
if d.get("actions") and d["actions"][0].get("form"):
    print("Fields:", [f["name"] for f in d["actions"][0]["form"]["fields"]])
print()

# Test show firewall
r = s.post(f"{BASE}/api/chat", json={"message": "show firewall rules", "ip": DEVICE_IP})
d = r.json()
print("=== Show Firewall ===")
print("Type:", d.get("type"))
if d.get("actions"):
    print("Commands:", d["actions"][0].get("commands", []))
print()

# Test ping
r = s.post(f"{BASE}/api/chat", json={"message": "ping 8.8.8.8", "ip": DEVICE_IP})
d = r.json()
print("=== Ping ===")
print("Type:", d.get("type"))
print("Message:", d.get("message", "")[:200])

print("\n=== ALL TESTS DONE ===")
