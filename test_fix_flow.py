"""End-to-end test: register, login, scan, connect, analyze, apply fixes, verify score + fix updates."""
import urllib.request
import json
import time

base = 'http://127.0.0.1:5000'
cookie = None

def do_req(path, data=None):
    global cookie
    if data:
        req = urllib.request.Request(base + path, json.dumps(data).encode(), {'Content-Type': 'application/json'})
    else:
        req = urllib.request.Request(base + path)
    if cookie:
        req.add_header('Cookie', cookie)
    try:
        resp = urllib.request.urlopen(req)
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            return json.loads(body)
        except:
            return {"error": body, "status": e.code}
    sc = resp.headers.get('Set-Cookie')
    if sc:
        cookie = sc.split(';')[0]
    return json.loads(resp.read())

def poll(job_id, max_wait=120):
    for _ in range(max_wait):
        j = do_req('/api/job/' + job_id)
        if j['status'] in ('done', 'error'):
            return j
        msg = j.get('message', '')
        pct = j.get('progress', 0)
        print(f"  [{pct}%] {msg}")
        time.sleep(2)
    return j

# Step 1: Register
import random
uname = f'testfix_{random.randint(1000,9999)}'

print('=== Register ===')
r = do_req('/api/auth/register', {'username': uname, 'password': 'TestFix123!', 'email': f'{uname}@test.com'})
print('Register:', r)

# Step 2: Login
print('=== Login ===')
r = do_req('/api/auth/login', {'username': uname, 'password': 'TestFix123!'})
print('Login:', r)

# Step 3: Add device - the MikroTik is at 192.168.88.2
print('=== Scan for devices ===')
device_ip = '192.168.88.2'
r = do_req('/api/scan', {'ip': device_ip})
j = poll(r['job_id'])
print('Scan:', j['status'])
print(f'Using device IP: {device_ip}')

# Step 4: Connect + Analyze
print('=== Connect & Analyze ===')
r = do_req('/api/connect', {'ip': device_ip, 'username': 'admin', 'password': 'Admin'})
j = poll(r['job_id'], 120)
print('Connect:', j['status'], j.get('result', ''))

# Step 5: Get initial analysis
print('\n=== Initial Analysis ===')
a = do_req('/api/analysis/' + device_ip)
initial_score = a.get('overall_score')
initial_issues = a.get('total_issues')
initial_fixes = a.get('fix_summary', [])
print(f'Score: {initial_score}')
print(f'Total issues: {initial_issues}')
print(f'Fixable issues: {len(initial_fixes)}')
for f in initial_fixes:
    cmds = f.get('commands', [])
    print(f'  - {f["rule_id"]}: {f["title"]} ({len(cmds)} cmds)')

# Step 6: Apply ALL fixes
print('\n=== Applying ALL Fixes ===')
r = do_req('/api/fix/apply', {'ip': device_ip})
j = poll(r['job_id'], 180)
print('Fix status:', j['status'])
result = j.get('result', {})
print(f'Applied: {result.get("applied", 0)} succeeded, {result.get("failed", 0)} failed')
print(f'Old score: {result.get("old_score")}')
print(f'New score: {result.get("new_score")}')
if result.get('fixes'):
    for f in result['fixes']:
        status = 'OK' if f['success'] else 'FAIL'
        print(f'  [{status}] {f["rule_id"]}: {f["title"]}')

# Step 7: Get post-fix analysis
print('\n=== Post-Fix Analysis ===')
a2 = do_req('/api/analysis/' + device_ip)
new_score = a2.get('overall_score')
new_issues = a2.get('total_issues')
new_fixes = a2.get('fix_summary', [])
print(f'Score: {new_score} (was {initial_score})')
print(f'Total issues: {new_issues} (was {initial_issues})')
print(f'Remaining fixable issues: {len(new_fixes)} (was {len(initial_fixes)})')
if new_fixes:
    for f in new_fixes:
        print(f'  - {f["rule_id"]}: {f["title"]}')
else:
    print('  (none — all fixed!)')

# Step 8: Check all analyses endpoint
print('\n=== Analyses endpoint (all pages use this) ===')
all_a = do_req('/api/analyses')
for ip, data in all_a.items():
    print(f'  {ip}: score={data.get("overall_score")}, issues={data.get("total_issues")}, fixes={len(data.get("fix_summary", []))}')

print(f'\n{"="*60}')
print(f'RESULT: Score {initial_score} -> {new_score}')
print(f'RESULT: Issues {initial_issues} -> {new_issues}')
print(f'RESULT: Fixes {len(initial_fixes)} -> {len(new_fixes)}')
score_changed = new_score != initial_score
fixes_reduced = len(new_fixes) < len(initial_fixes)
print(f'Score changed: {score_changed}')
print(f'Fixes reduced: {fixes_reduced}')
print(f'{"="*60}')
