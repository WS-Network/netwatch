/*
 * NetWatch Dashboard — Frontend Logic
 * ====================================
 * Pure vanilla JS — no React/Vue/Angular dependency.
 * Communicates with the Flask API via fetch().
 * Multi-tenant: user-scoped data via session cookies.
 */

// ── helpers ──────────────────────────────────────────────────────────────

const API = '';  // same origin
let currentUser = null;  // populated by initAuth()

function $(sel)  { return document.querySelector(sel); }
function $$(sel) { return document.querySelectorAll(sel); }

async function api(path, opts = {}) {
  const url = API + path;
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  // Handle auth redirect
  if (res.status === 401) {
    const data = await res.json().catch(() => ({}));
    if (data.redirect || data.error === 'Authentication required') {
      window.location.href = '/login';
      throw new Error('Session expired');
    }
  }
  return res.json();
}

function toast(msg, type = 'info') {
  const el = $('#toast');
  el.className = `toast align-items-center text-bg-${type} border-0`;
  $('#toast-body').textContent = msg;
  bootstrap.Toast.getOrCreateInstance(el).show();
}

function scoreClass(s) {
  if (s >= 70) return 'score-good';
  if (s >= 40) return 'score-warn';
  return 'score-bad';
}

function sevChip(sev) {
  return `<span class="sev-${sev}">${sev.toUpperCase()}</span>`;
}

function escHtml(str) {
  const d = document.createElement('div');
  d.textContent = str || '';
  return d.innerHTML;
}

// ── Section navigation ───────────────────────────────────────────────────

$$('#sidebar .nav-link[data-section]').forEach(link => {
  link.addEventListener('click', e => {
    e.preventDefault();
    const target = link.dataset.section;
    $$('.app-section').forEach(s => s.classList.add('d-none'));
    $(`#sec-${target}`).classList.remove('d-none');
    $$('#sidebar .nav-link').forEach(l => l.classList.remove('active'));
    link.classList.add('active');

    // Refresh section data
    if (target === 'dashboard') refreshDashboard();
    if (target === 'scan')      refreshScanTable();
    if (target === 'devices')   refreshDevicesList();
    if (target === 'analysis')  refreshAnalysis();
    if (target === 'fixes')     refreshFixes();
    if (target === 'ml')        refreshML();
    if (target === 'monitor')   refreshMonitorSection();
    if (target === 'chat')      refreshChatSection();
    if (target === 'admin')     refreshAdminPanel();
  });
});

// ── Job polling ──────────────────────────────────────────────────────────

let activeOverlay = null;

function showJobOverlay(title) {
  if (activeOverlay) activeOverlay.remove();
  const div = document.createElement('div');
  div.className = 'job-overlay fade-in';
  div.innerHTML = `
    <div class="job-card">
      <div class="spinner-border text-primary mb-3"></div>
      <h5 id="job-title">${title}</h5>
      <p class="text-muted mb-2" id="job-msg">Starting...</p>
      <div class="progress" style="height:5px">
        <div id="job-bar" class="progress-bar" style="width:0"></div>
      </div>
    </div>`;
  document.body.appendChild(div);
  activeOverlay = div;
}

function hideJobOverlay() {
  if (activeOverlay) { activeOverlay.remove(); activeOverlay = null; }
}

async function pollJob(jobId, onDone) {
  const poll = async () => {
    const job = await api(`/api/job/${jobId}`);
    if ($('#job-msg'))  $('#job-msg').textContent = job.message || '';
    if ($('#job-bar'))  $('#job-bar').style.width = (job.progress || 0) + '%';

    if (job.status === 'done') {
      hideJobOverlay();
      if (onDone) onDone(job.result);
      return;
    }
    if (job.status === 'error') {
      hideJobOverlay();
      toast('Error: ' + (job.message || 'Unknown error'), 'danger');
      return;
    }
    setTimeout(poll, 800);
  };
  poll();
}

// ── Dashboard ────────────────────────────────────────────────────────────

async function refreshDashboard() {
  try {
    const [status, analyses] = await Promise.all([
      api('/api/status'),
      api('/api/analyses'),
    ]);

    $('#kpi-devices').textContent  = status.devices_discovered;
    $('#kpi-analyzed').textContent = status.devices_analyzed;
    $('#kpi-dl').textContent = status.dl_model_trained ? 'Trained ✓' : 'Not Trained';
    $('#kpi-dl').className = status.dl_model_trained ? 'mb-0 text-success' : 'mb-0 text-warning';

    let totalIssues = 0;
    const rows = [];
    for (const [ip, a] of Object.entries(analyses)) {
      totalIssues += a.total_issues || 0;
      const score = a.overall_score ?? 0;
      rows.push(`
        <tr class="clickable-row" data-ip="${ip}">
          <td><code>${ip}</code></td>
          <td>${a.device_name || '—'}</td>
          <td>${a.routeros_version || '—'}</td>
          <td><span class="score-badge ${scoreClass(score)}">${score}</span></td>
          <td>
            ${a.critical_count ? `<span class="sev-critical me-1">${a.critical_count} crit</span>` : ''}
            ${a.high_count ? `<span class="sev-high me-1">${a.high_count} high</span>` : ''}
            ${a.medium_count ? `<span class="sev-medium me-1">${a.medium_count} med</span>` : ''}
            ${!a.critical_count && !a.high_count && !a.medium_count ? '<span class="text-success">Clean</span>' : ''}
          </td>
          <td>${a.setup_intent || '—'}</td>
          <td><button class="btn btn-sm btn-outline-primary btn-view-detail" data-ip="${ip}">Details</button></td>
        </tr>
      `);
    }
    $('#kpi-issues').textContent = totalIssues;

    if (rows.length) {
      $('#dash-table-body').innerHTML = rows.join('');
      attachDetailButtons();
    }

    // sidebar stats
    $('#sidebar-stats').textContent = `${status.devices_discovered} devices · ${status.devices_analyzed} analyzed`;

    // source ip
    if (status.source_ip) {
      $('#source-ip').value = status.source_ip;
      $('#source-ip-status').textContent = 'Active: ' + status.source_ip;
    }
  } catch (e) {
    console.error('Dashboard refresh error', e);
  }
}

// ── Quick scan ───────────────────────────────────────────────────────────

$('#btn-quick-scan').addEventListener('click', async () => {
  const ip   = $('#quick-ip').value.trim();
  const user = $('#quick-user').value.trim() || 'admin';
  const pass = $('#quick-pass').value;
  if (!ip) { toast('Enter an IP address', 'warning'); return; }

  showJobOverlay(`Scanning ${ip}...`);

  // Step 1: add device
  const scanRes = await api('/api/scan', {
    method: 'POST',
    body: JSON.stringify({ ip }),
  });
  await pollJobPromise(scanRes.job_id);

  // Step 2: connect + analyze
  showJobOverlay(`Connecting to ${ip}...`);
  const connRes = await api('/api/connect', {
    method: 'POST',
    body: JSON.stringify({ ip, username: user, password: pass }),
  });

  pollJob(connRes.job_id, (result) => {
    toast(`Analysis complete for ${ip} — Score: ${result?.score ?? '?'}/100`, 'success');
    refreshDashboard();
  });
});

function pollJobPromise(jobId) {
  return new Promise((resolve) => {
    const check = async () => {
      const job = await api(`/api/job/${jobId}`);
      if ($('#job-msg')) $('#job-msg').textContent = job.message || '';
      if ($('#job-bar')) $('#job-bar').style.width = (job.progress || 0) + '%';
      if (job.status === 'done' || job.status === 'error') {
        resolve(job);
        return;
      }
      setTimeout(check, 600);
    };
    check();
  });
}

// ── Source IP ─────────────────────────────────────────────────────────────

$('#btn-set-source').addEventListener('click', async () => {
  const val = $('#source-ip').value.trim();
  await api('/api/config', { method: 'POST', body: JSON.stringify({ source_ip: val }) });
  $('#source-ip-status').textContent = val ? 'Active: ' + val : 'Cleared';
  toast(val ? 'Source IP set to ' + val : 'Source IP cleared', 'success');
});

// ── Scan section ─────────────────────────────────────────────────────────

$('#btn-scan-subnet').addEventListener('click', async () => {
  const subnet = $('#scan-subnet').value.trim();
  if (!subnet) { toast('Enter a subnet', 'warning'); return; }

  $('#scan-progress-box').classList.remove('d-none');
  const res = await api('/api/scan', {
    method: 'POST',
    body: JSON.stringify({ subnet }),
  });

  pollJob(res.job_id, () => {
    $('#scan-progress-box').classList.add('d-none');
    toast('Scan complete', 'success');
    refreshScanTable();
  });
});

$('#btn-scan-ip').addEventListener('click', async () => {
  const ip = $('#scan-ip').value.trim();
  if (!ip) { toast('Enter an IP', 'warning'); return; }

  const res = await api('/api/scan', {
    method: 'POST',
    body: JSON.stringify({ ip }),
  });

  pollJob(res.job_id, () => {
    toast(`${ip} added`, 'success');
    refreshScanTable();
  });
});

async function refreshScanTable() {
  const devices = await api('/api/devices');
  if (!devices.length) return;
  const rows = devices.map(d => `
    <tr>
      <td><code>${d.ip}</code></td>
      <td>${d.mac || '—'}</td>
      <td>${d.mikrotik_confidence || 0}%</td>
      <td>${Object.keys(d.open_ports || {}).join(', ') || '—'}</td>
      <td>${(d.identification_methods || []).join(', ')}</td>
      <td>
        <button class="btn btn-sm btn-primary btn-connect-device" data-ip="${d.ip}">
          <i class="bi bi-link-45deg me-1"></i>Connect
        </button>
      </td>
    </tr>
  `).join('');
  $('#scan-table-body').innerHTML = rows;

  // Attach connect buttons
  $$('.btn-connect-device').forEach(btn => {
    btn.addEventListener('click', () => {
      const ip = btn.dataset.ip;
      $('#modal-ip').value = ip;
      $('#modal-ip-display').textContent = ip;
      bootstrap.Modal.getOrCreateInstance($('#connectModal')).show();
    });
  });
}

// ── Connect modal ────────────────────────────────────────────────────────

$('#btn-modal-connect').addEventListener('click', async () => {
  const ip   = $('#modal-ip').value;
  const user = $('#modal-user').value.trim() || 'admin';
  const pass = $('#modal-pass').value;

  bootstrap.Modal.getInstance($('#connectModal')).hide();
  showJobOverlay(`Connecting to ${ip}...`);

  const res = await api('/api/connect', {
    method: 'POST',
    body: JSON.stringify({ ip, username: user, password: pass }),
  });

  pollJob(res.job_id, (result) => {
    toast(`Analysis complete for ${ip} — Score: ${result?.score ?? '?'}/100`, 'success');
    refreshDashboard();
    refreshScanTable();
  });
});

// ── Devices section ──────────────────────────────────────────────────────

async function refreshDevicesList() {
  const devices  = await api('/api/devices');
  const analyses = await api('/api/analyses');

  if (!devices.length) {
    $('#devices-list').innerHTML = '<p class="text-muted">No devices discovered. Run a scan first.</p>';
    return;
  }

  let html = '<div class="row g-3">';
  for (const d of devices) {
    const a = analyses[d.ip];
    const score = a ? a.overall_score : null;
    html += `
      <div class="col-md-6 col-lg-4">
        <div class="card h-100">
          <div class="card-body">
            <div class="d-flex justify-content-between align-items-start">
              <div>
                <h5 class="mb-1">${a?.device_name || d.ip}</h5>
                <code class="text-muted">${d.ip}</code>
              </div>
              ${score !== null ? `<span class="score-badge ${scoreClass(score)}">${score}</span>` : ''}
            </div>
            <hr>
            <p class="small mb-1"><strong>RouterOS:</strong> ${a?.routeros_version || '—'}</p>
            <p class="small mb-1"><strong>Intent:</strong> ${a?.setup_intent || '—'}</p>
            <p class="small mb-2"><strong>Issues:</strong> ${a ? a.total_issues : 'Not scanned'}</p>
            ${a
              ? `<button class="btn btn-sm btn-outline-primary btn-view-detail" data-ip="${d.ip}">View Details</button>`
              : `<button class="btn btn-sm btn-primary btn-connect-device" data-ip="${d.ip}">Connect & Analyze</button>`
            }
          </div>
        </div>
      </div>`;
  }
  html += '</div>';
  $('#devices-list').innerHTML = html;

  attachDetailButtons();
  $$('.btn-connect-device').forEach(btn => {
    btn.addEventListener('click', () => {
      const ip = btn.dataset.ip;
      $('#modal-ip').value = ip;
      $('#modal-ip-display').textContent = ip;
      bootstrap.Modal.getOrCreateInstance($('#connectModal')).show();
    });
  });
}

// ── Analysis section ─────────────────────────────────────────────────────

async function refreshAnalysis() {
  const analyses = await api('/api/analyses');
  const ips = Object.keys(analyses);

  if (!ips.length) {
    $('#analysis-content').innerHTML = '<p class="text-muted">No analyses yet. Connect to a device first.</p>';
    return;
  }

  let html = '';
  for (const ip of ips) {
    const a = analyses[ip];
    html += renderAnalysisCard(ip, a);
  }
  $('#analysis-content').innerHTML = html;
  attachDetailButtons();
}

function renderAnalysisCard(ip, a) {
  const score = a.overall_score ?? 0;
  const dlResult = a.dl_result || {};

  let issuesHtml = '';
  const findings = (a.findings || []).filter(f => f.is_issue);
  for (const f of findings) {
    issuesHtml += `
      <div class="issue-card issue-${f.severity}">
        <div class="d-flex justify-content-between">
          <strong>${f.title}</strong>
          ${sevChip(f.severity)}
        </div>
        <p class="small text-muted mb-1 mt-1">${f.details}</p>
        ${f.fix_commands?.length ? `<div class="fix-cmd">${f.fix_commands.join('\n')}</div>` : ''}
      </div>`;
  }

  let dlHtml = '';
  if (dlResult.reconstruction_error !== undefined) {
    const ratio = dlResult.anomaly_ratio || 0;
    const barWidth = Math.min(ratio * 50, 100);
    const barColor = dlResult.is_anomaly ? 'var(--nw-danger)' : 'var(--nw-success)';
    dlHtml = `
      <div class="mt-3 p-3" style="background:var(--nw-bg);border-radius:8px">
        <h6><i class="bi bi-cpu me-1"></i>Deep Learning Analysis</h6>
        <div class="row small mb-2">
          <div class="col-4">Reconstruction Error: <strong>${dlResult.reconstruction_error.toFixed(6)}</strong></div>
          <div class="col-4">Threshold: <strong>${dlResult.threshold.toFixed(6)}</strong></div>
          <div class="col-4">Status: <strong class="${dlResult.is_anomaly ? 'text-danger' : 'text-success'}">${dlResult.is_anomaly ? 'ANOMALY' : 'NORMAL'}</strong></div>
        </div>
        <div class="progress mb-2" style="height:8px">
          <div class="progress-bar" style="width:${barWidth}%;background:${barColor}"></div>
        </div>
        ${dlResult.top_feature_anomalies?.length ? `
          <p class="small text-muted mb-1">Top feature deviations:</p>
          ${dlResult.top_feature_anomalies.map(f => `
            <div class="d-flex align-items-center mb-1">
              <span class="small me-2" style="min-width:180px">${f.human_name}</span>
              <div class="feature-bar ${f.error > 0.2 ? 'high-error' : ''}" style="width:${Math.min(f.error * 500, 100)}%"></div>
              <span class="small ms-2">${f.error.toFixed(4)}</span>
            </div>
          `).join('')}
        ` : ''}
      </div>`;
  }

  return `
    <div class="card mb-4 fade-in">
      <div class="card-header d-flex justify-content-between align-items-center">
        <span><i class="bi bi-router me-2"></i>${a.device_name || ip} — <code>${ip}</code></span>
        <span class="score-badge ${scoreClass(score)}">${score}</span>
      </div>
      <div class="card-body">
        <div class="row mb-3">
          <div class="col-md-4">
            <p class="small mb-1"><strong>RouterOS:</strong> ${a.routeros_version || '—'}</p>
            <p class="small mb-1"><strong>Setup Intent:</strong> ${a.setup_intent || '—'} (${a.setup_intent_confidence || 0}%)</p>
            <p class="small mb-0"><strong>Issues:</strong> ${a.total_issues} total
              (${a.critical_count} critical, ${a.high_count} high, ${a.medium_count} medium)
            </p>
          </div>
          <div class="col-md-8">
            <canvas class="issue-pie-chart" data-crit="${a.critical_count}" data-high="${a.high_count}" data-med="${a.medium_count}" data-low="${a.low_count}" height="120"></canvas>
          </div>
        </div>
        ${issuesHtml}
        ${dlHtml}
      </div>
    </div>`;
}

// ── Fixes section ────────────────────────────────────────────────────────

async function refreshFixes() {
  const analyses = await api('/api/analyses');
  const ips = Object.keys(analyses);

  if (!ips.length) {
    $('#fixes-content').innerHTML = '<p class="text-muted">No analyses available.</p>';
    return;
  }

  let html = '';
  let totalFixes = 0;
  for (const ip of ips) {
    const a = analyses[ip];
    const fixes = a.fix_summary || [];
    const score = a.overall_score ?? 0;

    if (!fixes.length) {
      // Device has been analyzed but has no remaining fixes — show as resolved
      html += `
        <div class="card mb-4" style="border-left:3px solid var(--nw-success);">
          <div class="card-header d-flex justify-content-between align-items-center">
            <span><i class="bi bi-check-circle-fill text-success me-2"></i>${a.device_name || ip} — <code>${ip}</code></span>
            <span class="score-badge ${scoreClass(score)}">${score}</span>
          </div>
          <div class="card-body">
            <p class="mb-0 text-success"><i class="bi bi-shield-check me-1"></i>All auto-fixable issues have been resolved. ${a.total_issues ? `<span class="text-muted">(${a.total_issues} remaining issue${a.total_issues > 1 ? 's' : ''} require manual action)</span>` : ''}</p>
          </div>
        </div>`;
      continue;
    }

    totalFixes += fixes.length;
    html += `
      <div class="card mb-4">
        <div class="card-header d-flex justify-content-between align-items-center">
          <span><i class="bi bi-wrench me-2"></i>${a.device_name || ip} — <code>${ip}</code>
            <span class="score-badge ${scoreClass(score)} ms-2">${score}</span>
          </span>
          <button class="btn btn-sm btn-danger btn-apply-all-fixes" data-ip="${ip}">
            <i class="bi bi-play-fill me-1"></i>Apply All Fixes (${fixes.length})
          </button>
        </div>
        <div class="card-body p-0">
          <table class="table mb-0">
            <thead><tr><th>Severity</th><th>Rule</th><th>Description</th><th>Commands</th><th>Action</th></tr></thead>
            <tbody>
              ${fixes.map(f => `
                <tr>
                  <td>${sevChip(f.severity)}</td>
                  <td><code>${f.rule_id}</code></td>
                  <td>${f.title}</td>
                  <td><div class="fix-cmd">${f.commands.join('\n')}</div></td>
                  <td>
                    <button class="btn btn-sm btn-outline-warning btn-apply-fix" data-ip="${ip}" data-rule="${f.rule_id}">
                      Apply
                    </button>
                  </td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>`;
  }

  if (!html) html = '<p class="text-muted">No fixable issues found. All good!</p>';
  else if (totalFixes === 0) html += ''; // Resolved cards already shown above
  $('#fixes-content').innerHTML = html;

  // Save backup dir button
  const btnSave = $('#btn-save-backup-dir');
  if (btnSave) {
    btnSave.onclick = () => {
      toast('Backup directory saved for next fix operation.', 'success');
    };
  }

  // Helper to get backup dir
  function getBackupDir() {
    const v = $('#fix-backup-dir')?.value?.trim();
    return v || undefined;
  }

  // Helper to render fix result panel
  function showFixResult(result) {
    const panel = $('#fix-result-panel');
    if (!panel) return;
    panel.classList.remove('d-none');

    const applied = result.applied || 0;
    const failed = result.failed || 0;
    const total = applied + failed;
    const allOk = failed === 0 && applied > 0;
    const allFailed = applied === 0 && failed > 0;

    let statusIcon, statusText, statusClass;
    if (allOk)       { statusIcon = 'bi-check-circle-fill'; statusText = 'All Fixes Applied Successfully'; statusClass = 'success'; }
    else if (allFailed) { statusIcon = 'bi-x-circle-fill'; statusText = 'All Fixes Failed'; statusClass = 'failed'; }
    else             { statusIcon = 'bi-exclamation-circle-fill'; statusText = `${applied} Succeeded, ${failed} Failed`; statusClass = 'partial'; }

    let h = `
      <div class="card border-0" style="border-left: 3px solid var(--nw-${allOk ? 'success' : allFailed ? 'danger' : 'warning'}) !important;">
        <div class="card-header"><i class="bi bi-clipboard-check me-2"></i>Fix Application Report</div>
        <div class="card-body">
          <div class="fix-result-header">
            <i class="bi ${statusIcon} status-icon ${statusClass}"></i>
            <div>
              <h5 class="mb-0">${statusText}</h5>
              <small class="text-muted">${total} fix(es) processed</small>
            </div>
          </div>`;

    // Backup info
    if (result.backup_name) {
      h += `
          <div class="mb-3 p-2 rounded" style="background:rgba(34,197,94,0.08);border:1px solid rgba(34,197,94,0.2);">
            <i class="bi bi-shield-check text-success me-1"></i>
            <strong>Device backup:</strong> <code>${result.backup_name}</code> <small class="text-muted">(stored on device — use <code>/system backup load</code> to rollback)</small>
          </div>`;
    }

    // Score change
    if (result.new_score !== null && result.new_score !== undefined) {
      const oldS = result.old_score ?? '?';
      const newS = result.new_score;
      const improved = newS > oldS;
      const scoreColor = improved ? 'var(--nw-success)' : (newS === oldS ? 'var(--nw-warning)' : 'var(--nw-danger)');
      const arrow = improved ? 'bi-arrow-up-circle-fill' : (newS === oldS ? 'bi-dash-circle-fill' : 'bi-arrow-down-circle-fill');
      h += `
          <div class="mb-3 p-3 rounded" style="background:rgba(59,130,246,0.08);border:1px solid rgba(59,130,246,0.2);">
            <div class="d-flex align-items-center gap-3">
              <i class="bi ${arrow}" style="font-size:1.5rem;color:${scoreColor}"></i>
              <div>
                <h6 class="mb-0" style="color:${scoreColor}">Security Score: ${oldS} → ${newS}</h6>
                <small class="text-muted">${improved ? 'Score improved after fixes!' : (newS === oldS ? 'Score unchanged — some issues may need manual fixes' : 'Score decreased — check fix results')}</small>
              </div>
            </div>
          </div>`;
    }
    if (result.log_file) {
      h += `
          <div class="mb-3 p-2 rounded" style="background:rgba(59,130,246,0.08);border:1px solid rgba(59,130,246,0.2);">
            <i class="bi bi-file-earmark-text text-primary me-1"></i>
            <strong>Log saved to:</strong> <code>${result.log_file}</code>
          </div>`;
    }
    if (result.backup_dir) {
      h += `
          <div class="mb-3 p-2 rounded" style="background:rgba(100,116,139,0.08);border:1px solid rgba(100,116,139,0.2);">
            <i class="bi bi-folder text-muted me-1"></i>
            <strong>Local directory:</strong> <code>${result.backup_dir}</code>
          </div>`;
    }

    // Per-fix details
    const fixes = result.fixes || [];
    if (fixes.length) {
      h += `<h6 class="mt-3 mb-2">Per-Fix Details</h6>`;
      for (const f of fixes) {
        const ok = f.success;
        h += `
          <div class="fix-detail-row ${ok ? 'fix-ok' : 'fix-fail'}">
            <div class="d-flex justify-content-between align-items-center mb-1">
              <span><code>${f.rule_id}</code> — ${f.title}</span>
              <span class="badge ${ok ? 'bg-success' : 'bg-danger'}">${ok ? 'SUCCESS' : 'FAILED'}</span>
            </div>`;
        for (const c of (f.commands || [])) {
          const cmdOk = c.success;
          h += `
            <div class="ms-3 mb-1">
              <small class="${cmdOk ? 'text-success' : 'text-danger'}">
                <i class="bi ${cmdOk ? 'bi-check' : 'bi-x'} me-1"></i><code>${escHtml(c.cmd)}</code>
              </small>
              ${c.output ? `<div class="cmd-output">${escHtml(c.output)}</div>` : ''}
            </div>`;
        }
        h += `</div>`;
      }
    }

    h += `</div></div>`;
    panel.innerHTML = h;
    panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // Attach fix buttons
  $$('.btn-apply-all-fixes').forEach(btn => {
    btn.addEventListener('click', async () => {
      if (!confirm('Apply ALL fixes to ' + btn.dataset.ip + '? A backup will be created first.')) return;
      showJobOverlay('Applying fixes...');
      const body = { ip: btn.dataset.ip };
      const bd = getBackupDir();
      if (bd) body.backup_dir = bd;
      const res = await api('/api/fix/apply', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      pollJob(res.job_id, (result) => {
        showFixResult(result);
        const scoreMsg = (result?.new_score != null && result?.old_score != null)
          ? ` — Score: ${result.old_score} → ${result.new_score}`
          : '';
        toast(`Fixes applied: ${result?.applied || 0} succeeded, ${result?.failed || 0} failed${scoreMsg}`, result?.failed ? 'warning' : 'success');
        // Refresh all sections that display the score or fix list
        refreshFixes();
        refreshDashboard();
        refreshDevicesList();
        refreshAnalysis();
      });
    });
  });

  $$('.btn-apply-fix').forEach(btn => {
    btn.addEventListener('click', async () => {
      showJobOverlay('Applying fix...');
      const body = { ip: btn.dataset.ip, rule_ids: [btn.dataset.rule] };
      const bd = getBackupDir();
      if (bd) body.backup_dir = bd;
      const res = await api('/api/fix/apply', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      pollJob(res.job_id, (result) => {
        showFixResult(result);
        const scoreMsg = (result?.new_score != null && result?.old_score != null)
          ? ` — Score: ${result.old_score} → ${result.new_score}`
          : '';
        toast(`Fix applied: ${result?.applied || 0} succeeded, ${result?.failed || 0} failed${scoreMsg}`, result?.failed ? 'warning' : 'success');
        // Refresh all sections that display the score or fix list
        refreshFixes();
        refreshDashboard();
        refreshDevicesList();
        refreshAnalysis();
      });
    });
  });
}

// ── ML section ───────────────────────────────────────────────────────────

let lossChart = null;

async function refreshML() {
  const status = await api('/api/ml/status');

  $('#ml-status-text').textContent = status.trained ? 'Trained ✓' : 'Not Trained';
  $('#ml-status-text').className   = status.trained ? 'text-success' : 'text-warning';
  $('#ml-real-samples').textContent = status.real_samples;
  $('#ml-threshold').textContent    = status.threshold ? status.threshold.toFixed(6) : '—';

  // Sample breakdown
  const bd = $('#ml-sample-breakdown');
  if (bd) {
    const dev = status.real_device_samples || 0;
    const aug = status.augmented_samples || 0;
    bd.textContent = `${dev} device · ${aug} augmented`;
  }

  // Loss chart
  const ctx = $('#loss-chart');
  if (lossChart) lossChart.destroy();

  const history = status.loss_history || [];
  if (history.length) {
    lossChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels: history.map((_, i) => i + 1),
        datasets: [{
          label: 'Reconstruction Loss (MSE)',
          data: history,
          borderColor: '#3b82f6',
          backgroundColor: 'rgba(59,130,246,0.1)',
          fill: true,
          tension: 0.3,
          pointRadius: 0,
        }],
      },
      options: {
        responsive: true,
        plugins: { legend: { display: false } },
        scales: {
          x: { title: { display: true, text: 'Epoch' }, grid: { color: '#2a2e3a' } },
          y: { title: { display: true, text: 'Loss' }, grid: { color: '#2a2e3a' } },
        },
      },
    });
  }

  // Refresh sample summary
  refreshSampleSummary();
}

async function refreshSampleSummary() {
  try {
    const data = await api('/api/ml/samples');
    const el = $('#sample-summary');
    if (!el) return;

    const sources = data.by_source || {};
    const entries = Object.entries(sources).sort((a, b) => b[1] - a[1]);

    if (!entries.length) {
      el.innerHTML = '<p class="mb-0">No samples yet. Use the buttons above to import training data.</p>';
      return;
    }

    let h = `<div class="mb-1"><strong>${data.total}</strong> total samples</div>`;
    for (const [src, count] of entries.slice(0, 6)) {
      const icon = src.startsWith('github') ? 'bi-github' :
                   src.startsWith('builtin') ? 'bi-box-seam' :
                   src === 'augmented' ? 'bi-layers' :
                   src === 'search' ? 'bi-search' : 'bi-router';
      h += `<div><i class="bi ${icon} me-1"></i>${src}: <strong>${count}</strong></div>`;
    }
    if (entries.length > 6) {
      h += `<div class="text-muted">+${entries.length - 6} more sources</div>`;
    }
    el.innerHTML = h;
  } catch (e) {
    // ignore
  }
}

function showHarvestResult(result) {
  const el = $('#harvest-result');
  if (!el) return;
  el.classList.remove('d-none');

  const total = result.total_imported || result.imported || 0;
  const samples = result.total_real_samples || '?';

  let h = `<div class="alert alert-${total > 0 ? 'success' : 'warning'} py-2 small">
    <i class="bi bi-check-circle me-1"></i>
    <strong>${total}</strong> config(s) imported — total training samples now: <strong>${samples}</strong>`;

  if (result.repos) {
    h += '<ul class="mb-0 mt-1">';
    for (const r of result.repos) {
      h += `<li>${r.source}: ${r.imported || 0} imported${r.error ? ' (error: ' + r.error + ')' : ''}</li>`;
    }
    h += '</ul>';
  }

  h += '</div>';
  el.innerHTML = h;
  refreshSampleSummary();
}

$('#btn-train-dl').addEventListener('click', async () => {
  $('#train-progress').classList.remove('d-none');
  const res = await api('/api/ml/train', { method: 'POST' });

  pollJob(res.job_id, (result) => {
    $('#train-progress').classList.add('d-none');
    toast(`Model trained — final loss: ${result?.final_loss?.toFixed(6) || '?'}`, 'success');
    refreshML();
  });
});

// ── Training data buttons ────────────────────────────────────────────────

function getGithubToken() {
  return $('#github-token')?.value?.trim() || undefined;
}

$('#btn-harvest-builtin').addEventListener('click', async () => {
  showJobOverlay('Importing built-in templates...');
  const res = await api('/api/ml/harvest', {
    method: 'POST',
    body: JSON.stringify({ mode: 'builtin' }),
  });
  pollJob(res.job_id, (result) => {
    showHarvestResult(result);
    toast(`Built-in templates: ${result?.imported || 0} imported`, 'success');
    refreshML();
  });
});

$('#btn-harvest-repos').addEventListener('click', async () => {
  showJobOverlay('Fetching configs from GitHub repos...');
  const body = { mode: 'repos' };
  const tok = getGithubToken();
  if (tok) body.github_token = tok;
  const res = await api('/api/ml/harvest', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  pollJob(res.job_id, (result) => {
    showHarvestResult(result);
    toast(`GitHub repos: ${result?.total_imported || 0} configs imported`, 'success');
    refreshML();
  });
});

$('#btn-harvest-search').addEventListener('click', async () => {
  showJobOverlay('Searching GitHub for MikroTik configs...');
  const body = { mode: 'search' };
  const tok = getGithubToken();
  if (tok) body.github_token = tok;
  const res = await api('/api/ml/harvest', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  pollJob(res.job_id, (result) => {
    showHarvestResult(result);
    toast(`GitHub search: ${result?.imported || 0} configs imported`, 'success');
    refreshML();
  });
});

$('#btn-import-config').addEventListener('click', async () => {
  const text = $('#import-config-text')?.value;
  const label = $('#import-label')?.value?.trim() || 'manual_import';
  if (!text || text.trim().length < 20) {
    toast('Paste a RouterOS /export config (at least a few lines)', 'warning');
    return;
  }
  const res = await api('/api/ml/import', {
    method: 'POST',
    body: JSON.stringify({ config_text: text, label }),
  });
  if (res.error) {
    toast('Import failed: ' + res.error, 'danger');
  } else {
    toast(`Config imported: ${res.features_extracted} features extracted — total samples: ${res.total_real_samples}`, 'success');
    $('#import-config-text').value = '';
    refreshSampleSummary();
    refreshML();
  }
});

$('#btn-augment').addEventListener('click', async () => {
  const multiplier = parseInt($('#augment-multiplier')?.value) || 5;
  const res = await api('/api/ml/augment', {
    method: 'POST',
    body: JSON.stringify({ multiplier }),
  });
  if (res.status === 'error') {
    toast(res.message || 'Augmentation failed', 'warning');
  } else {
    toast(`Augmentation: ${res.augmented_created} variants created — total: ${res.total_real_samples}`, 'success');
    refreshSampleSummary();
    refreshML();
  }
});

$('#btn-refresh-samples').addEventListener('click', () => refreshSampleSummary());

// ── Detail modal ─────────────────────────────────────────────────────────

function attachDetailButtons() {
  $$('.btn-view-detail').forEach(btn => {
    btn.addEventListener('click', async (e) => {
      e.stopPropagation();
      const ip = btn.dataset.ip;
      const data = await api(`/api/device/${ip}`);
      if (!data.analysis) { toast('No analysis data', 'warning'); return; }
      showDetailModal(ip, data.analysis);
    });
  });

  $$('.clickable-row').forEach(row => {
    row.addEventListener('click', async () => {
      const ip = row.dataset.ip;
      const data = await api(`/api/device/${ip}`);
      if (!data.analysis) return;
      showDetailModal(ip, data.analysis);
    });
  });
}

function showDetailModal(ip, a) {
  $('#detail-title').innerHTML = `<i class="bi bi-router me-2"></i>${a.device_name || ip} — ${ip}`;
  $('#detail-body').innerHTML = renderAnalysisCard(ip, a);
  bootstrap.Modal.getOrCreateInstance($('#detailModal')).show();

  // Render pie charts in the modal after it's shown
  setTimeout(renderPieCharts, 300);
}

function renderPieCharts() {
  $$('.issue-pie-chart').forEach(canvas => {
    if (canvas.dataset.rendered) return;
    canvas.dataset.rendered = 'true';
    const crit = parseInt(canvas.dataset.crit) || 0;
    const high = parseInt(canvas.dataset.high) || 0;
    const med  = parseInt(canvas.dataset.med)  || 0;
    const low  = parseInt(canvas.dataset.low)  || 0;
    const ok = Math.max(0, 19 - crit - high - med - low);

    new Chart(canvas, {
      type: 'doughnut',
      data: {
        labels: ['Critical', 'High', 'Medium', 'Low', 'Pass'],
        datasets: [{
          data: [crit, high, med, low, ok],
          backgroundColor: ['#ef4444', '#fb923c', '#f59e0b', '#64748b', '#22c55e'],
          borderWidth: 0,
        }],
      },
      options: {
        responsive: true,
        plugins: {
          legend: { position: 'right', labels: { boxWidth: 12, font: { size: 11 } } },
        },
      },
    });
  });
}

$('#btn-refresh-dash').addEventListener('click', refreshDashboard);

// ══════════════════════════════════════════════════════════════════════════
//   LIVE MONITOR  — SSE-driven real-time dashboard
// ══════════════════════════════════════════════════════════════════════════

let monitorSSE = null;            // EventSource instance
let monitorChartTraffic = null;   // Chart.js line chart
let monitorChartCPU = null;       // Chart.js line chart
const MON_HISTORY_LEN = 60;       // max data points to keep

// Circular buffers for chart history
const cpuHistory = [];
const txHistory  = {};
const rxHistory  = {};
const timeLabels = [];

function refreshMonitorSection() {
  // Populate the device dropdown with all discovered + analyzed devices
  const sel = $('#monitor-device-select');
  const current = sel.value;
  api('/api/devices').then(devices => {
    sel.innerHTML = '<option value="">— choose a discovered device —</option>';
    devices.forEach(d => {
      const ip = d.ip;
      const opt = document.createElement('option');
      opt.value = ip;
      opt.textContent = ip + (d.device_name ? ` (${d.device_name})` : '');
      sel.appendChild(opt);
    });
    // Also include devices from analyses
    return api('/api/analyses');
  }).then(analyses => {
    for (const ip of Object.keys(analyses)) {
      if (!sel.querySelector(`option[value="${ip}"]`)) {
        const opt = document.createElement('option');
        opt.value = ip;
        const name = analyses[ip].device_name || '';
        opt.textContent = ip + (name ? ` (${name})` : '');
        sel.appendChild(opt);
      }
    }
    if (current) sel.value = current;
  });
}

function setGaugeRing(ringEl, pct) {
  const circumference = 326.7; // 2 * π * 52
  const offset = circumference - (circumference * Math.min(pct, 100) / 100);
  ringEl.style.strokeDashoffset = offset;
  // Color: green < 50, warning 50-80, danger > 80
  if (pct > 80) ringEl.style.stroke = 'var(--nw-danger)';
  else if (pct > 50) ringEl.style.stroke = 'var(--nw-warning)';
  else ringEl.style.stroke = 'var(--nw-success)';
}

function formatRate(bytesPerSec) {
  if (bytesPerSec > 1e9)  return (bytesPerSec / 1e9).toFixed(1) + ' Gb/s';
  if (bytesPerSec > 1e6)  return (bytesPerSec / 1e6).toFixed(1) + ' Mb/s';
  if (bytesPerSec > 1e3)  return (bytesPerSec / 1e3).toFixed(1) + ' Kb/s';
  return bytesPerSec.toFixed(0) + ' B/s';
}

function initMonitorCharts() {
  // Destroy previous
  if (monitorChartTraffic) { monitorChartTraffic.destroy(); monitorChartTraffic = null; }
  if (monitorChartCPU)     { monitorChartCPU.destroy();     monitorChartCPU = null; }

  // CPU history chart
  const cpuCtx = $('#chart-cpu-history').getContext('2d');
  monitorChartCPU = new Chart(cpuCtx, {
    type: 'line',
    data: {
      labels: [],
      datasets: [{
        label: 'CPU %',
        data: [],
        borderColor: 'rgba(59,130,246,1)',
        backgroundColor: 'rgba(59,130,246,0.1)',
        fill: true,
        tension: 0.3,
        pointRadius: 0,
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 300 },
      scales: {
        x: { display: false },
        y: { min: 0, max: 100, ticks: { callback: v => v + '%' }, grid: { color: 'rgba(255,255,255,0.05)' } },
      },
      plugins: { legend: { display: false } },
    },
  });

  // Traffic chart (will be populated dynamically)
  const trCtx = $('#chart-traffic').getContext('2d');
  monitorChartTraffic = new Chart(trCtx, {
    type: 'line',
    data: {
      labels: [],
      datasets: [],  // dynamic: one pair (tx/rx) per top interface
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 300 },
      scales: {
        x: { display: false },
        y: {
          min: 0,
          ticks: { callback: v => formatRate(v) },
          grid: { color: 'rgba(255,255,255,0.05)' },
        },
      },
      plugins: {
        legend: { labels: { boxWidth: 10, font: { size: 10 } } },
        tooltip: { callbacks: { label: ctx => ctx.dataset.label + ': ' + formatRate(ctx.parsed.y) } },
      },
    },
  });

  // Clear history
  cpuHistory.length = 0;
  timeLabels.length = 0;
  Object.keys(txHistory).forEach(k => delete txHistory[k]);
  Object.keys(rxHistory).forEach(k => delete rxHistory[k]);
}

const IFACE_COLORS = [
  ['#3b82f6','#93c5fd'],  // blue
  ['#22c55e','#86efac'],  // green
  ['#f59e0b','#fcd34d'],  // amber
  ['#ef4444','#fca5a5'],  // red
  ['#a855f7','#d8b4fe'],  // purple
  ['#06b6d4','#67e8f9'],  // cyan
];

function updateMonitorUI(data) {
  if (data.error) {
    $('#monitor-status').innerHTML = `<span class="text-danger">Error: ${escHtml(data.error)}</span>`;
    return;
  }

  const sys = data.system || {};
  const ifaces = data.interfaces || [];
  const dhcp = data.dhcp_leases || [];
  const arp = data.arp || [];
  const conns = data.connections || {};
  const logs = data.logs || [];
  const wifi = data.wireless_clients;

  // --- Gauges ---
  const cpuPct = sys.cpu_load || 0;
  const memPct = sys.memory_pct || 0;
  const hddPct = sys.hdd_pct || 0;

  setGaugeRing($('#gauge-cpu-ring'), cpuPct);
  $('#gauge-cpu-text').textContent = cpuPct + '%';
  $('#gauge-cpu-detail').textContent = `${sys.cpu_count || 1} core · ${sys.cpu_freq || '?'} MHz`;

  setGaugeRing($('#gauge-mem-ring'), memPct);
  $('#gauge-mem-text').textContent = memPct + '%';
  $('#gauge-mem-detail').textContent = `${sys.used_memory_h || '?'} / ${sys.total_memory_h || '?'}`;

  setGaugeRing($('#gauge-hdd-ring'), hddPct);
  $('#gauge-hdd-text').textContent = hddPct + '%';
  $('#gauge-hdd-detail').textContent = '';

  $('#gauge-conn-text').textContent = conns.active_connections || 0;
  $('#gauge-conn-detail').textContent = `active connections`;

  // --- System info bar ---
  $('#mon-identity').textContent = data.identity || '—';
  $('#mon-version').textContent  = sys.version || '—';
  $('#mon-board').textContent    = sys.board_name || '—';
  $('#mon-uptime').textContent   = sys.uptime || '—';
  $('#mon-arch').textContent     = sys.architecture || '—';

  // --- CPU history chart ---
  const now = new Date().toLocaleTimeString();
  cpuHistory.push(cpuPct);
  timeLabels.push(now);
  if (cpuHistory.length > MON_HISTORY_LEN) { cpuHistory.shift(); timeLabels.shift(); }
  if (monitorChartCPU) {
    monitorChartCPU.data.labels = [...timeLabels];
    monitorChartCPU.data.datasets[0].data = [...cpuHistory];
    monitorChartCPU.update('none');
  }

  // --- Traffic chart — pick top interfaces by traffic ---
  const sorted = [...ifaces].sort((a, b) => (b.tx_rate + b.rx_rate) - (a.tx_rate + a.rx_rate));
  const topN = sorted.slice(0, 3);  // top 3 interfaces

  topN.forEach((iface, idx) => {
    if (!txHistory[iface.name]) txHistory[iface.name] = [];
    if (!rxHistory[iface.name]) rxHistory[iface.name] = [];
    txHistory[iface.name].push(iface.tx_rate);
    rxHistory[iface.name].push(iface.rx_rate);
    if (txHistory[iface.name].length > MON_HISTORY_LEN) txHistory[iface.name].shift();
    if (rxHistory[iface.name].length > MON_HISTORY_LEN) rxHistory[iface.name].shift();
  });

  if (monitorChartTraffic) {
    const datasets = [];
    topN.forEach((iface, idx) => {
      const colors = IFACE_COLORS[idx % IFACE_COLORS.length];
      datasets.push({
        label: `${iface.name} TX`,
        data: [...(txHistory[iface.name] || [])],
        borderColor: colors[0],
        backgroundColor: 'transparent',
        tension: 0.3, pointRadius: 0, borderWidth: 2,
      });
      datasets.push({
        label: `${iface.name} RX`,
        data: [...(rxHistory[iface.name] || [])],
        borderColor: colors[1],
        backgroundColor: 'transparent',
        borderDash: [4, 2],
        tension: 0.3, pointRadius: 0, borderWidth: 1.5,
      });
    });
    monitorChartTraffic.data.labels = [...timeLabels];
    monitorChartTraffic.data.datasets = datasets;
    monitorChartTraffic.update('none');
  }

  // --- Interface table ---
  const ifaceRows = ifaces.map(i => `
    <tr>
      <td><strong>${escHtml(i.name)}</strong></td>
      <td>${escHtml(i.type)}</td>
      <td>${i.running ? '<span class="text-success">●</span> Up' : '<span class="text-danger">●</span> Down'}</td>
      <td class="text-end">${escHtml(i.tx_rate_h)}</td>
      <td class="text-end">${escHtml(i.rx_rate_h)}</td>
      <td class="text-end">${i.tx_pps}</td>
      <td class="text-end">${i.rx_pps}</td>
      <td class="text-end">${i.tx_error + i.rx_error > 0 ? '<span class="text-danger">' + (i.tx_error + i.rx_error) + '</span>' : '0'}</td>
      <td class="text-end">${i.tx_drop + i.rx_drop > 0 ? '<span class="text-warning">' + (i.tx_drop + i.rx_drop) + '</span>' : '0'}</td>
    </tr>
  `).join('');
  $('#mon-iface-table').innerHTML = ifaceRows || '<tr><td colspan="9" class="text-center text-muted">No interfaces</td></tr>';

  // --- DHCP leases ---
  $('#mon-dhcp-count').textContent = dhcp.length;
  const dhcpRows = dhcp.map(l => `
    <tr>
      <td><code>${escHtml(l.address)}</code></td>
      <td>${escHtml(l.mac)}</td>
      <td>${escHtml(l.hostname)}</td>
      <td>${l.status === 'bound' ? '<span class="text-success">bound</span>' : escHtml(l.status)}</td>
      <td>${escHtml(l.expires_after)}</td>
    </tr>
  `).join('');
  $('#mon-dhcp-table').innerHTML = dhcpRows || '<tr><td colspan="5" class="text-center text-muted">No leases</td></tr>';

  // --- ARP table ---
  $('#mon-arp-count').textContent = arp.length;
  const arpRows = arp.map(a => `
    <tr>
      <td><code>${escHtml(a.address)}</code></td>
      <td>${escHtml(a.mac)}</td>
      <td>${escHtml(a.interface)}</td>
      <td>${escHtml(a.flags)}</td>
    </tr>
  `).join('');
  $('#mon-arp-table').innerHTML = arpRows || '<tr><td colspan="4" class="text-center text-muted">Empty</td></tr>';

  // --- Wireless clients ---
  if (wifi && wifi.length >= 0) {
    $('#mon-wireless-card').classList.remove('d-none');
    $('#mon-wifi-count').textContent = wifi.length;
    const wifiRows = wifi.map(w => `
      <tr>
        <td>${escHtml(w.mac)}</td>
        <td>${escHtml(w.interface)}</td>
        <td>${escHtml(w.signal)}</td>
        <td>${escHtml(w.tx_rate)}</td>
        <td>${escHtml(w.rx_rate)}</td>
        <td>${escHtml(w.uptime)}</td>
        <td>${escHtml(w.last_ip)}</td>
      </tr>
    `).join('');
    $('#mon-wifi-table').innerHTML = wifiRows || '<tr><td colspan="7" class="text-center text-muted">No clients</td></tr>';
  } else if (wifi === null) {
    $('#mon-wireless-card').classList.add('d-none');
  }

  // --- Logs ---
  const filter = ($('#mon-log-filter').value || '').toLowerCase();
  const filteredLogs = filter ? logs.filter(l =>
    l.message.toLowerCase().includes(filter) || l.topics.toLowerCase().includes(filter)
  ) : logs;

  const logRows = filteredLogs.map(l => {
    const topicClass = l.topics.includes('error') ? 'text-danger' :
                       l.topics.includes('warning') ? 'text-warning' :
                       l.topics.includes('critical') ? 'text-danger fw-bold' :
                       l.topics.includes('info') ? 'text-info' : '';
    return `
      <tr class="${topicClass}">
        <td class="text-nowrap">${escHtml(l.time)}</td>
        <td><span class="badge bg-secondary bg-opacity-50">${escHtml(l.topics)}</span></td>
        <td>${escHtml(l.message)}</td>
      </tr>
    `;
  }).join('');
  $('#mon-log-table').innerHTML = logRows || '<tr><td colspan="3" class="text-center text-muted">No log entries</td></tr>';

  // Auto-scroll log to bottom
  const logContainer = $('#mon-log-container');
  logContainer.scrollTop = logContainer.scrollHeight;

  // Update status
  const ts = data.timestamp ? new Date(data.timestamp).toLocaleTimeString() : '';
  $('#monitor-status').innerHTML = `<span class="text-success">● Streaming</span> &nbsp; Last update: ${ts} &nbsp; IP: ${data.ip}`;
}

function startMonitorStream() {
  const ip = $('#monitor-device-select').value;
  if (!ip) { toast('Select a device first', 'warning'); return; }

  const interval = parseInt($('#monitor-interval').value) || 3;

  // Stop existing stream
  stopMonitorStream();

  // Show the live panel
  $('#monitor-live-panel').classList.remove('d-none');
  $('#btn-monitor-start').disabled = true;
  $('#btn-monitor-stop').disabled = false;
  $('#monitor-status').innerHTML = '<span class="text-warning">● Connecting...</span>';

  // Init charts
  initMonitorCharts();

  // Open SSE stream
  monitorSSE = new EventSource(`/api/monitor/stream/${ip}?interval=${interval}`);

  monitorSSE.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data);
      updateMonitorUI(data);
    } catch (e) {
      console.error('SSE parse error', e);
    }
  };

  monitorSSE.onerror = () => {
    $('#monitor-status').innerHTML = '<span class="text-danger">● Connection lost — retrying...</span>';
  };
}

function stopMonitorStream() {
  if (monitorSSE) {
    monitorSSE.close();
    monitorSSE = null;
  }
  $('#btn-monitor-start').disabled = false;
  $('#btn-monitor-stop').disabled = true;
  $('#monitor-status').innerHTML = '<span class="text-muted">● Stopped</span>';
}

// Event listeners for monitor controls
$('#btn-monitor-start').addEventListener('click', startMonitorStream);
$('#btn-monitor-stop').addEventListener('click', stopMonitorStream);

$('#btn-log-clear').addEventListener('click', () => {
  $('#mon-log-table').innerHTML = '';
});

// Re-filter logs on input
$('#mon-log-filter').addEventListener('input', () => {
  // The filter is applied on next SSE tick automatically
});

// ── Refresh dashboard button ─────────────────────────────────────────────

$('#btn-refresh-dash').addEventListener('click', refreshDashboard);

// ══════════════════════════════════════════════════════════════════════════
//   AUTH & USER MANAGEMENT
// ══════════════════════════════════════════════════════════════════════════

async function initAuth() {
  try {
    const res = await fetch('/api/auth/me');
    if (res.status === 401) {
      window.location.href = '/login';
      return;
    }
    const data = await res.json();
    if (!data.user) {
      window.location.href = '/login';
      return;
    }
    currentUser = data.user;

    // Update sidebar user info
    const initial = (currentUser.username || '?')[0].toUpperCase();
    $('#user-avatar').textContent = initial;
    $('#user-display-name').textContent = currentUser.full_name || currentUser.username;
    const roleBadge = currentUser.role === 'admin'
      ? '<span class="badge bg-danger">Admin</span>'
      : '<span class="badge bg-secondary">User</span>';
    $('#user-role-badge').innerHTML = roleBadge;

    // Show admin nav if admin
    if (currentUser.role === 'admin') {
      const navAdmin = $('#nav-admin');
      if (navAdmin) navAdmin.classList.remove('d-none');
    }
  } catch (e) {
    console.error('Auth init failed', e);
  }
}

// Logout
$('#btn-logout').addEventListener('click', async () => {
  await fetch('/api/auth/logout', { method: 'POST' });
  window.location.href = '/login';
});

// Change password
$('#btn-cp-submit').addEventListener('click', async () => {
  const oldPw  = $('#cp-old-pass').value;
  const newPw  = $('#cp-new-pass').value;
  const newPw2 = $('#cp-new-pass2').value;

  if (newPw !== newPw2) { toast('Passwords do not match', 'warning'); return; }
  if (newPw.length < 6) { toast('Password must be at least 6 characters', 'warning'); return; }

  const res = await api('/api/auth/change-password', {
    method: 'POST',
    body: JSON.stringify({ old_password: oldPw, new_password: newPw }),
  });

  if (res.ok) {
    toast('Password changed successfully', 'success');
    bootstrap.Modal.getInstance($('#changePasswordModal')).hide();
    $('#cp-old-pass').value = '';
    $('#cp-new-pass').value = '';
    $('#cp-new-pass2').value = '';
  } else {
    toast(res.error || 'Failed to change password', 'danger');
  }
});

// ══════════════════════════════════════════════════════════════════════════
//   ADMIN PANEL
// ══════════════════════════════════════════════════════════════════════════

async function refreshAdminPanel() {
  if (!currentUser || currentUser.role !== 'admin') return;

  try {
    const users = await api('/api/admin/users');

    const admins  = users.filter(u => u.role === 'admin').length;
    const active  = users.filter(u => u.is_active).length;
    const disabled = users.length - active;

    $('#admin-kpi-users').textContent = users.length;
    $('#admin-kpi-admins').textContent = admins;
    $('#admin-kpi-active').textContent = active;
    $('#admin-kpi-disabled').textContent = disabled;

    const rows = users.map(u => {
      const isSelf = u.id === currentUser.id;
      const statusBadge = u.is_active
        ? '<span class="badge bg-success">Active</span>'
        : '<span class="badge bg-danger">Disabled</span>';
      const roleBadge = u.role === 'admin'
        ? '<span class="badge bg-danger">Admin</span>'
        : '<span class="badge bg-secondary">User</span>';
      const created = u.created_at ? new Date(u.created_at).toLocaleDateString() : '—';
      const lastLogin = u.last_login ? new Date(u.last_login).toLocaleString() : 'Never';

      let actions = '';
      if (!isSelf) {
        const toggleBtn = u.is_active
          ? `<button class="btn btn-sm btn-outline-warning me-1 btn-admin-toggle" data-uid="${u.id}" data-active="0" title="Disable"><i class="bi bi-pause-circle"></i></button>`
          : `<button class="btn btn-sm btn-outline-success me-1 btn-admin-toggle" data-uid="${u.id}" data-active="1" title="Enable"><i class="bi bi-play-circle"></i></button>`;
        const roleBtn = u.role === 'admin'
          ? `<button class="btn btn-sm btn-outline-secondary me-1 btn-admin-role" data-uid="${u.id}" data-role="user" title="Demote to User"><i class="bi bi-arrow-down"></i></button>`
          : `<button class="btn btn-sm btn-outline-danger me-1 btn-admin-role" data-uid="${u.id}" data-role="admin" title="Promote to Admin"><i class="bi bi-arrow-up"></i></button>`;
        const delBtn = `<button class="btn btn-sm btn-outline-danger btn-admin-delete" data-uid="${u.id}" data-name="${escHtml(u.username)}" title="Delete"><i class="bi bi-trash"></i></button>`;
        actions = toggleBtn + roleBtn + delBtn;
      } else {
        actions = '<span class="text-muted small">You</span>';
      }

      return `<tr>
        <td>${u.id}</td>
        <td><strong>${escHtml(u.username)}</strong></td>
        <td>${escHtml(u.email)}</td>
        <td>${escHtml(u.full_name || '—')}</td>
        <td>${roleBadge}</td>
        <td>${created}</td>
        <td>${lastLogin}</td>
        <td>${statusBadge}</td>
        <td class="text-nowrap">${actions}</td>
      </tr>`;
    }).join('');

    $('#admin-users-table').innerHTML = rows || '<tr><td colspan="9" class="text-center text-muted">No users</td></tr>';

    // Attach action handlers
    $$('.btn-admin-toggle').forEach(btn => {
      btn.addEventListener('click', async () => {
        const uid = btn.dataset.uid;
        const isActive = parseInt(btn.dataset.active);
        await api(`/api/admin/users/${uid}`, {
          method: 'PATCH',
          body: JSON.stringify({ is_active: isActive }),
        });
        toast(isActive ? 'User enabled' : 'User disabled', 'success');
        refreshAdminPanel();
      });
    });

    $$('.btn-admin-role').forEach(btn => {
      btn.addEventListener('click', async () => {
        const uid = btn.dataset.uid;
        const role = btn.dataset.role;
        await api(`/api/admin/users/${uid}`, {
          method: 'PATCH',
          body: JSON.stringify({ role }),
        });
        toast(`User role changed to ${role}`, 'success');
        refreshAdminPanel();
      });
    });

    $$('.btn-admin-delete').forEach(btn => {
      btn.addEventListener('click', async () => {
        const uid = btn.dataset.uid;
        const name = btn.dataset.name;
        if (!confirm(`Delete user "${name}"? This cannot be undone.`)) return;
        await api(`/api/admin/users/${uid}`, { method: 'DELETE' });
        toast(`User "${name}" deleted`, 'success');
        refreshAdminPanel();
      });
    });

  } catch (e) {
    console.error('Admin panel error', e);
  }
}

// Admin: create user
$('#btn-admin-create-user').addEventListener('click', async () => {
  const username  = $('#admin-new-user').value.trim();
  const email     = $('#admin-new-email').value.trim();
  const full_name = $('#admin-new-name').value.trim();
  const password  = $('#admin-new-pass').value;
  const role      = $('#admin-new-role').value;

  if (!username || !email || !password) {
    toast('Username, email and password are required', 'warning');
    return;
  }

  const res = await api('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify({ username, email, full_name, password }),
  });

  if (res.ok) {
    // After creating a user via admin, set their role if needed
    if (role === 'admin' && res.user && res.user.role !== 'admin') {
      await api(`/api/admin/users/${res.user.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ role: 'admin' }),
      });
    }
    toast(`User "${username}" created`, 'success');
    $('#admin-new-user').value = '';
    $('#admin-new-email').value = '';
    $('#admin-new-name').value = '';
    $('#admin-new-pass').value = '';
    refreshAdminPanel();
  } else {
    toast(res.error || 'Failed to create user', 'danger');
  }
});

$('#btn-admin-refresh').addEventListener('click', refreshAdminPanel);

// ══════════════════════════════════════════════════════════════════════════
//   CHAT ASSISTANT
// ══════════════════════════════════════════════════════════════════════════

let chatPendingActions = [];  // current action plan waiting for user confirmation

function refreshChatSection() {
  // Populate the device selector with connected (analysed) devices
  const sel = $('#chat-device-select');
  if (!sel) return;
  const prevVal = sel.value;
  sel.innerHTML = '<option value="">— select a connected device —</option>';
  api('/api/analyses').then(analyses => {
    // analyses is a dict keyed by IP, not an array
    for (const [ip, a] of Object.entries(analyses || {})) {
      const opt = document.createElement('option');
      opt.value = ip;
      opt.textContent = `${ip} — ${a.identity || 'MikroTik'} (score ${a.overall_score}/100)`;
      sel.appendChild(opt);
    }
    if (prevVal) sel.value = prevVal;
  });
}

function chatAddBubble(role, html) {
  const container = $('#chat-messages');
  const div = document.createElement('div');
  div.className = `chat-bubble ${role}`;
  div.innerHTML = `<div class="chat-bubble-content">${html}</div>`;
  container.appendChild(div);
  container.scrollTop = container.scrollHeight;
  return div;
}

function chatRenderActions(actions, deviceIp) {
  chatPendingActions = actions;
  let html = '';

  // Separate auto, manual-form, and info-only
  const autoActions = actions.filter(a => a.auto);
  const formActions = actions.filter(a => !a.auto && a.form && !a.info_only);
  const infoActions = actions.filter(a => a.info_only);

  if (autoActions.length > 0) {
    html += `<div class="mb-2"><strong>Auto-apply (${autoActions.length}):</strong></div>`;
    html += '<div class="chat-action-list mb-3">';
    autoActions.forEach(a => {
      const detected = a.is_detected
        ? '<span class="badge bg-danger ms-1">Detected</span>'
        : '<span class="badge bg-secondary ms-1">Preventive</span>';
      html += `
        <div class="chat-action-item">
          <div class="form-check">
            <input class="form-check-input chat-auto-check" type="checkbox"
                   id="chat-auto-${a.rule_id}" data-rule="${a.rule_id}" checked>
            <label class="form-check-label" for="chat-auto-${a.rule_id}">
              <span class="sev-${a.severity} me-1">${a.severity.toUpperCase()}</span>
              <strong>${a.rule_id}</strong> — ${escHtml(a.title)} ${detected}
            </label>
          </div>
          <div class="text-muted small ms-4">${escHtml(a.fix_description)}</div>
          <details class="ms-4 mt-1 small">
            <summary class="text-info" style="cursor:pointer">Show commands</summary>
            <pre class="mb-0 mt-1 p-2 bg-dark rounded small">${a.commands.map(c => escHtml(c)).join('\n')}</pre>
          </details>
        </div>`;
    });
    html += '</div>';
  }

  if (formActions.length > 0) {
    html += `<div class="mb-2"><strong>Needs your input (${formActions.length}):</strong></div>`;
    formActions.forEach(a => {
      const detected = a.is_detected
        ? '<span class="badge bg-danger ms-1">Detected</span>'
        : '<span class="badge bg-secondary ms-1">Preventive</span>';
      html += `
        <div class="chat-action-item chat-form-group mb-3" data-rule="${a.rule_id}">
          <div class="d-flex align-items-center mb-1">
            <span class="sev-${a.severity} me-1">${a.severity.toUpperCase()}</span>
            <strong>${a.rule_id}</strong> — ${escHtml(a.title)} ${detected}
          </div>
          <div class="text-muted small mb-2">${escHtml(a.form.prompt)}</div>
          <div class="chat-form-fields ms-2">`;

      (a.form.fields || []).forEach(field => {
        html += `<div class="mb-2">`;
        html += `<label class="form-label small mb-0">${escHtml(field.label)}</label>`;

        if (field.type === 'select') {
          html += `<select class="form-select form-select-sm chat-field" data-rule="${a.rule_id}" data-field="${field.name}">`;
          (field.options || []).forEach(opt => {
            html += `<option value="${escHtml(opt.value)}">${escHtml(opt.label)}</option>`;
          });
          html += '</select>';
        } else if (field.type === 'multiselect') {
          (field.options || []).forEach(opt => {
            html += `
              <div class="form-check form-check-inline">
                <input class="form-check-input chat-multicheck" type="checkbox"
                       data-rule="${a.rule_id}" data-field="${field.name}"
                       value="${escHtml(opt.value)}" id="chatms-${a.rule_id}-${opt.value}">
                <label class="form-check-label small" for="chatms-${a.rule_id}-${opt.value}">
                  ${escHtml(opt.label)}
                </label>
              </div>`;
          });
        } else {
          html += `<input type="${field.type || 'text'}"
                     class="form-control form-control-sm chat-field"
                     data-rule="${a.rule_id}" data-field="${field.name}"
                     placeholder="${escHtml(field.placeholder || '')}">`;
        }
        html += '</div>';
      });

      html += '</div></div>';
    });
  }

  if (infoActions.length > 0) {
    html += `<div class="mb-2"><strong>Informational:</strong></div>`;
    infoActions.forEach(a => {
      html += `
        <div class="chat-action-item">
          <span class="sev-${a.severity} me-1">${a.severity.toUpperCase()}</span>
          <strong>${a.rule_id}</strong> — ${escHtml(a.title)}<br>
          <div class="text-muted small ms-4"><i class="bi bi-info-circle me-1"></i>${escHtml(a.suggestion || a.fix_description)}</div>
        </div>`;
    });
  }

  // Apply button
  const hasApplicable = autoActions.length > 0 || formActions.length > 0;
  if (hasApplicable) {
    html += `
      <div class="mt-3 text-end">
        <button class="btn btn-sm btn-outline-secondary me-2" id="btn-chat-cancel">Cancel</button>
        <button class="btn btn-sm btn-success" id="btn-chat-apply">
          <i class="bi bi-check2-circle me-1"></i>Apply Selected Changes
        </button>
      </div>`;
  }

  const bubble = chatAddBubble('assistant', html);

  // Wire apply button
  const applyBtn = bubble.querySelector('#btn-chat-apply');
  if (applyBtn) {
    applyBtn.addEventListener('click', () => chatApplyPlan(deviceIp, bubble));
  }
  const cancelBtn = bubble.querySelector('#btn-chat-cancel');
  if (cancelBtn) {
    cancelBtn.addEventListener('click', () => {
      // Reset apply button if it was spinning
      const ab = bubble.querySelector('#btn-chat-apply');
      if (ab) {
        ab.disabled = true;
        ab.innerHTML = '<i class="bi bi-x-circle me-1"></i>Cancelled';
      }
      cancelBtn.disabled = true;
      chatAddBubble('assistant', 'Plan cancelled. Feel free to ask something else.');
      chatPendingActions = [];
    });
  }
}

async function chatApplyPlan(deviceIp, planBubble) {
  // Always re-read the device selector in case user picked one after the plan was shown
  const currentIp = $('#chat-device-select').value || deviceIp;
  if (!currentIp) {
    toast('Please select a target device from the dropdown first', 'warning');
    return;
  }

  // Collect selected auto-fixes
  const autoCmds = [];
  planBubble.querySelectorAll('.chat-auto-check:checked').forEach(cb => {
    const ruleId = cb.dataset.rule;
    const action = chatPendingActions.find(a => a.rule_id === ruleId && a.auto);
    if (action) {
      autoCmds.push({
        rule_id: action.rule_id,
        title: action.title,
        commands: action.commands,
      });
    }
  });

  // Collect manual form values
  const formCmds = [];
  const formGroups = planBubble.querySelectorAll('.chat-form-group');
  formGroups.forEach(group => {
    const ruleId = group.dataset.rule;
    const action = chatPendingActions.find(a => a.rule_id === ruleId && !a.auto);
    if (!action) return;

    const values = {};
    // Regular fields
    group.querySelectorAll('.chat-field').forEach(input => {
      if (input.dataset.rule === ruleId) {
        values[input.dataset.field] = input.value;
      }
    });
    // Multiselect checkboxes
    const multiFields = {};
    group.querySelectorAll('.chat-multicheck:checked').forEach(cb => {
      if (cb.dataset.rule === ruleId) {
        if (!multiFields[cb.dataset.field]) multiFields[cb.dataset.field] = [];
        multiFields[cb.dataset.field].push(cb.value);
      }
    });
    Object.assign(values, multiFields);

    // Only include if at least one field is filled
    const filled = Object.values(values).some(v =>
      Array.isArray(v) ? v.length > 0 : v && v.trim()
    );
    if (filled) {
      formCmds.push({
        rule_id: action.rule_id,
        title: action.title,
        values: values,
      });
    }
  });

  if (autoCmds.length === 0 && formCmds.length === 0) {
    toast('No changes selected to apply', 'warning');
    return;
  }

  // Disable apply button
  const applyBtn = planBubble.querySelector('#btn-chat-apply');
  if (applyBtn) {
    applyBtn.disabled = true;
    applyBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Applying...';
  }

  try {
    const res = await api('/api/chat/apply', {
      method: 'POST',
      body: JSON.stringify({
        ip: currentIp,
        commands: autoCmds,
        forms: formCmds,
      }),
    });

    if (res.error) {
      let errMsg = `<span class="text-danger"><i class="bi bi-x-circle me-1"></i>${escHtml(res.error)}</span>`;
      if (res.form_errors) {
        errMsg += '<ul class="mb-0 mt-1">';
        res.form_errors.forEach(fe => {
          errMsg += `<li class="text-warning">${fe.rule_id}: ${escHtml(fe.error)}</li>`;
        });
        errMsg += '</ul>';
      }
      chatAddBubble('assistant', errMsg);
      if (applyBtn) {
        applyBtn.disabled = false;
        applyBtn.innerHTML = '<i class="bi bi-check2-circle me-1"></i>Apply Selected Changes';
      }
      return;
    }

    // Poll the job
    showJobOverlay('Applying Chat Fixes');
    pollJob(res.job_id, result => {
      // Reset apply button
      if (applyBtn) {
        applyBtn.disabled = true;
        applyBtn.innerHTML = '<i class="bi bi-check2-circle me-1"></i>Done';
      }
      chatShowFixResult(result);
      chatPendingActions = [];
      // Refresh all relevant sections
      refreshDashboard();
      refreshFixes();
      refreshChatSection();  // update device dropdown with new score
      refreshAnalysis();
    });

  } catch (err) {
    chatAddBubble('assistant',
      `<span class="text-danger"><i class="bi bi-x-circle me-1"></i>Failed: ${escHtml(err.message)}</span>`
    );
    if (applyBtn) {
      applyBtn.disabled = false;
      applyBtn.innerHTML = '<i class="bi bi-check2-circle me-1"></i>Apply Selected Changes';
    }
  }
}

function chatShowFixResult(result) {
  if (!result) {
    chatAddBubble('assistant', '<span class="text-danger">No result returned.</span>');
    return;
  }

  let html = '<div class="chat-result">';

  // Score change
  if (result.old_score != null && result.new_score != null) {
    const diff = result.new_score - result.old_score;
    const arrow = diff > 0 ? '↑' : diff < 0 ? '↓' : '→';
    const cls = diff > 0 ? 'text-success' : diff < 0 ? 'text-danger' : 'text-muted';
    html += `<div class="mb-2">
      <strong>Score:</strong>
      <span class="${scoreClass(result.old_score)}">${result.old_score}</span>
      <span class="${cls}"> ${arrow} </span>
      <span class="${scoreClass(result.new_score)}">${result.new_score}</span>
    </div>`;
  }

  html += `<div class="mb-2"><strong>${result.applied || 0}</strong> applied,
           <strong>${result.failed || 0}</strong> failed</div>`;

  if (result.backup_name) {
    html += `<div class="text-muted small mb-2"><i class="bi bi-archive me-1"></i>Backup: ${escHtml(result.backup_name)}</div>`;
  }

  // Per-fix details
  if (result.fixes && result.fixes.length) {
    result.fixes.forEach(f => {
      const icon = f.success ? '✅' : '❌';
      html += `<div class="chat-fix-result mb-1">
        ${icon} <strong>${f.rule_id}</strong> — ${escHtml(f.title)}`;
      if (f.commands && f.commands.length) {
        html += '<details class="ms-3 mt-1 small"><summary class="text-info" style="cursor:pointer">Details</summary>';
        f.commands.forEach(c => {
          const cmdIcon = c.success ? '✓' : '✗';
          html += `<div class="${c.success ? 'text-success' : 'text-danger'}">${cmdIcon} <code>${escHtml(c.cmd)}</code></div>`;
          if (c.output) html += `<div class="text-muted ms-3">${escHtml(c.output)}</div>`;
        });
        html += '</details>';
      }
      html += '</div>';
    });
  }

  // Form errors
  if (result.form_errors && result.form_errors.length) {
    html += '<div class="mt-2 text-warning"><strong>Form errors:</strong></div>';
    result.form_errors.forEach(fe => {
      html += `<div class="text-warning small">⚠ ${fe.rule_id}: ${escHtml(fe.error)}</div>`;
    });
  }

  html += '</div>';
  chatAddBubble('assistant', html);
}

// ── Markdown-lite formatter for chat bubbles ─────────────────────────────
function chatFormatMd(text) {
  if (!text) return '';
  let html = escHtml(text);
  // Bold: **text**
  html = html.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
  // Italic: *text*
  html = html.replace(/\*(.+?)\*/g, '<em>$1</em>');
  // Bullet points: lines starting with •
  html = html.replace(/^• (.+)$/gm, '<li>$1</li>');
  // Wrap consecutive <li> in <ul>
  html = html.replace(/((?:<li>.*<\/li>\n?)+)/g, '<ul class="mb-1 ps-3">$1</ul>');
  // Line breaks
  html = html.replace(/\n/g, '<br>');
  return html;
}

// ── Profile selector for "setup as..." ───────────────────────────────────
function chatRenderProfileSelector(profiles, deviceIp) {
  let html = '<div class="chat-profiles-grid">';
  profiles.forEach(p => {
    html += `
      <div class="chat-profile-card" data-profile="${escHtml(p.id)}">
        <div class="chat-profile-name"><i class="bi bi-gear-fill me-1"></i>${escHtml(p.name)}</div>
        <div class="chat-profile-desc text-muted small">${escHtml(p.description)}</div>
        <button class="btn btn-sm btn-outline-info mt-2 btn-profile-select" data-profile="${escHtml(p.id)}">
          Select this profile
        </button>
      </div>`;
  });
  html += '</div>';

  const bubble = chatAddBubble('assistant', html);

  // Wire profile selection buttons
  bubble.querySelectorAll('.btn-profile-select').forEach(btn => {
    btn.addEventListener('click', () => {
      const profileId = btn.dataset.profile;
      chatSelectSetupProfile(profileId, deviceIp);
    });
  });
}

async function chatSelectSetupProfile(profileId, deviceIp) {
  // Send a message to trigger the specific profile setup intent
  const profileNames = {
    home_router: 'home router',
    enterprise_gateway: 'enterprise gateway',
    wireless_ap: 'wireless access point',
    managed_switch: 'managed switch',
    vpn_server: 'VPN server',
  };
  const name = profileNames[profileId] || profileId;
  chatAddBubble('user', `Set up as ${escHtml(name)}`);

  const typing = chatAddBubble('assistant', '<div class="chat-typing"><span></span><span></span><span></span></div>');

  try {
    const result = await api('/api/chat', {
      method: 'POST',
      body: JSON.stringify({ message: `setup as ${name}`, ip: deviceIp }),
    });
    typing.remove();

    if (result.message) {
      chatAddBubble('assistant', chatFormatMd(result.message));
    }
    if (result.actions && result.actions.length) {
      chatRenderActions(result.actions, result.device_ip || deviceIp);
    }
  } catch (err) {
    typing.remove();
    chatAddBubble('assistant', `<span class="text-danger">Error: ${escHtml(err.message)}</span>`);
  }
}

// Send chat message
async function chatSend() {
  const input = $('#chat-input');
  const msg = input.value.trim();
  if (!msg) return;

  const deviceIp = $('#chat-device-select').value;

  // Show user message
  chatAddBubble('user', escHtml(msg));
  input.value = '';

  // Show typing indicator
  const typing = chatAddBubble('assistant', '<div class="chat-typing"><span></span><span></span><span></span></div>');

  try {
    const result = await api('/api/chat', {
      method: 'POST',
      body: JSON.stringify({ message: msg, ip: deviceIp }),
    });

    // Remove typing indicator
    typing.remove();

    if (!result.understood) {
      chatAddBubble('assistant', chatFormatMd(result.message));
      return;
    }

    // ── Handle different response types ────────────────────────────
    if (result.type === 'description') {
      // Device description — render formatted markdown-like text
      chatAddBubble('assistant', chatFormatMd(result.message));
      return;
    }

    if (result.type === 'info') {
      // Informational (help, show commands, tools, etc.)
      chatAddBubble('assistant', chatFormatMd(result.message));
      if (result.actions && result.actions.length) {
        chatRenderActions(result.actions, result.device_ip || deviceIp);
      }
      return;
    }

    if (result.type === 'setup_select') {
      // Profile selection — show a card for each profile
      chatAddBubble('assistant', chatFormatMd(result.message));
      if (result.profiles && result.profiles.length) {
        chatRenderProfileSelector(result.profiles, deviceIp);
      }
      return;
    }

    // ── Default plan / setup ──────────────────────────────────────
    chatAddBubble('assistant', chatFormatMd(result.message));

    if (!deviceIp && result.type !== 'info') {
      chatAddBubble('assistant',
        '<span class="text-warning"><i class="bi bi-exclamation-triangle me-1"></i>' +
        'Please select a target device above before I can apply changes.</span>'
      );
    }

    // Render action plan
    if (result.actions && result.actions.length) {
      chatRenderActions(result.actions, result.device_ip || deviceIp);
    }

  } catch (err) {
    typing.remove();
    chatAddBubble('assistant',
      `<span class="text-danger">Error: ${escHtml(err.message)}</span>`
    );
  }
}

$('#btn-chat-send').addEventListener('click', chatSend);
$('#chat-input').addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    chatSend();
  }
});

// ── Init ─────────────────────────────────────────────────────────────────

(async function() {
  await initAuth();
  refreshDashboard();
})();
