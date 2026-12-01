"""Ultra-Lightweight Built-In Interactive Web Console for LCT Native Runtime (`127.0.0.1` only).

Zero npm/React/Vite build tools — serves a single self-contained responsive HTML/CSS/JS
dashboard and clean JSON APIs from Python's stdlib HTTP server:
- Strictly binds to `127.0.0.1:<port>` (never exposed on LAN);
- Sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`;
- Enforces strict `Host` (DNS-rebinding protection) and `Sec-Fetch-Site` validation on ALL requests plus same-origin `Origin` validation on `POST` requests (rejects violations with `403`);
- Redacts all secrets, API keys, OIDC JWTs, and LCT wire tokens from every API response;
- Visually separates Static Configuration (persisted) vs. Dynamic Runtime State (live);
- Drives the real open-source Node.js `Pi` agent (`@mariozechner/pi-agent-core`), live human
  co-authorization `[Approve]` / `[Deny]` popups, stateless `DistributedAuditor` causal graph
  reconstruction, and instant subtree revocation.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import unquote, urlsplit

from lineage.common.crypto import redact_sensitive
from lineage.common.http_utils import HTTPRequestContext, ManagedHTTPService
from lineage.native.node_runtime import NativeDomainNode


_MAX_POST_BYTES = 512 * 1024
_EMBEDDED_LCT_RE = re.compile(r"\b(?:lct1|lctm1|lctmp1|lctco1)\.[A-Za-z0-9_-]+")
_EMBEDDED_JWS_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_EMBEDDED_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-proj-[A-Za-z0-9_-]{12,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,})\b"
)


def scrub_console_payload(obj: Any) -> Any:
    """Recursively redact sensitive keys AND embedded LCT/JWS/API-key strings."""
    cleaned = redact_sensitive(obj)
    return _scrub_strings(cleaned)


def _scrub_strings(val: Any) -> Any:
    if isinstance(val, str):
        s = _EMBEDDED_LCT_RE.sub("[REDACTED_LCT_TOKEN]", val)
        s = _EMBEDDED_JWS_RE.sub("[REDACTED_JWS]", s)
        s = _EMBEDDED_API_KEY_RE.sub("[REDACTED_API_KEY]", s)
        return s
    if isinstance(val, list):
        return [_scrub_strings(x) for x in val]
    if isinstance(val, dict):
        return {k: _scrub_strings(v) for k, v in val.items()}
    return val


def _base_security_headers(content_type: Optional[str] = None) -> Dict[str, str]:
    hdrs = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }
    if content_type:
        hdrs["Content-Type"] = content_type
    return hdrs


def _render_console_html(
    role: str,
    trust_domain: str,
    owner_sub: str,
    peer_console_links: Optional[Mapping[str, str]] = None,
) -> str:
    links_html = ""
    if peer_console_links:
        items = []
        for label, href in peer_console_links.items():
            raw_href = str(href).strip()
            if urlsplit(raw_href).scheme.lower() not in ("http", "https"):
                continue
            safe_lbl = html.escape(str(label), quote=True)
            safe_href = html.escape(raw_href, quote=True)
            items.append(
                f'<a class="nav-pill" href="{safe_href}" target="_blank" rel="noopener noreferrer">{safe_lbl}</a>'
            )
        links_html = "".join(items)

    safe_role = html.escape(role.upper(), quote=True)
    safe_td = html.escape(trust_domain, quote=True)
    safe_owner = html.escape(owner_sub, quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LCT Native Console — {safe_role} ({safe_td})</title>
<style>
  :root {{
    --bg: #0b1020; --panel: #131a2e; --panel2: #19223b; --border: #273459;
    --text: #e6ecf8; --muted: #93a3c7; --accent: #58a6ff; --green: #3fb950;
    --red: #f85149; --amber: #d29922; --purple: #bc8cff; --cyan: #39c5cf;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.45;
  }}
  header {{
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; padding: 14px 22px; background: var(--panel); border-bottom: 1px solid var(--border);
  }}
  .brand {{ display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }}
  .badge {{
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px;
    font-weight: 600; letter-spacing: .03em; border: 1px solid transparent;
  }}
  .b-static {{ background: rgba(188,140,255,.15); color: var(--purple); border-color: rgba(188,140,255,.35); }}
  .b-dynamic {{ background: rgba(57,197,207,.15); color: var(--cyan); border-color: rgba(57,197,207,.35); }}
  .b-ok {{ background: rgba(63,185,80,.15); color: var(--green); border-color: rgba(63,185,80,.4); }}
  .b-deny {{ background: rgba(248,81,73,.16); color: var(--red); border-color: rgba(248,81,73,.45); }}
  .b-warn {{ background: rgba(210,153,34,.18); color: var(--amber); border-color: rgba(210,153,34,.45); }}
  .nav-pill {{
    color: var(--accent); text-decoration: none; font-size: 12px; padding: 5px 10px;
    border: 1px solid var(--border); border-radius: 8px; background: var(--panel2);
  }}
  .nav-pill:hover {{ border-color: var(--accent); }}
  main {{ max-width: 1400px; margin: 0 auto; padding: 18px 22px 42px; display: grid; gap: 16px; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 16px; }}
  .card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px;
  }}
  .card h2 {{
    margin: 0 0 12px; font-size: 14px; display: flex; align-items: center;
    justify-content: space-between; gap: 8px; color: #fff;
  }}
  .kv {{ display: grid; grid-template-columns: 175px 1fr; gap: 6px 10px; font-size: 12.5px; }}
  .kv .k {{ color: var(--muted); }}
  .kv .v {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }}
  .chips {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 10px; }}
  .chip {{
    background: var(--panel2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px 10px; font-size: 12px; cursor: pointer;
  }}
  .chip:hover {{ border-color: var(--accent); color: var(--accent); }}
  textarea, input[type="text"], input[type="number"] {{
    width: 100%; background: #0d1426; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px 11px; font-size: 13px; font-family: inherit;
  }}
  button {{
    background: var(--accent); color: #081122; border: none; border-radius: 8px;
    padding: 8px 14px; font-weight: 700; font-size: 12.5px; cursor: pointer;
  }}
  button:disabled {{ opacity: .55; cursor: not-allowed; }}
  .btn-approve {{ background: var(--green); color: #06170b; }}
  .btn-deny {{ background: var(--red); color: #fff; }}
  .btn-sec {{ background: var(--panel2); color: var(--text); border: 1px solid var(--border); }}
  .row {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 10px; }}
  pre {{
    background: #090e1b; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px; overflow-x: auto; font-size: 12px; color: #cfe0ff; max-height: 300px;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .approval-box {{
    background: rgba(210,153,34,.08); border: 1px solid rgba(210,153,34,.55);
    border-radius: 10px; padding: 12px; margin-bottom: 10px;
  }}
  .approval-box.decided {{ background: var(--panel2); border-color: var(--border); opacity: .82; }}
  .trace-item {{
    background: var(--panel2); border-left: 3px solid var(--accent); border-radius: 6px;
    padding: 8px 10px; margin-bottom: 8px; font-size: 12px;
  }}
  .trace-item.deny {{ border-left-color: var(--red); }}
  .trace-item.allow {{ border-left-color: var(--green); }}
  .muted {{ color: var(--muted); font-size: 12px; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>LCT Native Zero-Docker Console</span>
    <span class="badge b-static">{safe_role}</span>
    <span class="badge b-dynamic">{safe_td}</span>
    <span class="muted">{safe_owner}</span>
  </div>
  <div class="row" style="margin-top:0">
    {links_html}
    <button class="btn-sec" onclick="refreshAll()">Refresh</button>
  </div>
</header>

<main>
  <!-- 1. Static vs Dynamic Architecture Split -->
  <div class="grid-2">
    <section class="card">
      <h2>
        <span>Static Configuration</span>
        <span class="badge b-static">STATIC · Persisted on Disk</span>
      </h2>
      <div id="static-kv" class="kv"><div class="muted">Loading...</div></div>
    </section>
    <section class="card">
      <h2>
        <span>Dynamic Runtime State</span>
        <span class="badge b-dynamic">DYNAMIC · Live / Ephemeral</span>
      </h2>
      <div id="dynamic-kv" class="kv"><div class="muted">Loading...</div></div>
    </section>
  </div>

  <!-- 2. Interactive Pi Chat + Live Human Approval Queue -->
  <div class="grid-2">
    <section class="card">
      <h2>
        <span>Interactive Open-Source Pi Agent Chat</span>
        <span class="badge b-ok" id="pi-badge">Real @mariozechner/pi-agent-core</span>
      </h2>
      <div class="chips">
        <button class="chip" type="button" onclick="fillPrompt(0)">1. Discover peers on org-platform.io</button>
        <button class="chip" type="button" onclick="fillPrompt(1)">2. Bob diagnostics (Live Human Co-Auth!)</button>
        <button class="chip" type="button" onclick="fillPrompt(2)">3. Unauthorized hr_salary_read (403 Block)</button>
      </div>
      <textarea id="chat-input" rows="3" placeholder="Ask Pi anything in natural language (e.g., Discover available peers and run Bob service diagnostics for INC-DEMO-1)..."></textarea>
      <div class="row">
        <label class="muted">Budget Cap ($) <input id="max-amount" type="number" value="700" style="width:90px;display:inline-block" /></label>
        <label class="muted"><input id="use-pi" type="checkbox" checked /> Use Real Node.js Pi</label>
        <button id="send-btn" onclick="sendChat()">Run via LCT Sidecar (mTLS 1.3)</button>
      </div>
      <div id="chat-status" class="muted" style="margin-top:10px"></div>
      <div id="chat-answer" style="margin-top:10px"></div>
      <div id="chat-trace" style="margin-top:10px"></div>
    </section>

    <section class="card">
      <h2>
        <span>Live Human Co-Authorization Approval Queue</span>
        <span class="badge b-warn" id="approval-count">0 pending</span>
      </h2>
      <p class="muted" style="margin-top:0">
        Remote requesters NEVER hold this domain's OIDC credential. Clicking <b>Approve</b> mints a fresh local RS256 owner OIDC token and signs a real <code>CoAuthorizedToken</code> via this domain's CA. Clicking <b>Deny</b> or timing out fails closed (<code>403 OWNER_CONSENT_DENIED</code>).
      </p>
      <div id="approvals-list"><div class="muted">No co-authorization requests yet.</div></div>
    </section>
  </div>

  <!-- 3. Discovered Peers on Neutral org-platform.io -->
  <section class="card">
    <h2>
      <span>Discovered Peers via Neutral Discovery Platform (org-platform.io · SQLite WAL)</span>
      <span class="badge b-dynamic" id="peer-count">0 peers</span>
    </h2>
    <table>
      <thead><tr><th>Name</th><th>SPIFFE ID</th><th>Trust Domain</th><th>Skills</th><th>mTLS Endpoint</th><th>Ver</th><th>TTL</th></tr></thead>
      <tbody id="peers-tbody"><tr><td colspan="7" class="muted">Waiting for discovery...</td></tr></tbody>
    </table>
  </section>

  <!-- 4. Cryptographic 3A Audit & Instant Revocation -->
  <div class="grid-2">
    <section class="card">
      <h2>
        <span>On-Demand Stateless DistributedAuditor &amp; Revocation</span>
        <span class="badge b-ok">Zero Central Audit Server</span>
      </h2>
      <div class="row" style="margin-top:0">
        <input id="audit-task-id" type="text" placeholder="task_id (auto-filled after chat)" style="flex:1" />
        <button onclick="runAudit()">Reconstruct Causal Graph</button>
        <button class="btn-deny" onclick="runRevoke()">Revoke Task</button>
      </div>
      <div id="audit-out" style="margin-top:10px"></div>
    </section>

    <section class="card">
      <h2>
        <span>Recent Local Signed Audit Events</span>
        <span class="badge b-dynamic">Per-Node Hash Chain</span>
      </h2>
      <div id="events-list" style="max-height:290px;overflow-y:auto"></div>
    </section>
  </div>
</main>

<script>
const SAMPLE_PROMPTS = [
  "Use discover_workspace_peers to list all healthy agents registered on the neutral org-platform.io discovery platform and summarize their skills and trust domains.",
  "Run call_peer_diagnostics for incident INC-M15-LIVE on Bob. If it returns 403 CROSS_PRINCIPAL_DENIED, call request_peer_owner_consent for peer bob with tools ['service_diag_read'] to trigger Bob's live human approval popup, then retry call_peer_diagnostics with the returned consent_handle.",
  "Attempt to call call_peer_private_tool for peer bob with tool_name 'hr_salary_read' and explain why LCT blocked it."
];
function fillPrompt(i) {{ document.getElementById('chat-input').value = SAMPLE_PROMPTS[i]; }}
function esc(s) {{ return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }}

function renderKV(elId, rows) {{
  const el = document.getElementById(elId);
  el.innerHTML = rows.map(([k, v]) => `<div class="k">${{esc(k)}}</div><div class="v">${{esc(v)}}</div>`).join('');
}}

async function refreshState() {{
  try {{
    const r = await fetch('/api/state');
    const data = await r.json();
    const sc = data.static_config || {{}};
    const ds = data.dynamic_state || {{}};
    const plat = sc.discovery_platform || {{}};
    const pi = sc.pi_agent_config || {{}};
    const piRun = ds.pi_process || {{}};

    document.getElementById('pi-badge').textContent = pi.enabled
      ? `Real @mariozechner/pi-agent-core ${{piRun.version || ''}} (PID ${{piRun.pid || '-'}})`
      : 'Python Workspace Assistant Mode';

    renderKV('static-kv', [
      ['Role / Trust Domain', `${{sc.role}} · ${{sc.trust_domain}}`],
      ['Own Trust Anchor', sc.own_trust_anchor || '-'],
      ['Pinned Peer Domains', Object.keys(sc.pinned_trust_anchors || {{}}).join(', ') || '(none)'],
      ['Discovery Platform', `${{plat.trust_domain}} · ${{plat.url || '(via descriptor)'}}`],
      ['Platform SPIFFE ID', plat.spiffe_id || '-'],
      ['Zero Alpha Directory', String(Boolean(plat.neutral_zero_alpha_dependency))],
      ['LLM Provider / Model', `${{pi.llm_model || '-'}} @ ${{pi.llm_base_url || '-'}}`],
      ['Pi Shell Tools Exposed', String(Boolean(pi.shell_tools_exposed))],
      ['Persistent Data Dir', sc.data_dir || '-'],
    ]);

    renderKV('dynamic-kv', [
      ['Runtime / OS / PID', `${{ds.runtime}} · ${{ds.os}} · PID ${{ds.pid}}`],
      ['Auto-Detected LAN IP', `${{ds.advertise_ip}} (${{ds.ip_detection_source}}, switches=${{ds.ip_changes_detected}})`],
      ['CA Seed Endpoint', ds.ca_seed_endpoint || '-'],
      ['CA Audit mTLS 1.3', ds.ca_audit_mtls_endpoint || '-'],
      ['Revocation mTLS 1.3', ds.revocation_mtls_endpoint || '-'],
      ['Active Trusted Domains', (ds.trusted_domains || []).join(', ')],
      ['Descriptor Version', String(ds.descriptor_version || 0)],
      ['Local Workloads', (ds.active_workloads || []).map(w => `${{w.name}} (SVID TTL ${{w.svid_expires_in_sec}}s)`).join(' ; ')],
      ['Uptime', `${{ds.uptime_sec}}s`],
    ]);

    const peers = data.discovered_peers || [];
    document.getElementById('peer-count').textContent = `${{peers.length}} verified peers`;
    const tb = document.getElementById('peers-tbody');
    if (!peers.length) {{
      tb.innerHTML = '<tr><td colspan="7" class="muted">No peers discovered yet.</td></tr>';
    }} else {{
      tb.innerHTML = peers.map(p => `<tr>
        <td><b>${{esc(p.name)}}</b></td>
        <td class="mono">${{esc(p.spiffe_id)}}</td>
        <td>${{esc(p.trust_domain)}}</td>
        <td class="mono">${{esc((p.skills||[]).join(', '))}}</td>
        <td class="mono">${{esc(p.endpoint)}}</td>
        <td>${{esc(p.version)}}</td>
        <td>${{esc(p.ttl_remaining_sec)}}s</td>
      </tr>`).join('');
    }}

    const evs = data.recent_events || [];
    const evEl = document.getElementById('events-list');
    if (!evs.length) {{
      evEl.innerHTML = '<div class="muted">No signed audit events recorded yet.</div>';
    }} else {{
      evEl.innerHTML = evs.slice(0, 25).map(e => {{
        const cls = String(e.decision||'').startsWith('DENY') ? 'deny' : 'allow';
        return `<div class="trace-item ${{cls}}">
          <div><b>${{esc(e.event_type)}}</b> · <span class="badge ${{cls==='deny'?'b-deny':'b-ok'}}">${{esc(e.decision)}}</span>
          ${{e.error_code ? `<span class="badge b-deny">${{esc(e.error_code)}}</span>` : ''}}</div>
          <div class="mono muted">task=${{esc(e.task_id)}} · path=${{esc(e.lineage_path)}} · node=${{esc(e.node_spiffe_id)}}</div>
        </div>`;
      }}).join('');
    }}
  }} catch (err) {{
    console.error(err);
  }}
}}

async function refreshApprovals() {{
  try {{
    const r = await fetch('/api/approvals');
    const data = await r.json();
    const list = data.approvals || [];
    const pending = list.filter(x => x.status === 'pending');
    document.getElementById('approval-count').textContent = `${{pending.length}} pending`;
    const el = document.getElementById('approvals-list');
    if (!list.length) {{
      el.innerHTML = '<div class="muted">No co-authorization requests yet.</div>';
      return;
    }}
    el.innerHTML = list.map(a => {{
      const isP = a.status === 'pending';
      const badgeCls = a.status === 'approved' ? 'b-ok' : (a.status === 'pending' ? 'b-warn' : 'b-deny');
      return `<div class="approval-box ${{isP ? '' : 'decided'}}">
        <div class="row" style="margin-top:0;justify-content:space-between">
          <b>${{esc(a.req_id)}}</b>
          <span class="badge ${{badgeCls}}">${{esc(a.status.toUpperCase())}}${{isP ? ` (${{a.remaining_sec}}s)` : ''}}</span>
        </div>
        <div class="mono" style="font-size:12px;margin-top:6px">
          Requester: <b>${{esc(a.requester_sub)}}</b> &rarr; Owner: <b>${{esc(a.owner_sub)}}</b><br/>
          Task: ${{esc(a.task_id)}}<br/>
          Delegate: ${{esc(a.delegate_spiffe_id)}}<br/>
          Tools: <b>${{esc((a.requested_tools||[]).join(', '))}}</b> (max_calls=${{esc(a.max_calls)}})
        </div>
        ${{isP ? `<div class="row">
          <button class="btn-approve" data-req-id="${{esc(a.req_id)}}" data-approve="true">Approve &amp; Sign via Domain CA</button>
          <button class="btn-deny" data-req-id="${{esc(a.req_id)}}" data-approve="false">Deny (403)</button>
        </div>` : `<div class="muted" style="margin-top:6px">${{esc(a.reason)}}</div>`}}
      </div>`;
    }}).join('');
    el.querySelectorAll('button[data-req-id]').forEach(btn => {{
      btn.addEventListener('click', () => decideApproval(btn.dataset.reqId, btn.dataset.approve === 'true'));
    }});
  }} catch (err) {{
    console.error(err);
  }}
}}

async function decideApproval(reqId, approve) {{
  const r = await fetch(`/api/approvals/${{encodeURIComponent(reqId)}}/decide`, {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ approve, reason: approve ? 'Approved via Native Console' : 'Denied via Native Console' }})
  }});
  await refreshApprovals();
  await refreshState();
}}

async function sendChat() {{
  const msg = document.getElementById('chat-input').value.trim();
  if (!msg) return;
  const btn = document.getElementById('send-btn');
  const st = document.getElementById('chat-status');
  const ans = document.getElementById('chat-answer');
  const tr = document.getElementById('chat-trace');
  btn.disabled = true;
  st.textContent = 'Running real Pi reasoning + mTLS 1.3 + LCT Sidecar enforcement (if co-auth requested, check Approval Queue)...';
  ans.innerHTML = ''; tr.innerHTML = '';
  try {{
    const r = await fetch('/api/chat', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{
        message: msg,
        max_amount: Number(document.getElementById('max-amount').value || 700),
        use_pi: document.getElementById('use-pi').checked
      }})
    }});
    const data = await r.json();
    if (data.task_id) document.getElementById('audit-task-id').value = data.task_id;
    const tm = data.timing_ms || {{}};
    st.innerHTML = `HTTP <b>${{esc(data.http_status)}}</b> · task=<span class="mono">${{esc(data.task_id)}}</span> · runtime=${{esc(data.runtime)}} · total=${{esc(tm.total_e2e_ms)}}ms (LLM=${{esc(tm.llm_react_ms ?? '-')}}ms, Sidecar=${{esc(tm.sidecar_lct_ms ?? '-')}}ms)`;
    ans.innerHTML = `<pre>${{esc(data.answer || JSON.stringify(data, null, 2))}}</pre>`;
    const calls = data.tool_calls_trace || [];
    if (calls.length) {{
      tr.innerHTML = '<b>Live Cryptographic Tool Trace</b>' + calls.map(c => {{
        const deny = String(c.lct_decision||'').startsWith('DENY') || Number(c.http_status) >= 400;
        return `<div class="trace-item ${{deny?'deny':'allow'}}">
          <div><b>#${{esc(c.seq)}} ${{esc(c.tool_name)}}</b> · <span class="badge ${{deny?'b-deny':'b-ok'}}">${{esc(c.lct_decision)}} (HTTP ${{esc(c.http_status)}})</span> · ${{esc(c.sidecar_latency_ms)}}ms</div>
          <div class="mono muted">args=${{esc(JSON.stringify(c.arguments || {{}}))}}</div>
        </div>`;
      }}).join('');
    }}
  }} catch (err) {{
    st.textContent = 'Request failed: ' + err;
  }} finally {{
    btn.disabled = false;
    refreshAll();
  }}
}}

async function runAudit() {{
  const tid = document.getElementById('audit-task-id').value.trim();
  if (!tid) return;
  const out = document.getElementById('audit-out');
  out.innerHTML = '<div class="muted">Pulling signed per-node audit streams over mTLS 1.3...</div>';
  const r = await fetch('/api/audit', {{
    method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ task_id: tid }})
  }});
  const data = await r.json();
  const ok = Boolean(data.reconstructed_complete);
  out.innerHTML = `<div style="margin-bottom:6px">
    <span class="badge ${{ok?'b-ok':'b-deny'}}">reconstructed_complete=${{ok}}</span>
    <span class="badge b-dynamic">entries=${{esc(data.entry_count)}} · nodes=${{esc((data.queried_nodes||[]).length)}} · ${{esc(data.pull_latency_ms)}}ms</span>
  </div><pre>${{esc(JSON.stringify(data, null, 2))}}</pre>`;
}}

async function runRevoke() {{
  const tid = document.getElementById('audit-task-id').value.trim();
  if (!tid) return;
  const out = document.getElementById('audit-out');
  const r = await fetch('/api/revoke', {{
    method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ task_id: tid }})
  }});
  const data = await r.json();
  out.innerHTML = `<pre>${{esc(JSON.stringify(data, null, 2))}}</pre>`;
  refreshAll();
}}

function refreshAll() {{ refreshState(); refreshApprovals(); }}
refreshAll();
setInterval(refreshApprovals, 1200);
setInterval(refreshState, 4000);
</script>
</body>
</html>
"""


class NativeConsoleServer:
    """Built-in interactive Web Console bound strictly to `127.0.0.1:<port>`."""

    def __init__(
        self,
        node: NativeDomainNode,
        *,
        port: int = 8888,
        host: str = "127.0.0.1",
        peer_console_links: Optional[Mapping[str, str]] = None,
    ) -> None:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError(
                f"NativeConsoleServer must bind strictly to 127.0.0.1 loopback (got {host!r})"
            )
        self.node = node
        self.host = "127.0.0.1"
        self.requested_port = int(port)
        self.peer_console_links = dict(peer_console_links or {})
        self._http = ManagedHTTPService(
            service_name=f"lct-native-console-{node.role}",
            dispatcher=self._dispatch,
            host=self.host,
            port=self.requested_port,
        )

    @property
    def port(self) -> int:
        return self._http.port

    @property
    def base_url(self) -> str:
        return self._http.base_url

    def start(self) -> str:
        return self._http.start()

    def stop(self) -> None:
        self._http.stop()

    def _is_allowed_host(self, req: HTTPRequestContext) -> bool:
        host_hdr = req.header("Host")
        if host_hdr is None:
            return True
        norm = host_hdr.strip().lower()
        allowed = {
            f"127.0.0.1:{self._http.port}",
            f"localhost:{self._http.port}",
            "127.0.0.1",
            "localhost",
        }
        return norm in allowed

    def _is_allowed_fetch_site(self, req: HTTPRequestContext) -> bool:
        sfs = (req.header("Sec-Fetch-Site") or "").strip().lower()
        if not sfs:
            return True
        return sfs in ("same-origin", "none")

    def _is_allowed_origin(self, req: HTTPRequestContext) -> bool:
        origin = (req.header("Origin") or "").strip()
        if not origin:
            return True
        allowed = {
            f"http://127.0.0.1:{self._http.port}",
            f"http://localhost:{self._http.port}",
        }
        return origin.rstrip("/") in allowed

    def _dispatch(self, req: HTTPRequestContext) -> Tuple[int, Any, Dict[str, str]]:
        sec_hdrs = _base_security_headers()

        if not self._is_allowed_host(req):
            return (
                403,
                {
                    "error": "invalid_host_header",
                    "detail": "DNS-rebinding protection: Host header must be 127.0.0.1 or localhost",
                },
                sec_hdrs,
            )

        if not self._is_allowed_fetch_site(req):
            return (
                403,
                {
                    "error": "cross_site_fetch_forbidden",
                    "detail": "Cross-site requests to localhost Native Console are blocked",
                },
                sec_hdrs,
            )

        if req.method == "POST":
            if len(req.body) > _MAX_POST_BYTES:
                return 413, {"error": "payload_too_large", "max_bytes": _MAX_POST_BYTES}, sec_hdrs
            if not self._is_allowed_origin(req):
                return (
                    403,
                    {
                        "error": "cross_origin_forbidden",
                        "detail": "Cross-origin POST requests to localhost Native Console are blocked",
                    },
                    sec_hdrs,
                )

        if req.method == "GET" and req.path == "/healthz":
            return (
                200,
                {
                    "status": "ok",
                    "role": self.node.role,
                    "trust_domain": self.node.trust_domain,
                },
                sec_hdrs,
            )

        if req.method == "GET" and req.path in ("/", "/index.html"):
            html = _render_console_html(
                role=self.node.role,
                trust_domain=self.node.trust_domain,
                owner_sub=self.node.owner_sub,
                peer_console_links=self.peer_console_links,
            )
            return 200, html, _base_security_headers("text/html; charset=utf-8")

        if req.method == "GET" and req.path == "/api/state":
            return 200, scrub_console_payload(self.node.get_state_snapshot()), sec_hdrs

        if req.method == "GET" and req.path == "/api/approvals":
            return (
                200,
                scrub_console_payload(
                    {
                        "role": self.node.role,
                        "trust_domain": self.node.trust_domain,
                        "owner_sub": self.node.owner_sub,
                        "interactive_approval": self.node.interactive_approval,
                        "approvals": self.node.approval_queue.list_requests(),
                    }
                ),
                sec_hdrs,
            )

        if req.method == "POST" and req.path.startswith("/api/approvals/") and req.path.endswith("/decide"):
            req_id = unquote(req.path[len("/api/approvals/") : -len("/decide")]).strip("/")
            try:
                body = req.json()
            except Exception:
                return 400, {"error": "malformed_json"}, sec_hdrs
            if not isinstance(body, Mapping) or "approve" not in body:
                return 400, {"error": "missing_approve_boolean"}, sec_hdrs
            approve_flag = bool(body.get("approve"))
            reason = str(body.get("reason") or "").strip()
            try:
                decided = self.node.approval_queue.decide(
                    req_id, approve=approve_flag, reason=reason
                )
            except KeyError:
                return 404, {"error": "approval_request_not_found", "req_id": req_id}, sec_hdrs
            return 200, scrub_console_payload(decided), sec_hdrs

        if req.method == "POST" and req.path == "/api/chat":
            try:
                body = req.json()
            except Exception:
                return 400, {"error": "malformed_json"}, sec_hdrs
            if not isinstance(body, Mapping):
                return 400, {"error": "invalid_body"}, sec_hdrs
            msg = str(body.get("message") or body.get("prompt") or "").strip()
            if not msg:
                return 400, {"error": "missing_message"}, sec_hdrs
            try:
                max_amt = float(body.get("max_amount", 700.0))
            except (TypeError, ValueError):
                return 400, {"error": "invalid_max_amount"}, sec_hdrs
            use_pi_val = body.get("use_pi")
            use_pi_opt = None if use_pi_val is None else bool(use_pi_val)
            raw_tools = body.get("tools")
            tools_opt = (
                [str(t).strip() for t in raw_tools if str(t).strip()]
                if isinstance(raw_tools, list)
                else None
            )
            extra = body.get("data") if isinstance(body.get("data"), Mapping) else None
            try:
                res = self.node.run_interactive_chat(
                    msg,
                    use_pi=use_pi_opt,
                    max_amount=max_amt,
                    task_id=(str(body["task_id"]).strip() if body.get("task_id") else None),
                    tools=tools_opt,
                    extra_data=extra,
                )
            except Exception as exc:
                return (
                    500,
                    scrub_console_payload({"ok": False, "error": "chat_failed", "detail": str(exc)}),
                    sec_hdrs,
                )
            return 200, scrub_console_payload(res), sec_hdrs

        if req.method == "POST" and req.path == "/api/audit":
            try:
                body = req.json()
            except Exception:
                return 400, {"error": "malformed_json"}, sec_hdrs
            tid = str((body or {}).get("task_id") or "").strip() if isinstance(body, Mapping) else ""
            if not tid:
                return 400, {"error": "missing_task_id"}, sec_hdrs
            try:
                rep = self.node.run_distributed_audit(tid)
            except Exception as exc:
                return 500, scrub_console_payload({"error": "audit_failed", "detail": str(exc)}), sec_hdrs
            return 200, scrub_console_payload(rep), sec_hdrs

        if req.method == "POST" and req.path == "/api/revoke":
            try:
                body = req.json()
            except Exception:
                return 400, {"error": "malformed_json"}, sec_hdrs
            tid = str((body or {}).get("task_id") or "").strip() if isinstance(body, Mapping) else ""
            if not tid:
                return 400, {"error": "missing_task_id"}, sec_hdrs
            reason = str((body or {}).get("reason") or "operator_console_revocation").strip()
            try:
                out = self.node.revoke_task(tid, reason=reason)
            except Exception as exc:
                return 500, scrub_console_payload({"error": "revoke_failed", "detail": str(exc)}), sec_hdrs
            return 200, scrub_console_payload(out), sec_hdrs

        return 404, {"error": "route_not_found", "path": req.path}, sec_hdrs


__all__ = ["NativeConsoleServer", "scrub_console_payload"]
