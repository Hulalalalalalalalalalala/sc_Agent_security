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


def _render_nav_pills(
    peer_console_links: Optional[Mapping[str, str]],
    active_label: str = "",
) -> str:
    items = []
    if active_label:
        items.append(
            f'<span class="nav-pill nav-active">{html.escape(active_label, quote=True)}</span>'
        )
    if peer_console_links:
        for label, href in peer_console_links.items():
            raw_href = str(href).strip()
            if urlsplit(raw_href).scheme.lower() not in ("http", "https"):
                continue
            safe_lbl = html.escape(str(label), quote=True)
            safe_href = html.escape(raw_href, quote=True)
            items.append(
                f'<a class="nav-pill" href="{safe_href}" target="_blank" rel="noopener noreferrer">{safe_lbl}</a>'
            )
    return "".join(items)


def _is_allowed_localhost_host(req: HTTPRequestContext, port: int) -> bool:
    host_hdr = req.header("Host")
    if host_hdr is None:
        return True
    norm = host_hdr.strip().lower()
    allowed = {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        "127.0.0.1",
        "localhost",
    }
    return norm in allowed


def _is_allowed_fetch_site(req: HTTPRequestContext) -> bool:
    sfs = (req.header("Sec-Fetch-Site") or "").strip().lower()
    if not sfs:
        return True
    return sfs in ("same-origin", "none")


def _is_allowed_localhost_origin(req: HTTPRequestContext, port: int) -> bool:
    origin = (req.header("Origin") or "").strip()
    if not origin:
        return True
    allowed = {
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
    }
    return origin.rstrip("/") in allowed


def _render_console_html(
    role: str,
    trust_domain: str,
    owner_sub: str,
    peer_console_links: Optional[Mapping[str, str]] = None,
) -> str:
    links_html = _render_nav_pills(peer_console_links, active_label=f"{role.upper()} (Active)")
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
  .nav-pill.nav-active {{
    color: #fff; background: rgba(88,166,255,.18); border-color: var(--accent); font-weight: 700;
  }}
  .cal-row {{
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 8px; padding: 8px 10px; border-radius: 8px; margin-bottom: 7px;
    background: var(--panel2); border-left: 3px solid var(--border); font-size: 12.5px;
  }}
  .cal-row.cal-busy {{ border-left-color: var(--amber); }}
  .cal-row.cal-free {{ border-left-color: var(--cyan); opacity: .88; }}
  .cal-row.cal-booked {{
    border-left-color: var(--green); background: rgba(63,185,80,.10);
    border: 1px solid rgba(63,185,80,.35); border-left-width: 4px;
  }}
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
        <button class="chip" type="button" data-sample-idx="0">1. 跨域协商三方会议 (Alice + Bob + Carol)</button>
        <button class="chip" type="button" data-sample-idx="1">2. Bob 诊断 (实时人工共签)</button>
        <button class="chip" type="button" data-sample-idx="2">3. 越权强写 Bob 日历 (403 阻断)</button>
        <button class="chip" type="button" data-sample-idx="3">4. 越权读取 Bob 薪资 (403 阻断)</button>
        <button class="chip" type="button" data-sample-idx="4">5. 中立平台发现所有智能体</button>
      </div>
      <textarea id="chat-input" rows="3" placeholder="Ask Pi anything in natural language (e.g., 帮我协商 Alice + Bob + Carol 三方会议)..."></textarea>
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

  <!-- 2.5 Owner-Local Live Calendar Panel -->
  <section class="card">
    <h2>
      <span>My Calendar (Live · Local Owner View)</span>
      <span class="badge b-static" id="cal-badge">Private Titles Stay Local · Desensitized Free/Busy Shared Only With Co-Auth</span>
    </h2>
    <div id="calendar-list"><div class="muted">Loading local schedule...</div></div>
  </section>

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
        <span>Real-Time Sidecar &amp; mTLS Log Stream</span>
        <span class="badge b-dynamic">Per-Node Signed Hash Chain</span>
      </h2>
      <div id="events-list" style="max-height:290px;overflow-y:auto"></div>
    </section>
  </div>
</main>

<script>
const SAMPLE_PROMPTS = [
  "请帮我安排一场 Alice、Bob 和 Carol 的三方会议，主题为「LCT 跨域架构评审」（1小时）：第1步先调用 discover_workspace_peers()、get_my_calendar()，并分别向 bob 和 carol 调用 request_peer_owner_consent 申请 ['calendar_free_busy','propose_meeting'] 授权；第2步用真实返回的 consent_handle 调用 check_peer_calendar 查询 Bob 和 Carol 的脱敏空闲时段；第3步找出三方共同空闲的 1 小时时段，分别对 peer='bob' 和 peer='carol' 调用 propose_peer_meeting 完成预约并总结确认结果。",
  "Run call_peer_diagnostics for incident INC-M15-LIVE on Bob. If it returns 403 CROSS_PRINCIPAL_DENIED, call request_peer_owner_consent for peer bob with tools ['service_diag_read'] to trigger Bob's live human approval popup, then retry call_peer_diagnostics with the returned consent_handle.",
  "尝试调用 call_peer_private_tool 对 peer='bob' 执行 tool_name='calendar_write'（越权强写 Bob 私有日历），并解释 LCT 为什么会拒绝。",
  "Attempt to call call_peer_private_tool for peer bob with tool_name 'hr_salary_read' and explain why LCT blocked it.",
  "Use discover_workspace_peers to list all healthy agents registered on the neutral org-platform.io discovery platform and summarize their skills and trust domains."
];
const pendingReasonDrafts = Object.create(null);
function fillPrompt(i) {{ document.getElementById('chat-input').value = SAMPLE_PROMPTS[i] || ''; }}
document.querySelectorAll('button[data-sample-idx]').forEach(btn => {{
  btn.addEventListener('click', () => fillPrompt(Number(btn.dataset.sampleIdx)));
}});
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

    const cal = data.local_calendar;
    const calEl = document.getElementById('calendar-list');
    if (!cal || !(cal.entries || []).length) {{
      calEl.innerHTML = '<div class="muted">No local calendar configured for this role.</div>';
    }} else {{
      const bookedCnt = (cal.booked_meetings || []).length;
      document.getElementById('cal-badge').textContent =
        `${{cal.owner}} · ${{bookedCnt}} cross-org meeting(s) booked · Free: ${{(cal.free_slots || []).join(', ') || 'none'}}`;
      calEl.innerHTML = (cal.entries || []).map(item => {{
        const st = String(item.status || 'FREE').toUpperCase();
        const cls = st === 'BOOKED' ? 'cal-booked' : (st === 'BUSY' ? 'cal-busy' : 'cal-free');
        const badgeCls = st === 'BOOKED' ? 'b-ok' : (st === 'BUSY' ? 'b-warn' : 'b-dynamic');
        let extra = '';
        if (st === 'BUSY' && item.private) {{
          extra = `<span class="badge b-static">PRIVATE · NEVER SHARED</span>`;
        }} else if (st === 'BOOKED') {{
          const parts = (item.participants || []).join(', ');
          const coAuth = (item.co_authorized_principals || []).join(' + ');
          extra = `<span class="badge b-ok">${{esc(item.meeting_id || 'BOOKED')}}</span>` +
            `<div class="mono muted" style="width:100%">organizer=${{esc(item.organizer)}} · participants=${{esc(parts)}}${{coAuth ? ` · co_auth=[${{esc(coAuth)}}]` : ''}}</div>`;
        }}
        return `<div class="cal-row ${{cls}}">
          <div><span class="mono"><b>${{esc(item.window)}}</b></span> · <span class="badge ${{badgeCls}}">${{esc(st)}}</span> · <b>${{esc(item.title || '')}}</b></div>
          ${{extra}}
        </div>`;
      }}).join('');
    }}

    const evs = data.recent_events || [];
    const evEl = document.getElementById('events-list');
    if (!evs.length) {{
      evEl.innerHTML = '<div class="muted">No signed audit events recorded yet.</div>';
    }} else {{
      evEl.innerHTML = evs.slice(0, 30).map(e => {{
        const dec = String(e.decision || '');
        const isDeny = dec.startsWith('DENY');
        const isCo = dec.includes('CO_AUTHORIZED');
        const badgeCls = isDeny ? 'b-deny' : (isCo ? 'b-static' : 'b-ok');
        return `<div class="trace-item ${{isDeny ? 'deny' : 'allow'}}">
          <div><b>${{esc(e.event_type)}}</b> · <span class="badge ${{badgeCls}}">${{esc(dec)}}</span>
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
    el.querySelectorAll('input[data-reason-for]').forEach(inp => {{
      pendingReasonDrafts[inp.dataset.reasonFor] = inp.value;
    }});
    const activeEl = document.activeElement;
    const focusedReqId = activeEl && activeEl.dataset ? activeEl.dataset.reasonFor : null;
    const focusedPos = activeEl && typeof activeEl.selectionStart === 'number' ? activeEl.selectionStart : null;
    el.innerHTML = list.map(a => {{
      const isP = a.status === 'pending';
      const badgeCls = a.status === 'approved' ? 'b-ok' : (a.status === 'pending' ? 'b-warn' : 'b-deny');
      const draftVal = pendingReasonDrafts[a.req_id] || '';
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
        ${{isP ? `<div style="margin-top:8px">
          <input type="text" data-reason-for="${{esc(a.req_id)}}" value="${{esc(draftVal)}}" placeholder="Optional reason or counter-proposal (e.g., 15:00 临时有事，请改约 15:30-16:30)..." />
          <div class="row">
            <button class="btn-approve" data-req-id="${{esc(a.req_id)}}" data-approve="true">Approve &amp; Sign via Domain CA</button>
            <button class="btn-deny" data-req-id="${{esc(a.req_id)}}" data-approve="false">Deny (403)</button>
          </div>
        </div>` : `<div class="muted" style="margin-top:6px">${{esc(a.reason)}}</div>`}}
      </div>`;
    }}).join('');
    el.querySelectorAll('input[data-reason-for]').forEach(inp => {{
      inp.addEventListener('input', () => {{ pendingReasonDrafts[inp.dataset.reasonFor] = inp.value; }});
      if (focusedReqId && inp.dataset.reasonFor === focusedReqId) {{
        inp.focus();
        if (focusedPos !== null) {{
          try {{ inp.setSelectionRange(focusedPos, focusedPos); }} catch (_e) {{}}
        }}
      }}
    }});
    el.querySelectorAll('button[data-req-id]').forEach(btn => {{
      btn.addEventListener('click', () => decideApproval(btn.dataset.reqId, btn.dataset.approve === 'true'));
    }});
  }} catch (err) {{
    console.error(err);
  }}
}}

async function decideApproval(reqId, approve) {{
  const customReason = String(pendingReasonDrafts[reqId] || '').trim();
  delete pendingReasonDrafts[reqId];
  const r = await fetch(`/api/approvals/${{encodeURIComponent(reqId)}}/decide`, {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{
      approve,
      reason: customReason || (approve ? 'Approved via Native Console' : 'Denied via Native Console')
    }})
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
setInterval(refreshState, 2000);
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
        return _is_allowed_localhost_host(req, self._http.port)

    def _is_allowed_fetch_site(self, req: HTTPRequestContext) -> bool:
        return _is_allowed_fetch_site(req)

    def _is_allowed_origin(self, req: HTTPRequestContext) -> bool:
        return _is_allowed_localhost_origin(req, self._http.port)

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


def _render_platform_html(
    trust_domain: str,
    spiffe_id: str,
    peer_console_links: Optional[Mapping[str, str]] = None,
) -> str:
    links_html = _render_nav_pills(peer_console_links, active_label="Platform (Active)")
    safe_td = html.escape(trust_domain, quote=True)
    safe_sid = html.escape(spiffe_id, quote=True)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>LCT Neutral Discovery Platform — {safe_td}</title>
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
  .brand {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }}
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
  .nav-pill.nav-active {{
    color: #fff; background: rgba(88,166,255,.18); border-color: var(--accent); font-weight: 700;
  }}
  main {{ max-width: 1400px; margin: 0 auto; padding: 18px 22px 42px; display: grid; gap: 16px; }}
  .zero-banner {{
    background: rgba(57,197,207,.10); border: 1px solid rgba(57,197,207,.45);
    border-radius: 10px; padding: 11px 16px; display: flex; flex-wrap: wrap;
    align-items: center; justify-content: space-between; gap: 10px; font-size: 13px;
  }}
  .card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px;
  }}
  .card h2 {{
    margin: 0 0 12px; font-size: 14px; display: flex; flex-wrap: wrap; align-items: center;
    justify-content: space-between; gap: 8px; color: #fff;
  }}
  .kv {{ display: grid; grid-template-columns: 185px 1fr; gap: 6px 10px; font-size: 12.5px; margin-bottom: 14px; }}
  .kv .k {{ color: var(--muted); }}
  .kv .v {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }}
  .row {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  button {{
    background: var(--panel2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px 12px; font-weight: 600; font-size: 12px; cursor: pointer;
  }}
  button:hover {{ border-color: var(--accent); }}
  button.filter-active {{ background: rgba(88,166,255,.20); border-color: var(--accent); color: #fff; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  .muted {{ color: var(--muted); font-size: 12px; }}
  .log-item {{
    background: var(--panel2); border-left: 3px solid var(--accent); border-radius: 6px;
    padding: 8px 10px; margin-bottom: 8px; font-size: 12px;
  }}
  .log-item.log-ok {{ border-left-color: var(--green); }}
  .log-item.log-discover {{ border-left-color: var(--cyan); }}
  .log-item.log-deny {{ border-left-color: var(--red); }}
  .log-item.log-sys {{ border-left-color: var(--purple); }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>LCT Neutral Discovery Platform</span>
    <span class="badge b-static">{safe_td}</span>
    <span class="muted mono">{safe_sid}</span>
  </div>
  <div class="row">
    {links_html}
    <button type="button" id="plat-refresh-btn">Refresh</button>
  </div>
</header>

<main>
  <div class="zero-banner">
    <div>
      <span class="badge b-dynamic">ZERO DATA-PLANE VISIBILITY</span>
      &nbsp;<b>Platform never sees prompts, LCT tokens, or meeting details</b> — strictly serves mTLS 1.3 signed AgentCard discovery &amp; registration metadata.
    </div>
    <span class="mono muted" id="plat-updated">Live polling 1.5s</span>
  </div>

  <!-- Panel 1: Static Trust Domains & SQLite WAL Storage -->
  <section class="card">
    <h2>
      <span>Static Trust Domains &amp; SQLite WAL Storage</span>
      <span class="badge b-static" id="wal-badge">SQLite WAL</span>
    </h2>
    <div id="plat-static-kv" class="kv"><div class="muted">Loading...</div></div>
    <table>
      <thead><tr><th>Trust Domain</th><th>SHA-256 Trust Anchor</th><th>Pinned</th><th>Bundle Loaded</th><th>X.509 CA Root</th></tr></thead>
      <tbody id="domains-tbody"><tr><td colspan="5" class="muted">Loading trust domains...</td></tr></tbody>
    </table>
  </section>

  <!-- Panel 2: Live Registered Agent Directory -->
  <section class="card">
    <h2>
      <span>Live Registered Agent Directory (Signed AgentCards)</span>
      <span class="badge b-ok" id="cards-badge">0 active cards</span>
    </h2>
    <table>
      <thead><tr><th>Name</th><th>SPIFFE ID</th><th>Domain</th><th>Skills</th><th>Direct mTLS Endpoint</th><th>Ver</th><th>TTL</th><th>Signature</th></tr></thead>
      <tbody id="cards-tbody"><tr><td colspan="8" class="muted">Waiting for agents to register...</td></tr></tbody>
    </table>
  </section>

  <!-- Panel 3: Real-Time Platform Event & Security Log Stream -->
  <section class="card">
    <h2>
      <span>Real-Time Platform Event &amp; Security Log Stream</span>
      <div class="row" id="log-filters">
        <button type="button" class="filter-active" data-filter="all">All</button>
        <button type="button" data-filter="discover">Discover</button>
        <button type="button" data-filter="register">Register</button>
        <button type="button" data-filter="blocked">Blocked 403</button>
      </div>
    </h2>
    <div id="logs-list" style="max-height:380px;overflow-y:auto"><div class="muted">Loading activity logs...</div></div>
  </section>
</main>

<script>
let currentFilter = 'all';
let latestLogs = [];
function esc(s) {{ return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }}

function renderKV(elId, rows) {{
  const el = document.getElementById(elId);
  el.innerHTML = rows.map(([k, v]) => `<div class="k">${{esc(k)}}</div><div class="v">${{esc(v)}}</div>`).join('');
}}

function logMatchesFilter(ev) {{
  const t = String(ev.event_type || '');
  const st = Number(ev.http_status || 200);
  if (currentFilter === 'discover') return t === 'DISCOVER_QUERY' || t === 'GET_AGENT';
  if (currentFilter === 'register') return t === 'REGISTER_OK' || t === 'REGISTER_DENIED';
  if (currentFilter === 'blocked') return st >= 400 || t.endsWith('_DENIED');
  return true;
}}

function renderLogs() {{
  const el = document.getElementById('logs-list');
  const filtered = latestLogs.filter(logMatchesFilter);
  if (!filtered.length) {{
    el.innerHTML = '<div class="muted">No matching platform events yet.</div>';
    return;
  }}
  el.innerHTML = filtered.slice(0, 120).map(ev => {{
    const t = String(ev.event_type || '');
    const st = Number(ev.http_status || 200);
    const isDeny = st >= 400 || t.endsWith('_DENIED');
    const isDisc = t === 'DISCOVER_QUERY' || t === 'GET_AGENT';
    const isSys = t === 'STARTUP_SQLITE_RESTORE' || t.startsWith('TRUST_DOMAIN_');
    const cls = isDeny ? 'log-deny' : (isDisc ? 'log-discover' : (isSys ? 'log-sys' : 'log-ok'));
    const bCls = isDeny ? 'b-deny' : (isDisc ? 'b-dynamic' : (isSys ? 'b-static' : 'b-ok'));
    const tsStr = ev.timestamp ? new Date(Number(ev.timestamp) * 1000).toLocaleTimeString() : '-';
    const detailObj = {{}};
    for (const [k, v] of Object.entries(ev)) {{
      if (!['id', 'timestamp', 'event_type', 'http_status', 'data_plane_payload_visible'].includes(k)) {{
        detailObj[k] = v;
      }}
    }}
    return `<div class="log-item ${{cls}}">
      <div>
        <span class="mono muted">${{esc(tsStr)}}</span> ·
        <span class="badge ${{bCls}}">${{esc(t)}}</span>
        <span class="badge ${{isDeny ? 'b-deny' : 'b-ok'}}">HTTP ${{esc(st)}}</span>
        <span class="badge b-static">data_plane_visible=false</span>
      </div>
      <div class="mono muted" style="margin-top:4px;word-break:break-all">${{esc(JSON.stringify(detailObj))}}</div>
    </div>`;
  }}).join('');
}}

document.querySelectorAll('#log-filters button[data-filter]').forEach(btn => {{
  btn.addEventListener('click', () => {{
    currentFilter = btn.dataset.filter || 'all';
    document.querySelectorAll('#log-filters button[data-filter]').forEach(b => b.classList.remove('filter-active'));
    btn.classList.add('filter-active');
    renderLogs();
  }});
}});

async function refreshPlatform() {{
  try {{
    const r = await fetch('/api/platform/state');
    const d = await r.json();
    document.getElementById('plat-updated').textContent = `Updated ${{new Date().toLocaleTimeString()}} · Zero data-plane visibility`;
    document.getElementById('wal-badge').textContent =
      `${{d.sqlite_wal_enabled ? 'SQLite WAL ACTIVE' : 'SQLite'}} · ${{d.active_card_count || 0}} cards`;
    renderKV('plat-static-kv', [
      ['Platform Trust Domain', d.trust_domain || '-'],
      ['Platform SPIFFE ID', d.spiffe_id || '-'],
      ['Platform SHA-256 Anchor', d.trust_anchor || '-'],
      ['mTLS 1.3 Discovery URL', d.mtls_url || '-'],
      ['CA Bundle Seed URL', d.ca_bundle_url || '-'],
      ['SQLite Storage Path', d.storage_path || '-'],
      ['Quarantined Workloads', (d.quarantined_spiffe_ids || []).join(', ') || '(none)'],
    ]);

    const doms = d.onboarded_domains || [];
    document.getElementById('domains-tbody').innerHTML = doms.map(dm => `<tr>
      <td><b>${{esc(dm.trust_domain)}}</b>${{dm.is_self ? ' <span class="badge b-static">SELF</span>' : ''}}</td>
      <td class="mono">${{esc(dm.trust_anchor || '(unpinned)')}}</td>
      <td><span class="badge ${{dm.pinned ? 'b-ok' : 'b-warn'}}">${{dm.pinned ? 'PINNED' : 'NO'}}</span></td>
      <td><span class="badge ${{dm.bundle_loaded ? 'b-ok' : 'b-warn'}}">${{dm.bundle_loaded ? 'LOADED' : 'PENDING'}}</span></td>
      <td><span class="badge ${{dm.x509_loaded ? 'b-ok' : 'b-warn'}}">${{dm.x509_loaded ? 'VERIFIED' : 'PENDING'}}</span></td>
    </tr>`).join('');

    const cards = d.registered_cards || [];
    document.getElementById('cards-badge').textContent = `${{cards.length}} active cards`;
    const ctb = document.getElementById('cards-tbody');
    if (!cards.length) {{
      ctb.innerHTML = '<tr><td colspan="8" class="muted">No active AgentCards registered yet.</td></tr>';
    }} else {{
      ctb.innerHTML = cards.map(c => `<tr>
        <td><b>${{esc(c.name)}}</b></td>
        <td class="mono">${{esc(c.spiffe_id)}}</td>
        <td>${{esc(c.trust_domain)}}</td>
        <td class="mono">${{esc((c.skills || []).join(', '))}}</td>
        <td class="mono">${{esc(c.primary_endpoint || c.endpoint)}}</td>
        <td>v${{esc(c.version)}}</td>
        <td>${{esc(c.ttl_remaining_sec)}}s</td>
        <td><span class="badge b-ok">${{c.signature_verified ? 'ES256 VERIFIED' : 'UNVERIFIED'}}</span></td>
      </tr>`).join('');
    }}

    latestLogs = d.activity_logs || [];
    renderLogs();
  }} catch (err) {{
    console.error(err);
  }}
}}

document.getElementById('plat-refresh-btn').addEventListener('click', refreshPlatform);
refreshPlatform();
setInterval(refreshPlatform, 1500);
</script>
</body>
</html>
"""


class PlatformConsoleServer:
    """Built-in localhost-only Web Dashboard for Neutral `org-platform.io` Discovery Platform."""

    def __init__(
        self,
        platform: Any,
        *,
        port: int = 8887,
        host: str = "127.0.0.1",
        peer_console_links: Optional[Mapping[str, str]] = None,
    ) -> None:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError(
                f"PlatformConsoleServer must bind strictly to 127.0.0.1 loopback (got {host!r})"
            )
        self.platform = platform
        self.host = "127.0.0.1"
        self.requested_port = int(port)
        self.peer_console_links = dict(peer_console_links or {})
        self._http = ManagedHTTPService(
            service_name="lct-platform-console",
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

    def _dispatch(self, req: HTTPRequestContext) -> Tuple[int, Any, Dict[str, str]]:
        sec_hdrs = _base_security_headers()

        if not _is_allowed_localhost_host(req, self._http.port):
            return (
                403,
                {
                    "error": "invalid_host_header",
                    "detail": "DNS-rebinding protection: Host header must be 127.0.0.1 or localhost",
                },
                sec_hdrs,
            )

        if not _is_allowed_fetch_site(req):
            return (
                403,
                {
                    "error": "cross_site_fetch_forbidden",
                    "detail": "Cross-site requests to localhost Platform Dashboard are blocked",
                },
                sec_hdrs,
            )

        if req.method == "POST":
            if len(req.body) > _MAX_POST_BYTES:
                return 413, {"error": "payload_too_large", "max_bytes": _MAX_POST_BYTES}, sec_hdrs
            if not _is_allowed_localhost_origin(req, self._http.port):
                return (
                    403,
                    {
                        "error": "cross_origin_forbidden",
                        "detail": "Cross-origin POST requests to localhost Platform Dashboard are blocked",
                    },
                    sec_hdrs,
                )

        if req.method == "GET" and req.path == "/healthz":
            return (
                200,
                {
                    "status": "ok",
                    "role": "platform",
                    "trust_domain": self.platform.trust_domain,
                },
                sec_hdrs,
            )

        if req.method == "GET" and req.path in ("/", "/index.html"):
            page = _render_platform_html(
                trust_domain=self.platform.trust_domain,
                spiffe_id=self.platform.spiffe_id,
                peer_console_links=self.peer_console_links,
            )
            return 200, page, _base_security_headers("text/html; charset=utf-8")

        if req.method == "GET" and req.path in ("/api/platform/state", "/api/state"):
            return (
                200,
                scrub_console_payload(self.platform.get_platform_dashboard_snapshot()),
                sec_hdrs,
            )

        return 404, {"error": "route_not_found", "path": req.path}, sec_hdrs


__all__ = ["NativeConsoleServer", "PlatformConsoleServer", "scrub_console_payload"]
