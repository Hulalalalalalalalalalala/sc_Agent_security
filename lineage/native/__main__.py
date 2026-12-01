"""Cross-OS CLI entrypoint for Zero-Docker Native LCT Runtime (`python -m lineage.native ...`).

Works identically on macOS, Windows PowerShell (no Docker Desktop, no WSL2), and Linux:
  - `python -m lineage.native demo`          (instant 4-domain solo demo + Pi Console + Bob Approval UI)
  - `python -m lineage.native up --role ...` (multi-host `platform` | `alpha` | `beta` | `pay`)
  - `python -m lineage.native trust add|show|remove|import`
  - `python -m lineage.native seeds add|list|remove`
  - `python -m lineage.native status`
  - `python -m lineage.native chat`          (interactive terminal Pi chat + live LCT trace)
  - `python -m lineage.native approve`       (interactive terminal Bob approval watcher)
  - `python -m lineage.native audit <task_id>`
  - `python -m lineage.native down [--role ...]`
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

import httpx

from lineage.federation.anchors import (
    format_domain_trust_anchor_line,
    parse_trust_anchor_value,
)
from lineage.federation.locators import normalize_seed_endpoint
from lineage.identity.spiffe import SpiffeId
from lineage.native.console import NativeConsoleServer, PlatformConsoleServer
from lineage.native.net_detect import detect_native_lan_ipv4
from lineage.native.node_runtime import (
    NativeDemoCluster,
    NativeDomainNode,
    NativePiProcess,
    ROLE_METADATA,
    atomic_write_json,
    default_native_data_dir,
    ensure_secure_dir,
    load_native_seeds,
    save_native_seeds,
)
from lineage.registry import (
    DEFAULT_PLATFORM_SPIFFE_ID,
    DEFAULT_PLATFORM_TRUST_DOMAIN,
    load_trust_anchors_json,
    save_trust_anchors_json,
    start_standalone_platform_server,
)


def _parse_anchor_lines(lines: Sequence[str], file_path: str = "") -> Dict[str, str]:
    pins: Dict[str, str] = {}
    items = list(lines)
    if file_path:
        p = Path(file_path).expanduser()
        for ln in p.read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                items.append(s)
    for raw in items:
        s = str(raw or "").strip()
        if not s:
            continue
        if "=" in s and " " not in s:
            k, v = s.split("=", 1)
            _, anc = parse_trust_anchor_value(v.strip())
            pins[k.strip().lower()] = anc
        else:
            td, anc = parse_trust_anchor_value(s)
            if not td:
                raise ValueError(f"Expected '<trust_domain> sha256:...' in {raw!r}")
            pins[td] = anc
    return pins


def _resolve_role_dirs(role_spec: str, data_dir: str) -> List[tuple[str, Path]]:
    clean = (role_spec or "all").strip().lower()
    if data_dir and clean in ("platform", "alpha", "beta", "pay"):
        return [(clean, Path(data_dir).expanduser())]
    if clean == "all":
        roles = ("platform", "alpha", "beta", "pay")
    else:
        roles = tuple(r.strip().lower() for r in clean.split(",") if r.strip())
    out: List[tuple[str, Path]] = []
    for r in roles:
        if r not in ROLE_METADATA:
            raise ValueError(f"Unknown role {r!r}; expected platform, alpha, beta, pay, or all")
        base = (Path(data_dir).expanduser() / r) if data_dir else default_native_data_dir(r)
        out.append((r, base))
    return out


def _cmdline_matches_native_lct(cmdline: str) -> bool:
    low = (cmdline or "").lower()
    return (
        "lineage.native" in low
        or "lineage/native" in low
        or "lineage\\native" in low
        or "platform_server" in low
    )


def _pid_is_native_lct_process(pid: int) -> bool:
    """Verify `pid` is actually a live LCT native / platform_server process before signaling."""
    if pid <= 1:
        return False
    if os.name == "nt":
        for cmd in (
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine",
            ],
            ["wmic", "process", "where", f"ProcessId={int(pid)}", "get", "CommandLine", "/VALUE"],
        ):
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=3.0, check=False)
                if res.returncode == 0 and res.stdout and res.stdout.strip():
                    return _cmdline_matches_native_lct(res.stdout)
            except Exception:
                continue
        return False

    proc_cmd = Path(f"/proc/{int(pid)}/cmdline")
    if proc_cmd.is_file():
        try:
            raw = proc_cmd.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            return _cmdline_matches_native_lct(raw)
        except OSError:
            pass
    try:
        ps = subprocess.run(
            ["ps", "-p", str(int(pid)), "-o", "command="],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if ps.returncode == 0 and ps.stdout and ps.stdout.strip():
            return _cmdline_matches_native_lct(ps.stdout)
    except Exception:
        pass
    return False


def _terminate_pid_cross_os(pid: int) -> bool:
    if pid <= 1 or not _pid_is_native_lct_process(pid):
        return False
    if os.name == "nt":
        res = subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            check=False,
        )
        return res.returncode == 0
    try:
        os.kill(pid, signal.SIGTERM)
        for _ in range(30):
            try:
                os.kill(pid, 0)
                time.sleep(0.1)
            except ProcessLookupError:
                break
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return False


def _cmd_up(args: argparse.Namespace) -> int:
    role = str(args.role).strip().lower()
    if role not in ROLE_METADATA:
        print(f"ERROR: Unsupported --role {role!r}", file=sys.stderr)
        return 2
    meta = ROLE_METADATA[role]
    data_dir = ensure_secure_dir(
        Path(args.data_dir).expanduser() if args.data_dir else default_native_data_dir(role)
    )
    cli_pins = _parse_anchor_lines(args.trust_anchor, args.trust_anchors_file)

    stop_ev = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())

    if role == "platform":
        det = detect_native_lan_ipv4(advertise_ip=args.advertise_ip or None, allow_loopback_fallback=True)
        adv_ip = str(det["host"])
        base_p = int(args.base_port) if int(args.base_port) > 0 else int(meta["default_base_port"])
        ca_p = int(args.ca_port) if int(args.ca_port) > 0 else base_p
        mtls_p = int(args.port) if int(args.port) > 0 else (base_p + 1)
        if cli_pins:
            cur = load_trust_anchors_json(data_dir)
            cur.update(cli_pins)
            save_trust_anchors_json(data_dir, cur)
        if args.seed:
            cur_s = load_native_seeds(data_dir)
            for sd in args.seed:
                ns = normalize_seed_endpoint(sd)
                if ns not in cur_s:
                    cur_s.append(ns)
            save_native_seeds(data_dir, cur_s)
        allow_lo = det["is_loopback"]
        cidrs = (
            ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            if allow_lo
            else ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
        srv = start_standalone_platform_server(
            data_dir=str(data_dir),
            host="0.0.0.0",
            mtls_port=mtls_p,
            health_port=0,
            ca_port=ca_p,
            pinned_anchors=cli_pins,
            seeds=args.seed,
            advertise_host=adv_ip,
            allowed_locator_cidrs=cidrs,
        )
        c_port = int(args.console_port)
        if c_port < 0:
            c_port = int(meta["default_console_port"])
        plat_console: Optional[PlatformConsoleServer] = None
        plat_console_url: Optional[str] = None
        if c_port > 0:
            plat_console = PlatformConsoleServer(srv, port=c_port)
            plat_console_url = plat_console.start()
        eff_ca = int(urlsplit(srv.ca_bundle_url).port or ca_p)
        eff_mtls = int(urlsplit(srv.mtls_url).port or mtls_p)
        info = {
            "role": "platform",
            "pid": os.getpid(),
            "trust_domain": srv.trust_domain,
            "spiffe_id": srv.spiffe_id,
            "trust_anchor": srv.trust_anchor,
            "formatted_trust_anchor": srv.formatted_trust_anchor,
            "discovery_platform_url": f"https://{adv_ip}:{eff_mtls}",
            "ca_seed_endpoint": f"{adv_ip}:{eff_ca}",
            "health_url": srv.health_url,
            "console_url": plat_console_url,
            "storage_path": srv.storage_path,
            "data_dir": str(data_dir),
        }
        atomic_write_json(data_dir / "node_info.json", info, mode=0o600)
        (data_dir / "node.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
        print("=" * 76, flush=True)
        print(" LCT Zero-Docker Native Discovery Platform Ready (org-platform.io)", flush=True)
        print("=" * 76, flush=True)
        print(f"  PID / OS           : {os.getpid()} ({os.name}) · SQLite WAL: {srv.storage_path}", flush=True)
        print(f"  Discovery mTLS URL : {info['discovery_platform_url']}", flush=True)
        print(f"  CA Seed Endpoint   : --seed {info['ca_seed_endpoint']}", flush=True)
        if plat_console_url:
            print(f"  Platform Web UI    : {plat_console_url} (127.0.0.1 only)", flush=True)
        print(f"  Trust Anchor Line  : {srv.formatted_trust_anchor}", flush=True)
        print("  Peer Domain Flags  :", flush=True)
        print(
            f"    --discovery-platform-url {info['discovery_platform_url']} "
            f"--seed {info['ca_seed_endpoint']}",
            flush=True,
        )
        print("=" * 76, flush=True)
        try:
            stop_ev.wait()
        finally:
            if plat_console is not None:
                plat_console.stop()
            srv.stop()
            (data_dir / "node.pid").unlink(missing_ok=True)
        return 0

    # Business domain: alpha | beta | pay
    want_pi = bool(args.with_pi) and (role == "alpha")
    if want_pi:
        try:
            NativePiProcess.find_pi_paths()
        except RuntimeError as exc:
            print(f"[native] NOTE: {exc}", file=sys.stderr)
            if args.require_pi:
                return 1
            want_pi = False

    base_p = int(args.base_port) if int(args.base_port) > 0 else int(meta["default_base_port"])
    console_p = (
        int(args.console_port) if int(args.console_port) >= 0 else int(meta["default_console_port"])
    )
    node = NativeDomainNode(
        role=role,
        data_dir=data_dir,
        advertise_ip=args.advertise_ip or None,
        base_port=base_p,
        discovery_platform_url=args.discovery_platform_url or "",
        discovery_platform_spiffe_id=args.discovery_platform_spiffe_id or DEFAULT_PLATFORM_SPIFFE_ID,
        discovery_platform_domain=args.discovery_platform_domain or DEFAULT_PLATFORM_TRUST_DOMAIN,
        pinned_anchors=cli_pins,
        seeds=args.seed,
        with_pi=want_pi,
        interactive_approval=bool(args.interactive_approval),
        approval_timeout_sec=float(args.approval_timeout),
        llm_url=args.llm_url,
        llm_model=args.llm_model,
        llm_api_key_file=args.llm_api_key_file or None,
        enable_fault_injection=bool(args.enable_fault_injection),
    )
    snap = node.start()
    console = NativeConsoleServer(node, port=console_p)
    console_url = console.start()

    info = {
        "role": role,
        "pid": os.getpid(),
        "trust_domain": node.trust_domain,
        "trust_anchor": node.trust_anchor,
        "formatted_trust_anchor": node.formatted_trust_anchor,
        "advertise_ip": node.advertise_ip,
        "ca_seed_endpoint": f"{node.advertise_ip}:{node.ca_fed_port}",
        "console_url": console_url,
        "data_dir": str(data_dir),
    }
    atomic_write_json(data_dir / "node_info.json", info, mode=0o600)
    (data_dir / "node.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")

    print("=" * 76, flush=True)
    print(f" LCT Zero-Docker Native Domain Ready: {role.upper()} ({node.trust_domain})", flush=True)
    print("=" * 76, flush=True)
    print(f"  Interactive Web UI : {console_url} (127.0.0.1 only)", flush=True)
    print(f"  Auto-Detected IP   : {node.advertise_ip} ({node.ip_detect_source})", flush=True)
    print(f"  CA Seed Endpoint   : --seed {info['ca_seed_endpoint']}", flush=True)
    print(f"  Trust Anchor Line  : {node.formatted_trust_anchor}", flush=True)
    print(
        f"  Real Pi Agent      : {'ACTIVE (@mariozechner/pi-agent-core)' if node.with_pi else 'disabled'}",
        flush=True,
    )
    print(
        f"  Human Co-Auth Mode : {'ENABLED (live Approve/Deny UI)' if node.interactive_approval else 'policy/token mode'}",
        flush=True,
    )
    print(f"  Workloads Active   : {len(snap['dynamic_state']['active_workloads'])}", flush=True)
    print("=" * 76, flush=True)
    try:
        stop_ev.wait()
    finally:
        console.stop()
        node.stop()
        (data_dir / "node.pid").unlink(missing_ok=True)
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    data_dir = ensure_secure_dir(
        Path(args.data_dir).expanduser()
        if args.data_dir
        else (Path.home() / ".cache" / "lct-native" / "demo")
    )
    want_pi = not bool(args.no_pi)
    if want_pi:
        try:
            NativePiProcess.find_pi_paths()
        except RuntimeError as exc:
            print(f"[demo] NOTE: {exc}\n[demo] Falling back to Python Workspace Assistant mode.", file=sys.stderr)
            want_pi = False

    t0 = time.perf_counter()
    cluster = NativeDemoCluster(
        data_dir=data_dir,
        advertise_ip=args.advertise_ip or "127.0.0.1",
        with_pi=want_pi,
        interactive_approval=not bool(args.no_interactive_approval),
        approval_timeout_sec=float(args.approval_timeout),
        llm_url=args.llm_url,
        llm_model=args.llm_model,
        llm_api_key_file=args.llm_api_key_file or None,
        enable_fault_injection=bool(args.enable_fault_injection),
    )
    cluster.start()
    assert (
        cluster.alpha is not None
        and cluster.beta is not None
        and cluster.pay is not None
        and cluster.platform is not None
    )

    plat_port = int(args.platform_console_port)
    beta_port = int(args.beta_console_port)
    pay_port = int(args.pay_console_port)
    alpha_port = int(args.console_port)
    plat_console = PlatformConsoleServer(cluster.platform, port=plat_port)
    plat_url = plat_console.start()
    beta_console = NativeConsoleServer(cluster.beta, port=beta_port)
    beta_url = beta_console.start()
    pay_console = NativeConsoleServer(cluster.pay, port=pay_port)
    pay_url = pay_console.start()
    alpha_console = NativeConsoleServer(
        cluster.alpha,
        port=alpha_port,
        peer_console_links={
            f"Platform (:{plat_console.port})": plat_url,
            f"Bob (:{beta_console.port})": beta_url,
            f"Carol (:{pay_console.port})": pay_url,
        },
    )
    alpha_url = alpha_console.start()
    plat_console.peer_console_links = {
        f"Alice Pi (:{alpha_console.port})": alpha_url,
        f"Bob (:{beta_console.port})": beta_url,
        f"Carol (:{pay_console.port})": pay_url,
    }
    beta_console.peer_console_links = {
        f"Platform (:{plat_console.port})": plat_url,
        f"Alice Pi (:{alpha_console.port})": alpha_url,
        f"Carol (:{pay_console.port})": pay_url,
    }
    pay_console.peer_console_links = {
        f"Platform (:{plat_console.port})": plat_url,
        f"Alice Pi (:{alpha_console.port})": alpha_url,
        f"Bob (:{beta_console.port})": beta_url,
    }

    elapsed = time.perf_counter() - t0
    stop_ev = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())

    print("=" * 78, flush=True)
    print(f" LCT Zero-Docker 4-Domain Solo Demo Ready in {elapsed:.2f}s (ZERO Docker!)", flush=True)
    print("=" * 78, flush=True)
    print(f"  1. Discovery Platform Dashboard : {plat_url}  (org-platform.io · SQLite WAL)", flush=True)
    print(f"  2. Alice Pi Interactive Console : {alpha_url}  (org-alpha.io · Live Calendar + Pi)", flush=True)
    print(f"  3. Bob Human Approval Console   : {beta_url}  (org-beta.io · Live Calendar + Approval)", flush=True)
    print(f"  4. Carol Human Approval Console : {pay_url}  (org-payment.io · Live Calendar + Approval)", flush=True)
    print(f"  5. Neutral Platform mTLS 1.3    : {cluster.platform.mtls_url} ({cluster.platform.storage_path})", flush=True)
    print(
        f"  6. Real Node.js Pi Agent        : {'ACTIVE (@mariozechner/pi-agent-core)' if want_pi else 'Python fallback'} · LLM={args.llm_model}",
        flush=True,
    )
    print(f"  7. Live Human Approval (Bob/Car): {'ENABLED' if not args.no_interactive_approval else 'DISABLED'}", flush=True)
    print("-" * 78, flush=True)
    print("  Terminal commands (open another terminal while this runs):", flush=True)
    print(f"    python -m lineage.native chat --console-url {alpha_url}", flush=True)
    print(f"    python -m lineage.native approve --console-url {beta_url}", flush=True)
    print(f"    python -m lineage.native approve --console-url {pay_url}", flush=True)
    print("  Press Ctrl+C to shut down all 4 native domains cleanly.", flush=True)
    print("=" * 78, flush=True)
    try:
        stop_ev.wait()
    finally:
        plat_console.stop()
        alpha_console.stop()
        beta_console.stop()
        pay_console.stop()
        cluster.stop()
    return 0


def _cmd_trust(args: argparse.Namespace) -> int:
    targets = _resolve_role_dirs(args.role, args.data_dir)
    sub = args.trust_action
    if sub == "show":
        out = {}
        for r, ddir in targets:
            ca_f = ddir / "ca_state.json"
            own_anc = None
            if ca_f.is_file():
                try:
                    own_anc = json.loads(ca_f.read_text(encoding="utf-8")).get("trust_anchor")
                except Exception:
                    own_anc = None
            out[r] = {
                "trust_domain": ROLE_METADATA[r]["trust_domain"],
                "own_trust_anchor": own_anc,
                "pinned_peer_anchors": load_trust_anchors_json(ddir),
                "data_dir": str(ddir),
            }
        print(json.dumps(out, indent=2))
        return 0
    if sub == "add":
        norm_td = str(args.domain).strip().lower()
        SpiffeId.parse(f"spiffe://{norm_td}/authority/ca")
        _, clean_anc = parse_trust_anchor_value(str(args.anchor))
        for r, ddir in targets:
            if ROLE_METADATA[r]["trust_domain"] == norm_td:
                continue
            pins = load_trust_anchors_json(ddir)
            pins[norm_td] = clean_anc
            save_trust_anchors_json(ddir, pins)
            print(f"[trust] Pinned {norm_td} -> {clean_anc} in {ddir}")
        return 0
    if sub == "remove":
        norm_td = str(args.domain).strip().lower()
        for r, ddir in targets:
            pins = load_trust_anchors_json(ddir)
            removed = pins.pop(norm_td, None) is not None
            save_trust_anchors_json(ddir, pins)
            print(f"[trust] Removed {norm_td} from {ddir} (existed={removed})")
        return 0
    if sub == "import":
        pins_in = _parse_anchor_lines([], args.file)
        for r, ddir in targets:
            own_td = ROLE_METADATA[r]["trust_domain"]
            cur = load_trust_anchors_json(ddir)
            for td, anc in pins_in.items():
                if td != own_td:
                    cur[td] = anc
            save_trust_anchors_json(ddir, cur)
            print(f"[trust] Imported {len(cur)} peer anchors into {r} ({ddir})")
        return 0
    return 2


def _cmd_seeds(args: argparse.Namespace) -> int:
    targets = _resolve_role_dirs(args.role, args.data_dir)
    sub = args.seeds_action
    if sub == "list":
        out = {r: load_native_seeds(ddir) for r, ddir in targets}
        print(json.dumps(out, indent=2))
        return 0
    if sub == "add":
        for r, ddir in targets:
            cur = load_native_seeds(ddir)
            for ep in args.endpoints:
                ns = normalize_seed_endpoint(ep)
                if ns not in cur:
                    cur.append(ns)
            save_native_seeds(ddir, cur)
            print(f"[seeds] Updated {r} ({ddir}): {cur}")
        return 0
    if sub == "remove":
        rem = {normalize_seed_endpoint(ep) for ep in args.endpoints}
        for r, ddir in targets:
            cur = [s for s in load_native_seeds(ddir) if s not in rem]
            save_native_seeds(ddir, cur)
            print(f"[seeds] Updated {r} ({ddir}): {cur}")
        return 0
    return 2


def _cmd_status(args: argparse.Namespace) -> int:
    if args.console_url:
        r = httpx.get(f"{args.console_url.rstrip('/')}/api/state", timeout=5.0, trust_env=False)
        r.raise_for_status()
        print(json.dumps(r.json(), indent=2))
        return 0
    targets = _resolve_role_dirs(args.role, args.data_dir)
    report: Dict[str, Any] = {}
    for r, ddir in targets:
        info_f = ddir / "node_info.json"
        if not info_f.is_file():
            continue
        info = json.loads(info_f.read_text(encoding="utf-8"))
        c_url = info.get("console_url")
        if c_url:
            try:
                resp = httpx.get(f"{c_url.rstrip('/')}/api/state", timeout=2.0, trust_env=False)
                if resp.status_code == 200:
                    info["live_state"] = resp.json()
            except Exception:
                info["live_state"] = None
        report[r] = info
    print(json.dumps(report, indent=2))
    return 0


def _cmd_chat(args: argparse.Namespace) -> int:
    base = args.console_url.rstrip("/")

    def _send_once(text: str) -> int:
        resp = httpx.post(
            f"{base}/api/chat",
            json={
                "message": text,
                "max_amount": float(args.max_amount),
                "use_pi": not bool(args.no_pi),
            },
            timeout=130.0,
            trust_env=False,
        )
        data = resp.json()
        print("\n" + "-" * 72)
        print(
            f"[LCT Native Chat] HTTP {data.get('http_status')} · task_id={data.get('task_id')} · "
            f"runtime={data.get('runtime')} · timing={data.get('timing_ms')}"
        )
        for item in data.get("tool_calls_trace") or []:
            print(
                f"  -> #{item.get('seq')} {item.get('tool_name')} "
                f"[{item.get('lct_decision')} / HTTP {item.get('http_status')}] "
                f"({item.get('sidecar_latency_ms')}ms)"
            )
        print("\nAnswer:\n" + str(data.get("answer") or json.dumps(data, indent=2)))
        print("-" * 72)
        return 0 if data.get("ok") else 1

    if args.prompt:
        return _send_once(args.prompt)

    print(f"LCT Interactive Native Pi Chat connected to {base} (type 'exit' to quit)")
    while True:
        try:
            line = input("\nYou> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not line:
            continue
        if line.lower() in ("exit", "quit", ":q"):
            return 0
        _send_once(line)


def _cmd_approve(args: argparse.Namespace) -> int:
    base = args.console_url.rstrip("/")
    print(f"Watching live Co-Authorization approval queue at {base} (Ctrl+C to exit)...")
    seen_prompted = set()
    try:
        while True:
            try:
                r = httpx.get(f"{base}/api/approvals", timeout=3.0, trust_env=False)
                items = (r.json().get("approvals") or []) if r.status_code == 200 else []
            except Exception as exc:
                print(f"[approve] Waiting for console ({exc})...")
                time.sleep(2.0)
                continue
            for item in items:
                rid = item.get("req_id")
                if item.get("status") != "pending" or rid in seen_prompted:
                    continue
                seen_prompted.add(rid)
                print("\n" + "=" * 72)
                print(f" LIVE CO-AUTHORIZATION REQUEST: {rid}")
                print(f"   Requester : {item.get('requester_sub')}")
                print(f"   Owner     : {item.get('owner_sub')}")
                print(f"   Task ID   : {item.get('task_id')}")
                print(f"   Delegate  : {item.get('delegate_spiffe_id')}")
                print(f"   Tools     : {item.get('requested_tools')} (max_calls={item.get('max_calls')})")
                print(f"   Expires in: {item.get('remaining_sec')}s")
                print("=" * 72)
                ans = input("Approve & sign via local Domain CA? [a=Approve / d=Deny]: ").strip().lower()
                approve_flag = ans in ("a", "y", "yes", "approve")
                dec = httpx.post(
                    f"{base}/api/approvals/{rid}/decide",
                    json={
                        "approve": approve_flag,
                        "reason": (
                            "Approved via terminal CLI" if approve_flag else "Denied via terminal CLI"
                        ),
                    },
                    timeout=5.0,
                    trust_env=False,
                ).json()
                print(f"[approve] Decision recorded: {json.dumps(dec)}")
            time.sleep(1.0)
    except (EOFError, KeyboardInterrupt):
        print()
        return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    base = args.console_url.rstrip("/")
    r = httpx.post(
        f"{base}/api/audit",
        json={"task_id": args.task_id},
        timeout=20.0,
        trust_env=False,
    )
    print(json.dumps(r.json(), indent=2))
    return 0 if r.status_code == 200 and r.json().get("reconstructed_complete") else 1


def _cmd_down(args: argparse.Namespace) -> int:
    targets = _resolve_role_dirs(args.role, args.data_dir)
    results = {}
    for r, ddir in targets:
        pid_f = ddir / "node.pid"
        stopped = False
        if pid_f.is_file():
            try:
                pid = int(pid_f.read_text(encoding="utf-8").strip())
                stopped = _terminate_pid_cross_os(pid)
            except Exception:
                stopped = False
            pid_f.unlink(missing_ok=True)
        results[r] = {"stopped": stopped, "data_dir": str(ddir)}
    print(json.dumps(results, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m lineage.native",
        description="Zero-Docker Cross-OS Native LCT Runtime + Real Open-Source Pi Console",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_up = sub.add_parser("up", help="Start a native role (platform | alpha | beta | pay)")
    p_up.add_argument("--role", required=True, choices=("platform", "alpha", "beta", "pay"))
    p_up.add_argument("--data-dir", default="")
    p_up.add_argument("--advertise-ip", default="")
    p_up.add_argument("--base-port", type=int, default=0)
    p_up.add_argument("--ca-port", type=int, default=0)
    p_up.add_argument("--port", type=int, default=0)
    p_up.add_argument("--console-port", type=int, default=-1)
    p_up.add_argument("--discovery-platform-url", default="")
    p_up.add_argument("--discovery-platform-spiffe-id", default=DEFAULT_PLATFORM_SPIFFE_ID)
    p_up.add_argument("--discovery-platform-domain", default=DEFAULT_PLATFORM_TRUST_DOMAIN)
    p_up.add_argument("--seed", action="append", default=[])
    p_up.add_argument("--trust-anchor", action="append", default=[])
    p_up.add_argument("--trust-anchors-file", default="")
    p_up.add_argument("--with-pi", dest="with_pi", action="store_true", default=True)
    p_up.add_argument("--no-pi", dest="with_pi", action="store_false")
    p_up.add_argument("--require-pi", action="store_true", default=False)
    p_up.add_argument("--interactive-approval", action="store_true", default=False)
    p_up.add_argument("--approval-timeout", type=float, default=60.0)
    p_up.add_argument("--llm-url", default="http://127.0.0.1:11434/v1")
    p_up.add_argument("--llm-model", default="qwen2.5:3b")
    p_up.add_argument("--llm-api-key-file", default="")
    p_up.add_argument("--enable-fault-injection", action="store_true", default=False)
    p_up.set_defaults(func=_cmd_up)

    p_demo = sub.add_parser("demo", help="Boot all 4 native domains + Web Consoles in 1 command (0 Docker)")
    p_demo.add_argument("--data-dir", default="")
    p_demo.add_argument("--advertise-ip", default="127.0.0.1")
    p_demo.add_argument("--no-pi", action="store_true", default=False)
    p_demo.add_argument("--no-interactive-approval", action="store_true", default=False)
    p_demo.add_argument("--approval-timeout", type=float, default=60.0)
    p_demo.add_argument("--platform-console-port", type=int, default=8887)
    p_demo.add_argument("--console-port", type=int, default=8888)
    p_demo.add_argument("--beta-console-port", type=int, default=8889)
    p_demo.add_argument("--pay-console-port", type=int, default=8890)
    p_demo.add_argument("--llm-url", default="http://127.0.0.1:11434/v1")
    p_demo.add_argument("--llm-model", default="qwen2.5:3b")
    p_demo.add_argument("--llm-api-key-file", default="")
    p_demo.add_argument("--enable-fault-injection", action="store_true", default=False)
    p_demo.set_defaults(func=_cmd_demo)

    p_trust = sub.add_parser("trust", help="Manage pinned SHA-256 trust anchors (hot-reloaded)")
    p_trust.add_argument("--role", default="all")
    p_trust.add_argument("--data-dir", default="")
    tsub = p_trust.add_subparsers(dest="trust_action", required=True)
    tsub.add_parser("show")
    pt_add = tsub.add_parser("add")
    pt_add.add_argument("domain")
    pt_add.add_argument("anchor")
    pt_rem = tsub.add_parser("remove")
    pt_rem.add_argument("domain")
    pt_imp = tsub.add_parser("import")
    pt_imp.add_argument("file")
    p_trust.set_defaults(func=_cmd_trust)

    p_seeds = sub.add_parser("seeds", help="Manage bootstrap CA seed endpoints (hot-reloaded)")
    p_seeds.add_argument("--role", default="all")
    p_seeds.add_argument("--data-dir", default="")
    ssub = p_seeds.add_subparsers(dest="seeds_action", required=True)
    ssub.add_parser("list")
    ps_add = ssub.add_parser("add")
    ps_add.add_argument("endpoints", nargs="+")
    ps_rem = ssub.add_parser("remove")
    ps_rem.add_argument("endpoints", nargs="+")
    p_seeds.set_defaults(func=_cmd_seeds)

    p_st = sub.add_parser("status", help="Inspect static config + dynamic state of native node(s)")
    p_st.add_argument("--console-url", default="")
    p_st.add_argument("--role", default="all")
    p_st.add_argument("--data-dir", default="")
    p_st.set_defaults(func=_cmd_status)

    p_chat = sub.add_parser("chat", help="Interactive terminal chat with real Node.js Pi behind LCT Sidecar")
    p_chat.add_argument("--console-url", default="http://127.0.0.1:8888")
    p_chat.add_argument("--prompt", default="")
    p_chat.add_argument("--max-amount", type=float, default=700.0)
    p_chat.add_argument("--no-pi", action="store_true", default=False)
    p_chat.set_defaults(func=_cmd_chat)

    p_app = sub.add_parser("approve", help="Interactive terminal watcher for human Co-Auth approvals")
    p_app.add_argument("--console-url", default="http://127.0.0.1:8889")
    p_app.set_defaults(func=_cmd_approve)

    p_aud = sub.add_parser("audit", help="Run stateless DistributedAuditor over mTLS 1.3 for a task_id")
    p_aud.add_argument("task_id")
    p_aud.add_argument("--console-url", default="http://127.0.0.1:8888")
    p_aud.set_defaults(func=_cmd_audit)

    p_dn = sub.add_parser("down", help="Stop local native LCT role process(es)")
    p_dn.add_argument("--role", default="all")
    p_dn.add_argument("--data-dir", default="")
    p_dn.set_defaults(func=_cmd_down)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
