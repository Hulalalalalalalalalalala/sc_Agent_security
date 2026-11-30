#!/usr/bin/env bash
# =============================================================================
# Standalone Neutral Cross-Domain Discovery Platform Deployer
# (`lineage/multihost/deploy-platform.sh` -> `org-platform.io`)
#
# Supports TWO runtimes:
#   1. `--runtime native` (DEFAULT — ultra-lightweight single Python process):
#      - ~45-50 MB RAM, <1s startup, ZERO Kind / Docker cluster required!
#      - Persists SQLite WAL `cards.sqlite3` + `ca_state.json` + `trust_anchors.json`
#        under `--data-dir` (default: `~/.cache/lct-platform`, mode 0700).
#      - Ideal for a lightweight 4th machine OR co-hosting on any laptop!
#   2. `--runtime k8s`:
#      - Deploys dedicated `lctmh-platform` Kind cluster with ONLY minimal
#        `platform-ca` + `discovery-platform` (PVC `/var/lib/lct-directory`,
#        non-root `uid=1000:2000`, ZERO Keycloak / revocation / extra sidecars).
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINEAGE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINEAGE_DIR}/.." && pwd)"

export PATH="${REPO_ROOT}/.tools/bin:${REPO_ROOT}/.tools/ollama:${HOME}/.local/bin:${HOME}/.docker/bin:/opt/homebrew/bin:/usr/local/bin:${PATH}"
export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"

resolve_python() {
  if [[ -n "${LCT_PYTHON:-}" && -x "${LCT_PYTHON}" ]]; then
    echo "${LCT_PYTHON}"
    return
  fi
  for cand in \
    "${REPO_ROOT}/.venv/bin/python3" \
    "${REPO_ROOT}/src/cortex/authbridge/venv/bin/python3" \
    "$(command -v python3 2>/dev/null || true)"; do
    if [[ -n "${cand}" && -x "${cand}" ]] && "${cand}" -c "import cryptography, httpx, yaml" >/dev/null 2>&1; then
      echo "${cand}"
      return
    fi
  done
  echo "ERROR: No Python 3.11+ interpreter with cryptography, httpx, and PyYAML found." >&2
  exit 1
}

RUNTIME="native"
DATA_DIR="${LCT_PLATFORM_DATA_DIR:-${HOME}/.cache/lct-platform}"
ADVERTISE_IP=""
CA_PORT="30500"
MTLS_PORT="30501"
HEALTH_PORT="0"
BASE_PORT=""
PORT_OVERRIDES=()
SEEDS=()
TRUST_ANCHORS=()
TRUST_ANCHORS_FILE=""
ANCHORS_OUTPUT=""
TRUST_DOMAIN="org-platform.io"
ACTION="deploy"
RECREATE="false"
SKIP_PREFLIGHT="false"
WAIT_ALL_READY="true"
IMAGE_TAG="${LCT_IMAGE_TAG:-lineage-lct:m8}"

usage() {
  cat <<'EOF'
Usage:
  # Option A: Ultra-lightweight single-process native deployment (DEFAULT — ~50 MB RAM, <1s, 0 Kind clusters)
  bash lineage/multihost/deploy-platform.sh \
    [--runtime native] \
    [--advertise-ip <LAN_IPv4>] \
    [--data-dir ~/.cache/lct-platform] \
    [--ca-port 30500] [--port 30501] \
    [--trust-anchor "<domain> sha256:..."]... \
    [--trust-anchors-file <file>] \
    [--seed <peer_ip:port>]... \
    [--anchors-output <file>]

  # Option B: Optional Kubernetes deployment (minimal `lctmh-platform` Kind cluster + PVC `/var/lib/lct-directory`)
  bash lineage/multihost/deploy-platform.sh \
    --runtime k8s \
    [--advertise-ip <LAN_IPv4>] \
    [--base-port 30500] [--port-override <slot=port>]... \
    [--seed <peer_ip:port>]... \
    [--anchors-output <file>] [--recreate] [--skip-preflight]

  # Lifecycle & hot-reload management (native runtime):
  bash lineage/multihost/deploy-platform.sh --status [--data-dir ~/.cache/lct-platform]
  bash lineage/multihost/deploy-platform.sh --stop   [--runtime native|k8s] [--data-dir ~/.cache/lct-platform]

Deployment Topologies:
  1) Dedicated 4th Machine (Machine 4 = `org-platform.io`, Machines 1-3 = equal `alpha`, `beta`, `pay`):
     - On Machine 4: `bash lineage/multihost/deploy-platform.sh --runtime native`
     - On Machines 1, 2, 3: pass `--registry-mode platform --discovery-platform-url https://<M4_IP>:30501 --seed <M4_IP>:30500`
  2) Co-hosted on an Existing Laptop (independent process/cluster, zero Alpha privilege):
     - Run `bash lineage/multihost/deploy-platform.sh --runtime native` alongside `lctmh-alpha` (uses disjoint ports 30500/30501).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --runtime) RUNTIME="${2:-}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:-}"; shift 2 ;;
    --advertise-ip) ADVERTISE_IP="${2:-}"; shift 2 ;;
    --ca-port) CA_PORT="${2:-}"; shift 2 ;;
    --port) MTLS_PORT="${2:-}"; shift 2 ;;
    --health-port) HEALTH_PORT="${2:-}"; shift 2 ;;
    --base-port)
      BASE_PORT="${2:-}"
      CA_PORT="${2:-}"
      MTLS_PORT="$(( ${2} + 1 ))"
      shift 2
      ;;
    --port-override) PORT_OVERRIDES+=("${2:-}"); shift 2 ;;
    --seed) SEEDS+=("${2:-}"); shift 2 ;;
    --trust-anchor) TRUST_ANCHORS+=("${2:-}"); shift 2 ;;
    --trust-anchors-file) TRUST_ANCHORS_FILE="${2:-}"; shift 2 ;;
    --anchors-output) ANCHORS_OUTPUT="${2:-}"; shift 2 ;;
    --trust-domain) TRUST_DOMAIN="${2:-}"; shift 2 ;;
    --image) IMAGE_TAG="${2:-}"; shift 2 ;;
    --recreate) RECREATE="true"; shift ;;
    --skip-preflight) SKIP_PREFLIGHT="true"; shift ;;
    --no-wait) WAIT_ALL_READY="false"; shift ;;
    --wait-all-ready) WAIT_ALL_READY="true"; shift ;;
    --stop) ACTION="stop"; shift ;;
    --status) ACTION="status"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

PY_BIN="$(resolve_python)"

case "${RUNTIME}" in
  native)
    if [[ "${ACTION}" == "stop" ]]; then
      exec "${PY_BIN}" -m lineage.registry.platform_server --data-dir "${DATA_DIR}" --stop
    fi
    if [[ "${ACTION}" == "status" ]]; then
      exec "${PY_BIN}" -m lineage.registry.platform_server --data-dir "${DATA_DIR}" --status
    fi

    DETECT_ARGS=(--detect-only)
    if [[ -n "${ADVERTISE_IP}" ]]; then
      DETECT_ARGS+=(--advertise-ip "${ADVERTISE_IP}")
    fi
    DETECTED_JSON="$("${PY_BIN}" "${SCRIPT_DIR}/locator-agent.py" "${DETECT_ARGS[@]}")"
    ADV_HOST="$("${PY_BIN}" -c "import json,sys; d=json.loads(sys.argv[1])['locators']; print(d[0]['host'])" "${DETECTED_JSON}")"

    SRV_ARGS=(
      --daemon
      --data-dir "${DATA_DIR}"
      --ca-port "${CA_PORT}"
      --port "${MTLS_PORT}"
      --health-port "${HEALTH_PORT}"
      --trust-domain "${TRUST_DOMAIN}"
      --advertise-host "${ADV_HOST}"
    )
    for ta in ${TRUST_ANCHORS[@]+"${TRUST_ANCHORS[@]}"}; do
      SRV_ARGS+=(--trust-anchor "${ta}")
    done
    if [[ -n "${TRUST_ANCHORS_FILE}" ]]; then
      SRV_ARGS+=(--trust-anchors-file "${TRUST_ANCHORS_FILE}")
    fi
    for sd in ${SEEDS[@]+"${SEEDS[@]}"}; do
      SRV_ARGS+=(--seed "${sd}")
    done

    STATUS_JSON="$("${PY_BIN}" -m lineage.registry.platform_server "${SRV_ARGS[@]}")"
    ANC_LINE="$("${PY_BIN}" -c "import json,sys; print(json.loads(sys.argv[1])['formatted_trust_anchor'])" "${STATUS_JSON}")"
    PLAT_URL="$("${PY_BIN}" -c "import json,sys; print(json.loads(sys.argv[1])['discovery_platform_url'])" "${STATUS_JSON}")"
    PLAT_SEED="$("${PY_BIN}" -c "import json,sys; print(json.loads(sys.argv[1])['ca_seed_endpoint'])" "${STATUS_JSON}")"
    PLAT_SPIFFE="$("${PY_BIN}" -c "import json,sys; print(json.loads(sys.argv[1])['spiffe_id'])" "${STATUS_JSON}")"
    PLAT_PID="$("${PY_BIN}" -c "import json,sys; print(json.loads(sys.argv[1])['pid'])" "${STATUS_JSON}")"
    PLAT_DB="$("${PY_BIN}" -c "import json,sys; print(json.loads(sys.argv[1])['storage_path'])" "${STATUS_JSON}")"
    ANC_VAL="${ANC_LINE#* }"

    if [[ -n "${ANCHORS_OUTPUT}" ]]; then
      mkdir -p "$(dirname "${ANCHORS_OUTPUT}")"
      if [[ -f "${ANCHORS_OUTPUT}" ]]; then
        grep -v "^${TRUST_DOMAIN} " "${ANCHORS_OUTPUT}" > "${ANCHORS_OUTPUT}.tmp" || true
        mv "${ANCHORS_OUTPUT}.tmp" "${ANCHORS_OUTPUT}"
      fi
      echo "${ANC_LINE}" >> "${ANCHORS_OUTPUT}"
    fi

    echo "============================================================================"
    echo " LCT Standalone Discovery Platform Ready (Runtime: native single-process)"
    echo "============================================================================"
    echo "  Process PID        : ${PLAT_PID} (~45 MB RAM, zero Kind cluster)"
    echo "  Trust Domain       : ${TRUST_DOMAIN}"
    echo "  Service SPIFFE ID  : ${PLAT_SPIFFE}"
    echo "  Discovery mTLS URL : ${PLAT_URL}"
    echo "  CA Seed Endpoint   : ${PLAT_SEED}"
    echo "  SQLite WAL DB      : ${PLAT_DB}"
    echo "  Trust Anchor Line  : ${ANC_LINE}"
    echo "----------------------------------------------------------------------------"
    echo "  Peer Domain Deploy Flags (equal for alpha, beta, pay, or any new domain):"
    echo "    --registry-mode platform \\"
    echo "    --discovery-platform-url ${PLAT_URL} \\"
    echo "    --discovery-platform-spiffe-id ${PLAT_SPIFFE} \\"
    echo "    --seed ${PLAT_SEED}"
    echo "  Peer Trust Pin Command:"
    echo "    bash lineage/scripts/multihost.sh trust add ${TRUST_DOMAIN} ${ANC_VAL}"
    echo "  Platform Admin Pin Command (authorize a business domain on this platform):"
    echo "    ${PY_BIN} -m lineage.registry.platform_server --data-dir ${DATA_DIR} --add-trust-anchor <domain> <sha256:...>"
    echo "============================================================================"
    ;;

  k8s)
    if [[ "${ACTION}" == "stop" ]]; then
      exec bash "${SCRIPT_DIR}/teardown.sh" --roles platform
    fi
    if [[ "${ACTION}" == "status" ]]; then
      exec "${PY_BIN}" "${SCRIPT_DIR}/lct_multihost_cli.py" locator show --roles platform
    fi

    K8S_ARGS=(
      --roles platform
      --registry-mode platform
      --sts-engine none
      --image "${IMAGE_TAG}"
    )
    if [[ -n "${ADVERTISE_IP}" ]]; then
      K8S_ARGS+=(--advertise-ip "${ADVERTISE_IP}")
    fi
    if [[ -n "${BASE_PORT}" ]]; then
      K8S_ARGS+=(--base-port "${BASE_PORT}")
    fi
    for ov in ${PORT_OVERRIDES[@]+"${PORT_OVERRIDES[@]}"}; do
      K8S_ARGS+=(--port-override "${ov}")
    done
    for sd in ${SEEDS[@]+"${SEEDS[@]}"}; do
      K8S_ARGS+=(--seed "${sd}")
    done
    if [[ -n "${ANCHORS_OUTPUT}" ]]; then
      K8S_ARGS+=(--anchors-output "${ANCHORS_OUTPUT}")
    fi
    if [[ "${RECREATE}" == "true" ]]; then
      K8S_ARGS+=(--recreate)
    fi
    if [[ "${SKIP_PREFLIGHT}" == "true" ]]; then
      K8S_ARGS+=(--skip-preflight)
    fi
    if [[ "${WAIT_ALL_READY}" == "true" ]]; then
      K8S_ARGS+=(--wait-all-ready)
    fi

    bash "${SCRIPT_DIR}/deploy-role.sh" "${K8S_ARGS[@]}"

    if [[ ${#TRUST_ANCHORS[@]} -gt 0 ]]; then
      for ta in "${TRUST_ANCHORS[@]}"; do
        td_part="${ta%% *}"
        anc_part="${ta#* }"
        if [[ "${td_part}" == *"="* ]]; then
          anc_part="${td_part#*=}"
          td_part="${td_part%%=*}"
        fi
        "${PY_BIN}" "${SCRIPT_DIR}/lct_multihost_cli.py" trust add "${td_part}" "${anc_part}" --roles platform
      done
    fi
    if [[ -n "${TRUST_ANCHORS_FILE}" ]]; then
      "${PY_BIN}" "${SCRIPT_DIR}/lct_multihost_cli.py" trust import "${TRUST_ANCHORS_FILE}" --yes --roles platform
    fi
    ;;

  *)
    echo "ERROR: Invalid --runtime '${RUNTIME}' (expected 'native' or 'k8s')." >&2
    exit 2
    ;;
esac
