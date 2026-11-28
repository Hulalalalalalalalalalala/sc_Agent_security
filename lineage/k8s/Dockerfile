# Portable Container Build for Lineage Capability Tree (Milestones 1-5)
# - Cached local build (default when `ghcr.io/rossoctl/examples/weather_tool:pinned` exists):
#   zero network pulls, reuses pre-installed `/app/.venv` (Python 3.12 + cryptography + httpx).
# - Standalone GitHub clone build (`--build-arg BASE_IMAGE=python:3.12-slim`):
#   automatically provisions `/app/.venv` from `lineage/requirements.txt`.
ARG BASE_IMAGE=ghcr.io/rossoctl/examples/weather_tool:pinned
FROM ${BASE_IMAGE}

USER 0
WORKDIR /opt/lct
ENV PYTHONPATH=/opt/lct \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}"

COPY lineage/requirements.txt /opt/lct/lineage/requirements.txt
RUN set -eux; \
    if [ ! -x /app/.venv/bin/python3 ]; then \
      python3 -m venv /app/.venv && \
      /app/.venv/bin/pip install --no-cache-dir -r /opt/lct/lineage/requirements.txt; \
    elif ! /app/.venv/bin/python3 -c "import cryptography, httpx, yaml, jwcrypto" >/dev/null 2>&1; then \
      if command -v uv >/dev/null 2>&1; then \
        uv pip install --python /app/.venv/bin/python3 --no-cache -r /opt/lct/lineage/requirements.txt \
          || /app/.venv/bin/python3 -c "import cryptography, httpx, yaml"; \
      elif [ -x /app/.venv/bin/pip ]; then \
        /app/.venv/bin/pip install --no-cache-dir -r /opt/lct/lineage/requirements.txt \
          || /app/.venv/bin/python3 -c "import cryptography, httpx, yaml"; \
      else \
        /app/.venv/bin/python3 -c "import cryptography, httpx, yaml"; \
      fi; \
    fi; \
    if ! grep -q '^lct:.*:2000:' /etc/group 2>/dev/null && ! grep -q ':2000:' /etc/group 2>/dev/null; then \
      echo 'lct:x:2000:' >> /etc/group; \
    fi; \
    if ! grep -q ':1000:' /etc/passwd 2>/dev/null; then \
      echo 'lct:x:1000:2000:LCT Non-Root Workload:/opt/lct:/sbin/nologin' >> /etc/passwd; \
    fi

COPY --chown=1000:2000 lineage/__init__.py /opt/lct/lineage/__init__.py
COPY --chown=1000:2000 lineage/common /opt/lct/lineage/common
COPY --chown=1000:2000 lineage/a2a /opt/lct/lineage/a2a
COPY --chown=1000:2000 lineage/federation /opt/lct/lineage/federation
COPY --chown=1000:2000 lineage/identity /opt/lct/lineage/identity
COPY --chown=1000:2000 lineage/registry /opt/lct/lineage/registry
COPY --chown=1000:2000 lineage/protocol /opt/lct/lineage/protocol
COPY --chown=1000:2000 lineage/revocation /opt/lct/lineage/revocation
COPY --chown=1000:2000 lineage/verifier /opt/lct/lineage/verifier
COPY --chown=1000:2000 lineage/audit /opt/lct/lineage/audit
COPY --chown=1000:2000 lineage/resilience /opt/lct/lineage/resilience
COPY --chown=1000:2000 lineage/sidecar /opt/lct/lineage/sidecar
COPY --chown=1000:2000 lineage/agents /opt/lct/lineage/agents
COPY --chown=1000:2000 lineage/workspace_agents /opt/lct/lineage/workspace_agents
COPY --chown=1000:2000 lineage/scale /opt/lct/lineage/scale
COPY --chown=1000:2000 lineage/oauth_sts /opt/lct/lineage/oauth_sts
COPY --chown=1000:2000 lineage/k8s/__init__.py /opt/lct/lineage/k8s/__init__.py
COPY --chown=1000:2000 lineage/k8s/bootstrap_services.py /opt/lct/lineage/k8s/bootstrap_services.py
COPY --chown=1000:2000 lineage/k8s/e2e_driver.py /opt/lct/lineage/k8s/e2e_driver.py
COPY --chown=1000:2000 lineage/k8s/workspace_e2e.py /opt/lct/lineage/k8s/workspace_e2e.py
COPY --chown=1000:2000 lineage/k8s/pi_case_study_e2e.py /opt/lct/lineage/k8s/pi_case_study_e2e.py
COPY --chown=1000:2000 lineage/multihost /opt/lct/lineage/multihost

RUN chown 1000:2000 /opt/lct /opt/lct/lineage /opt/lct/lineage/requirements.txt && \
    chmod -R a+rX /app/.venv /opt/lct

USER 1000:2000

ENTRYPOINT ["/app/.venv/bin/python3", "-m", "lineage.k8s.bootstrap_services"]
