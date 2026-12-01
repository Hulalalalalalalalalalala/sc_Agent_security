# LCT 零 Docker 跨平台原生运行与交互式 Pi 演示指南（macOS + Windows PowerShell + Linux）

本文档说明如何在 **macOS、Windows（原生 PowerShell，无需 Docker Desktop、无需 WSL2、无需 Kind！）与 Linux** 上，仅使用 **Python 3.11+**、**Node.js 22+**（真实开源 `@mariozechner/pi-agent-core`）与标准库 SQLite WAL，以极低资源开销一键运行完整的 **Lineage Capability Tree (LCT)** 四域跨域协同、实时交互式 `Pi` 对话与**跨机人工审批共签（Live Human-in-the-Loop Co-Auth）**系统。

> **既有 Kubernetes / Kind 部署 100% 完整保留**：若需运行 Keycloak 26.5.2 JVM 实证对比、K8s Projected ServiceAccount 令牌校验或四集群云原生隔离基准，请继续使用 [`MULTIHOST_GUIDE.md`](./MULTIHOST_GUIDE.md)。

---

## 1. 资源占用对比与轻量化架构

| 组件 / 角色 | 零 Docker 原生模式（`python -m lineage.native`） | 传统 Kind + Keycloak 模式 |
| :--- | :--- | :--- |
| **中立发现平台 (`platform` / `org-platform.io`)** | 单 Python 进程 **~45–50 MB RAM**，启动 **< 1s**，SQLite WAL (`cards.sqlite3`) 持久化 | Kind 控制面 + 2 Pod（~700 MB RAM） |
| **业务信任域 (`alpha` / `beta` / `pay`)** | 单 Python 进程（自治 CA + 纯 Python RS256 OIDC STS + 撤销 + `LineageSidecar` + 内置 Web 控制台）**~120–180 MB RAM** + 可选原生 Node.js `Pi` 子进程 **~60 MB RAM**，启动 **< 3s** | Kind 集群 + 多 Pod + Keycloak JVM（~1.5–2.5 GB RAM） |
| **四域单机合设演示 (`demo`)** | 1 条命令拉起全部 4 域（`platform + alpha + beta + pay` + 真实 Node.js `Pi` + 双 Web 控制台），总计 **< 260 MB RAM**，**~2–3s 就绪** | 需 4 个 Kind 集群（~6–8 GB RAM） |
| **审计平面** | **零中心审计服务器**：节点本地签名哈希链 + `DistributedAuditor` 经双向 mTLS 1.3 按需重建因果图 | 可选独立 `lctmh-audit` 集群 |
| **密码学与安全边界** | **100% 真实密码学零降级**：独立单域 ES256 CA + `NameConstraints(critical=True)` X.509-SVID mTLS 1.3 + RFC 9449 DPoP + 2048-bit RS256 OIDC + 不可伪造 `NativeWorkloadTokenVerifier` + Node.js 零私钥/零 Shell 工具隔离 | 同等密码学原语 |

---

## 2. 一次性环境准备（macOS / Windows PowerShell / Linux）

### 2.1 macOS / Linux
```bash
# 1. 创建 Python 3.11+ 虚拟环境并安装核心依赖（仅 3 个纯轻量包）
python3 -m venv .venv
source .venv/bin/activate
pip install cryptography httpx pyyaml

# 2. 安装真实开源 Pi Agent 运行时依赖（@mariozechner/pi-agent-core）
(cd lineage/pi_agent && npm ci --omit=dev)

# 3. 本地轻量大模型（可选：也可通过 --llm-url 与 --llm-api-key-file 接入任意云端 OpenAI 兼容 API）
ollama pull qwen2.5:3b
```

### 2.2 Windows 10 / 11（原生 PowerShell — 无需 Docker Desktop，无需 WSL2！）
```powershell
# 1. 确保已安装 Python 3.11+ 与 Node.js 22+（可用 winget 一键安装）：
#    winget install Python.Python.3.12 OpenJS.NodeJS.LTS
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install cryptography httpx pyyaml

# 2. 安装真实开源 Pi Agent 运行时依赖
Push-Location lineage\pi_agent
npm ci --omit=dev
Pop-Location

# 3. （仅多机跨机互联时，在管理员 PowerShell 放行局域网入站端口）
New-NetFirewallRule -DisplayName "LCT-Native-Federation" `
  -Direction Inbound -Action Allow -Protocol TCP `
  -LocalPort 30500-31500 -Profile Any
```

---

## 3. 静态配置 vs. 动态运行时边界（Static vs. Dynamic Separation）

原生架构在代码、磁盘落盘与内置 Web 控制台 (`/api/state`) 中严格区分**静态低频配置**与**动态实时状态**：

| 维度 | 静态配置（`static_config`，持久化落盘 / 低频变更） | 动态运行时状态（`dynamic_state`，内存/实时演化，严禁硬编码） |
| :--- | :--- | :--- |
| **身份与信任锚** | 信任域名 (`org-platform.io`, `org-alpha.io`, `org-beta.io`, `org-payment.io`)、单域根 CA 密钥 (`ca_state.json`, `0600`)、SSH 风格 SHA-256 信任锚 (`trust_anchors.json`) | 短生命周期 `JWT-SVID` / `X.509-SVID`（后台 50% TTL 自动轮换，仅存内存） |
| **发现平台地址** | 独立中立发现平台 URL 与 SPIFFE ID (`platform_config.json` -> `spiffe://org-platform.io/ns/lineage-platform/sa/discovery-platform`，**零 `alpha-directory` 依赖**) | 本机物理局域网 `IP:Port`（`net_detect.py` 自动侦测并过滤 VPN/VMware/WSL 虚拟网卡，`NativeIPWatcher` 在 DHCP/Wi-Fi 切换时零重启自动重签 `SignedDomainDescriptor` 与 `AgentCard`） |
| **智能体目录与策略** | 资源所有者保护策略（`OWNER_PROTECTED_TOOLS`、`ALLOWED_CO_AUTH_TOOLS`）、Sidecar -> `Pi` 固定工具 Schema（零 Shell/FS 工具） | `AgentCard` 动态注册、发现、单调递增 `version`、TTL 过期裁剪与隔离状态（SQLite WAL 持久化） |
| **任务授权与交互** | 无（每笔任务独立动态生成） | 真实人类自由文本 Prompt、每次对话实时签发的 RS256 OIDC + `RootBlock` LCT、多轮 `Pi` LLM 推理与工具选择、**实时人工 `[Approve]`/`[Deny]` 共签 `CoAuthorizedToken`**、按需 `DistributedAuditor` 因果图重建与瞬时子树撤销 |

---

## 4. 一键单机四域交互演示（Solo 1-Laptop Teacher Demo，5 秒启动）

适合在单台 macOS / Windows / Linux 笔记本上立即向老师演示完整四域（`org-platform.io` + `org-alpha.io` + `org-beta.io` + `org-payment.io`）+ 真实开源 `Pi` + 实时人工审批共签：

```bash
# macOS / Linux（Windows PowerShell 将 python3 改为 python，其余参数 100% 一致）
python3 -m lineage.native demo --llm-url http://127.0.0.1:11434/v1 --llm-model qwen2.5:3b
```

（若接入云端 OpenAI 兼容大模型，附加 `--llm-url https://api.openai.com/v1 --llm-model gpt-4o-mini --llm-api-key-file ~/.config/lct/api_key.txt`。）

启动后终端将在 **2–3 秒内**输出四个仅绑定 `127.0.0.1` 的内置 Web 控制台地址（顶栏 4-Console Switcher 一键互跳）：
1. **中立发现平台实时看板（`org-platform.io`）**：`http://127.0.0.1:8887`（SQLite WAL 卡片库 + 实时发现/注册/403 拦截日志，明确标注 `Zero Data-Plane Visibility`）
2. **Alice 交互式 `Pi` 控制台（`org-alpha.io`）**：`http://127.0.0.1:8888`（真实 Node.js `Pi` + Alice 本地实时日历）
3. **Bob 人工审批共签控制台（`org-beta.io`）**：`http://127.0.0.1:8889`（Bob 实时审批弹窗 + 拒绝附言改期建议 + Bob 本地实时日历）
4. **Carol 人工审批共签控制台（`org-payment.io`）**：`http://127.0.0.1:8890`（Carol 实时审批弹窗 + 拒绝附言改期建议 + Carol 本地实时日历）

也可在另外的终端窗口使用纯命令行交互：
```bash
# 终端 B：与真实 Node.js Pi 自由对话并查看实时密码学工具轨迹
python3 -m lineage.native chat --console-url http://127.0.0.1:8888

# 终端 C：监听 Bob 实时人工审批请求（按 a 批准签发 CoAuthorizedToken，按 d 拒绝返回 403）
python3 -m lineage.native approve --console-url http://127.0.0.1:8889

# 终端 D（可选）：监听 Carol 实时人工审批请求
python3 -m lineage.native approve --console-url http://127.0.0.1:8890
```

---

## 5. 四台物理机（macOS + Windows PowerShell 混部）实时互联部署

四台机器（或 3 台业务机 + 1 台任意机器旁路 `platform`）无需任何 Docker / WSL2，所有业务域均为 100% 对等客户端：

### 步骤 1：Machine 4 启动独立中立发现平台 (`org-platform.io`)
```bash
# macOS / Linux / Windows PowerShell（自动侦测本机 LAN IP 并输出 --seed 与信任锚）
python -m lineage.native up --role platform --base-port 30500
```
记下终端输出的：
- `--discovery-platform-url https://<M4_IP>:30501`
- `--seed <M4_IP>:30500`
- `org-platform.io sha256:...`

### 步骤 2：Machines 1 / 2 / 3 对等启动 `alpha` / `beta` / `pay`
```bash
# Machine 1 (macOS — Alice + 真实开源 Node.js Pi + Web 控制台 :8888)
python3 -m lineage.native up --role alpha --with-pi \
  --discovery-platform-url https://<M4_IP>:30501 --seed <M4_IP>:30500 \
  --llm-url http://127.0.0.1:11434/v1 --llm-model qwen2.5:3b --console-port 8888

# Machine 2 (Windows PowerShell — Bob + 实时人工审批共签 UI :8889)
python -m lineage.native up --role beta --interactive-approval `
  --discovery-platform-url https://<M4_IP>:30501 --seed <M4_IP>:30500 `
  --console-port 8889

# Machine 3 (Windows PowerShell / Linux — Carol + Shared Vault MCP :8890)
python -m lineage.native up --role pay --interactive-approval `
  --discovery-platform-url https://<M4_IP>:30501 --seed <M4_IP>:30500 `
  --console-port 8890
```

### 步骤 3：四域信任锚交换与热加载（零重启生效）
将四台机器输出的 4 行 `<domain> sha256:...` 写入同一个 `anchors.txt` 文件，在每台机器执行导入（后台同步器在 2 秒内自动热加载、互认证书并向 `org-platform.io` 完成 `AgentCard` 注册）：

```bash
# 在 Machines 1 / 2 / 3 / 4 分别导入：
python -m lineage.native trust --role alpha    import anchors.txt
python -m lineage.native trust --role beta     import anchors.txt
python -m lineage.native trust --role pay      import anchors.txt
python -m lineage.native trust --role platform import anchors.txt

# 在 Machine 4（platform）添加一个业务域 CA 种子即可通过 Gossip 学习全部业务域公钥束：
python -m lineage.native seeds --role platform add <M1_IP>:31100 <M2_IP>:31200 <M3_IP>:31300
```

---

## 6. 面向老师的 5 分钟现场交互演示脚本（Teacher Live Demo Script）

通过顶栏 4-Console Switcher 打开四个标签页（或并排窗口）：**Platform 看板 (`:8887`)**、**Alice `Pi` 控制台 (`:8888`)**、**Bob 审批控制台 (`:8889`)**、**Carol 审批控制台 (`:8890`)**。

1. **展示中立平台零数据面可见性与动静分离（`:8887` + `:8888`）**：
   - 在 **Platform (`:8887`)** 展示 `org-platform.io` SQLite WAL 持久注册目录、已钉选 4 域 SHA-256 锚点与实时 `REGISTER_OK` / `DISCOVER_QUERY` 日志流，强调顶部 `ZERO DATA-PLANE VISIBILITY`（平台永远看不到对话内容、LCT 令牌和日程明细）；
   - 在 **Alice (`:8888`)** 展示 `STATIC · Persisted on Disk` vs `DYNAMIC · Live / Ephemeral` 与三方差异化本地日历（Alice/Bob/Carol 的私有日程标题仅在各自本地控制台可见，永不外泄）。
2. **演示三方跨域真实 `Pi` 会议协商与实时人工审批共签（核心高潮）**：
   - 在 **Alice (`:8888`)** 点 1 号芯片（或自由输入中文 Prompt）：*「请帮我通过发现平台找到 Bob 和 Carol，查询他们脱敏忙闲日程并对比我的日程，找出三方共同空闲的 1 小时时段，预约一场主题为『LCT 跨域架构评审』的会议」*；
   - 切到 **Platform (`:8887`)** 实时看到 `DISCOVER_QUERY` 脉冲，且无任何会议/用户负载；
   - **Bob (`:8889`)** 与 **Carol (`:8890`)** 依次弹出实时审批卡片（`calendar_free_busy, propose_meeting`）：
     - 可先演示在附言框输入改期理由（如 `"15:00 临时有事，请改约 15:30-16:30"`）后点击 **`[Deny (403)]`** -> Alice 侧 `Pi` 立即收到 `403 OWNER_CONSENT_DENIED` 及人类附言；
     - 点击 **`[Approve & Sign via Domain CA]`** -> Bob/Carol 本域 STS/CA 实时签发 `CoAuthorizedToken` -> `Pi` 仅获取脱敏忙闲时间段（零私有会议标题），自主计算三方唯一 1 小时交集 **`15:00-16:00`** 并完成预约（若撞到忙时会自动收到 `409 CALENDAR_SLOT_CONFLICT`）；
   - 刷新/观察 **Alice (`:8888`) / Bob (`:8889`) / Carol (`:8890`)** 的 **`My Calendar (Live)`** 面板：三方日历同步出现绿色 **`[BOOKED] 15:00-16:00 LCT 跨域架构评审`** 及真实 `MTG-*` 会议号与双主体共签证明！
3. **演示零密钥防越权强写日历 & 防越权查薪资（403 实时阻断）**：
   - 在 Alice 点 3 号芯片尝试调用 Bob 的 `calendar_write`（强写日历）或 4 号芯片尝试读取 `hr_salary_read`；
   - 展示实时 Trace 中 `LineageSidecar` 立即返回 **`403 LATTICE_PERMISSION_DENIED`**（0-RTT 格边界阻断；即使在格内，跨主体单方调用也会在 Bob 侧被 **`403 CROSS_PRINCIPAL_DENIED`** 阻断，且禁共签工具不会触发人工弹窗直接 **`403 COAUTH_TOOL_NOT_PERMITTED`**）。
4. **演示去中心化 3A 审计与瞬时撤销**：
   - 在 Alice 底部审计面板点击 **`Reconstruct Causal Graph`** -> 无中心审计服务器，stateless `DistributedAuditor` 经双向 mTLS 1.3 跨 `org-alpha.io`、`org-beta.io`、`org-payment.io` 拉取各节点签名哈希链并输出 `reconstructed_complete=true, anomalies=[]`；
   - 点击 **`Revoke Task`** -> 立即经本域 `RevocationService` 签发子树撤销事件。
5. **演示中立平台重启零丢失**：
   - 重启 `platform` 进程（`Ctrl+C` 后重新执行 `python -m lineage.native up --role platform`），在 `:8887` 看板日志中可见 `STARTUP_SQLITE_RESTORE`，无需 Bob/Carol 重新注册，全部已验证卡片在 SQLite WAL 中持久保留且版本号防回滚依然生效。
