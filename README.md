# 🛡️ VPS Gurad 4.0 — Multi-Attack Detection & Auto-Block

> **Professional host-level VPS security, fleet monitoring and automatic firewall response.**

VPS Gurad provides a central dashboard plus a lightweight agent on every protected VPS. The agent continuously evaluates network/authentication signals, scores suspicious activity and automatically blocks confirmed abusive source IPs at the local firewall.

## ⚠️ Important security reality

No host-level program can honestly guarantee **100% protection against every DDoS or attack**. A sufficiently large volumetric attack can saturate the provider link before traffic reaches the VPS.

Use two layers in production:

1. 🌐 **Provider/upstream DDoS mitigation** — absorbs volumetric traffic before the VPS link is saturated.
2. 🛡️ **VPS Gurad** — detects and blocks attack patterns that reach the host.

VPS Gurad does not inspect passwords or private packet payloads. Login detection uses only the minimum metadata required to identify repeated failed attempts.

## 🚨 What it detects

| Detector | Layer | Response |
|---|---|---|
| 🔥 Connection flood | TCP/Host | Score + automatic source-IP block |
| ⚡ SYN flood | TCP/Host | Half-open burst detection + block |
| 🔎 Port scan | TCP/Host | Destination-port spread detection + block |
| 🔐 SSH/login brute force | Auth logs | Rolling failed-login detection + block |
| 🌊 UDP flood signal | UDP/Host | Rate signal + automatic response |
| 🌐 HTTP/L7 flood | Nginx/Apache logs | Request-rate detection + block |
| 🧱 Kernel SYN/UDP limits | Kernel | Drops excessive packets before Node.js |
| 🛡️ IPv4 + IPv6 firewall block | Host firewall | Dedicated removable `VPS_GURAD` chain |

## ✨ Pro features

- 🤖 Automatic per-VPS enrollment
- 🔑 Fresh per-agent tokens generated automatically
- 🆔 Agent ID from VPS hostname
- 🌐 Automatic local-interface address discovery
- 🚫 Temporary automatic firewall blocking
- ♻️ Automatic unblock after the configured period
- 🔥 IPv4 + IPv6 firewall handling on Linux
- 🐧 Debian, Ubuntu and RHEL-family Linux support where required tools exist
- 🪟 Windows Server / Windows 10+ with Defender Firewall
- 🐳 Docker host deployment with required host networking/firewall access
- 🔄 systemd auto-start and auto-restart on Linux
- 🧠 Bounded maps/sets and rolling windows to reduce attack-time resource growth
- 🔐 scrypt password hashing, timing-safe checks and per-agent tokens
- 🪖 Helmet security headers
- 🧹 No password logging or raw packet-payload logging

## 🚀 Recommended Linux install

Requires **Node.js 20+**:

```bash
sudo ./install.sh
```

Available modes:

```bash
sudo ./install.sh
sudo ./install.sh --dashboard-only
sudo ./install.sh --agent-only
sudo ./install.sh --reset-credentials
sudo ./install.sh --uninstall
```

### 🤖 Auto-enrollment

On an additional VPS:

```bash
sudo ./install.sh --agent-only
```

The installer authenticates to `/api/enroll`, receives a **fresh per-agent token**, detects the hostname automatically and stores the configuration in:

```text
/etc/vps-gurad/agent.env
```

No manual token copy/paste is required. The agent supports environment-only deployment, so an agent-only VPS does **not** need a local `config.json`.

## 🔐 Dashboard

Default binding:

```text
http://127.0.0.1:8787
```

For remote administration use an authenticated HTTPS reverse proxy or SSH tunnel. **Do not expose the raw dashboard directly to the public internet.**

## 🧱 Kernel protection

Linux only:

```bash
sudo ./kernel-hardening.sh
sudo ./kernel-hardening.sh --status
sudo ./kernel-hardening.sh --remove
```

The rules use dedicated chains and are designed to be removable. Review the script and existing firewall policy before production deployment.

> 💡 Kernel limiting is a second layer, not a replacement for upstream DDoS mitigation.

## 🪟 Windows

Run PowerShell as Administrator:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\install-windows.ps1
```

Windows source-IP blocking uses Windows Defender Firewall.

## 🐳 Docker

The container must be able to reach the **host** networking/firewall layer. A normal isolated container cannot modify the host firewall. Review `docker-compose.yml` carefully; host networking and `NET_ADMIN`/equivalent privileges may be required.

## 📊 Fleet dashboard

Each protected VPS reports:

- 🟢 Online/offline state
- 💻 Hostname and OS
- 🌐 Local addresses
- 🔥 Connection count
- 🚫 Active blocked-source count
- ⚡ CPU usage
- 🧠 Agent memory usage
- 🚨 Suspicious IPs and detection reasons
- 📈 Attack scores
- 🕒 Last report time

**Use a unique token for every VPS. Never share tokens.**

## 🧯 Resource-safety design

Attack detection should never become the attack itself. VPS Gurad uses capped maps/sets, rolling timestamp windows, bounded log reads, subprocess timeouts, limited report sizes and temporary blocks. systemd also restarts the agent after crashes.

These measures reduce self-overload risk; they cannot prevent an upstream volumetric DDoS from saturating the VPS network link.

## 🧪 Tests

```bash
node tests/test-agent-logic.mjs
node tests/test-http-detector.mjs
node tests/test-server-logic.mjs
node tests/test-tick-logic.mjs
bash tests/test-install-sh.sh
```

## ⚙️ Production checklist

- 🌐 Put provider/upstream DDoS mitigation in front of the VPS.
- 🔒 Keep the dashboard behind HTTPS/authentication.
- 🔑 Give every VPS its own token.
- 📁 Protect `config.json`, `agents.json` and `/etc/vps-gurad/agent.env`.
- 🔥 Review firewall rules before enabling kernel protection.
- 📊 Tune thresholds for real application traffic.
- 🧪 Stage-test automatic blocking before fleet-wide deployment.
- 💾 Back up firewall configuration.
- 🚫 Never publish credentials, tokens or secret configuration.

## 🏁 Scope

**VPS Gurad is:** host-level attack detection, automatic firewall blocking and centralized VPS security monitoring.

**VPS Gurad is not:** a provider-level DDoS scrubbing network, WAF, or guarantee against every possible attack.

For strongest protection combine **provider DDoS mitigation + VPS Gurad + application-specific security controls**.
