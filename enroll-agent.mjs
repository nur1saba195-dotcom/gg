import fs from 'node:fs/promises';
import os from 'node:os';

const [server, username, password, label] = process.argv.slice(2);
if (!server || !username || !password || !label) {
  console.error('Usage: node enroll-agent.mjs <dashboard-url> <admin-user> <admin-password> <agent-label>');
  process.exit(2);
}
const base = server.replace(/\/+$/, '');
const res = await fetch(`${base}/api/enroll`, {
  method: 'POST',
  headers: {'content-type':'application/json'},
  body: JSON.stringify({username, password, label})
});
const data = await res.json().catch(() => ({}));
if (!res.ok || !data.token) {
  console.error(`Enrollment failed (${res.status}): ${data.error || 'unknown error'}`);
  process.exit(1);
}
await fs.mkdir('/etc/vps-gurad', {recursive:true});
const env = [
  `VPS_GURAD_SERVER=${base}`,
  `VPS_GURAD_AGENT_TOKEN=${data.token}`,
  `VPS_GURAD_AGENT_ID=${data.agentId || label}`,
  `VPS_GURAD_AUTO_IP=${os.hostname()}`
].join('\n') + '\n';
await fs.writeFile('/etc/vps-gurad/agent.env', env, {mode:0o600});
console.log(`Agent enrolled automatically as ${data.agentId || label}. Token stored in /etc/vps-gurad/agent.env`);
