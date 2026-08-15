# VPS Gurad Windows installer. Run PowerShell as Administrator.
$ErrorActionPreference = 'Stop'
$Root = "$env:ProgramData\VPS-Gurad"
New-Item -ItemType Directory -Force -Path $Root | Out-Null
if (-not (Get-Command node.exe -ErrorAction SilentlyContinue)) {
  if (Get-Command winget.exe -ErrorAction SilentlyContinue) {
    winget install --id OpenJS.NodeJS.LTS -e --silent --accept-package-agreements --accept-source-agreements
  } else { throw 'Node.js 20+ is required. Install Node.js LTS, then rerun this script.' }
}
Copy-Item "$PSScriptRoot\agent.js","$PSScriptRoot\package.json" -Destination $Root -Force
Set-Location $Root
npm install --omit=dev --no-audit --no-fund
$server = Read-Host 'Dashboard URL (HTTPS recommended)'
$user = Read-Host 'Dashboard admin username'
$secure = Read-Host 'Dashboard admin password' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
$pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
$label = "$env:COMPUTERNAME"
$body = @{username=$user;password=$pass;label=$label} | ConvertTo-Json
$r = Invoke-RestMethod -Uri ($server.TrimEnd('/') + '/api/enroll') -Method Post -ContentType 'application/json' -Body $body
@("VPS_GURAD_SERVER=$($server.TrimEnd('/'))","VPS_GURAD_AGENT_TOKEN=$($r.token)","VPS_GURAD_AGENT_ID=$($r.agentId)") | Set-Content "$Root\agent.env" -Encoding ascii
$env:VPS_GURAD_SERVER=$server.TrimEnd('/')
$env:VPS_GURAD_AGENT_TOKEN=$r.token
$env:VPS_GURAD_AGENT_ID=$r.agentId
$action = New-ScheduledTaskAction -Execute (Get-Command node.exe).Source -Argument "`"$Root\agent.js`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
Register-ScheduledTask -TaskName 'VPS-Gurad Agent' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'VPS-Gurad Agent'
Write-Host "VPS Gurad installed and auto-enrolled as $($r.agentId)."
