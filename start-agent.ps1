$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$PythonExe = Join-Path $ProjectRoot ".venv-agent\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $PythonExe -PathType Leaf)) {
    throw ".venv-agent was not found. Use the existing Python 3.12 agent environment."
}

$AgentConfig = & $PythonExe -c @"
from dotenv import dotenv_values
from pathlib import Path
import os
values = dotenv_values(Path(r'$ProjectRoot') / '.env')
missing = []
seed = os.getenv('AGENT_SEED_PHRASE') or str(values.get('AGENT_SEED_PHRASE') or '').strip()
agent_key = os.getenv('SCAMSHIELD_AGENT_API_KEY') or str(values.get('SCAMSHIELD_AGENT_API_KEY') or '').strip()
backend_url = (
    os.getenv('SCAMSHIELD_API_URL')
    or str(values.get('SCAMSHIELD_API_URL') or '')
    or 'http://127.0.0.1:8000'
).rstrip('/')
port_text = os.getenv('AGENT_PORT') or str(values.get('AGENT_PORT') or '8001')
if not seed:
    missing.append('AGENT_SEED_PHRASE')
if not agent_key:
    missing.append('SCAMSHIELD_AGENT_API_KEY')
if backend_url != 'http://127.0.0.1:8000':
    missing.append('SCAMSHIELD_API_URL_MUST_BE_127.0.0.1_8000')
try:
    port = int(port_text)
    if not 1 <= port <= 65535:
        missing.append('AGENT_PORT_INVALID')
except ValueError:
    missing.append('AGENT_PORT_INVALID')
print('ok' if not missing else ','.join(missing))
"@

if ($AgentConfig -ne "ok") {
    throw "Set the following missing environment variable(s) in .env before starting the agent: $AgentConfig"
}

Push-Location $ProjectRoot
try {
    & $PythonExe -m agents.scamshield_uagent.agent
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
