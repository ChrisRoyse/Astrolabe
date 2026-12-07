# Builds Astrolabe, installs the binary for the current user and prints client settings.
# Nothing is started and nothing is left running. Usage: pwsh scripts/install.ps1
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$dest = Join-Path $env:LOCALAPPDATA 'Programs\astrolabe'
$exe = Join-Path $dest 'astrolabe.exe'

Push-Location $repo
try { cargo build --release; if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' } } finally { Pop-Location }
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item (Join-Path $repo 'target\release\astrolabe.exe') $exe -Force
Write-Host "installed $(& $exe --version) at $exe"

# The base engine must be present in a supported version; Astrolabe refuses any other.
& $exe projects | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host 'The base engine was not found or is not a supported version.'
    Write-Host 'Install codebase-memory-mcp 0.12.1 from https://github.com/DeusData/codebase-memory-mcp/releases or set ASTROLABE_BASE_BIN.'
    exit 1
}

$json = $exe.Replace([char]92, [char]47)
Write-Host ''
Write-Host 'Index a repository once (re-run after large changes):'
Write-Host "  & `"$exe`" index <path-to-repository>"
Write-Host ''
Write-Host 'Claude Code:'
Write-Host "  claude mcp add astrolabe --scope user -- `"$exe`""
Write-Host ''
Write-Host 'Codex (~/.codex/config.toml):'
Write-Host '  [mcp_servers.astrolabe]'
Write-Host "  command = '$exe'"
Write-Host ''
Write-Host 'llama.cpp and other clients that read an mcpServers file:'
Write-Host "  { `"mcpServers`": { `"astrolabe`": { `"command`": `"$json`", `"args`": [] } } }"
Write-Host ''
Write-Host 'The server answers for the indexed project that contains its working directory; pass `project` to name another.'
