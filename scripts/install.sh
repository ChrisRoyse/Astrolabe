#!/bin/sh
# Builds Astrolabe, installs the binary for the current user and prints client settings.
# Nothing is started and nothing is left running. Usage: sh scripts/install.sh
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
dest="${HOME}/.local/bin"
exe="${dest}/astrolabe"

(cd "$repo" && cargo build --release)
mkdir -p "$dest"
cp "$repo/target/release/astrolabe" "$exe"
echo "installed $("$exe" --version) at $exe"

# The base engine must be present in a supported version; Astrolabe refuses any other.
if ! "$exe" projects >/dev/null; then
    echo "The base engine was not found or is not a supported version."
    echo "Install codebase-memory-mcp 0.12.1 from https://github.com/DeusData/codebase-memory-mcp/releases or set ASTROLABE_BASE_BIN."
    exit 1
fi

cat <<TEXT

Index a repository once (re-run after large changes):
  $exe index <path-to-repository>

Claude Code:
  claude mcp add astrolabe --scope user -- "$exe"

Codex (~/.codex/config.toml):
  [mcp_servers.astrolabe]
  command = "$exe"

llama.cpp and other clients that read an mcpServers file:
  { "mcpServers": { "astrolabe": { "command": "$exe", "args": [] } } }

The server answers for the indexed project that contains its working directory; pass \`project\` to name another.
TEXT
echo
ext="$repo/harness/pi/astrolabe"
agent="${1:-${PI_CODING_AGENT_DIR:-}}"
if [ -n "$agent" ] && [ -d "$agent/extensions" ]; then
    # The extension used to be one file; it must not stay beside the folder or it would load twice.
    [ -f "$agent/extensions/astrolabe.ts" ] && mv "$agent/extensions/astrolabe.ts" "$agent/extensions/astrolabe.ts.bak"
    if [ -d "$agent/extensions/astrolabe" ]; then rm -rf "$agent/extensions/astrolabe.bak"; mv "$agent/extensions/astrolabe" "$agent/extensions/astrolabe.bak"; fi
    cp -r "$ext" "$agent/extensions/astrolabe"
    echo "Pi coding harness: installed the extension at $agent/extensions/astrolabe (the earlier copy, if any, is beside it with .bak)."
    echo "  It reads each turn of the agent and puts the index's answer before its next one. ASTROLABE_COPILOT=off disables it."
else
    echo "Pi coding harness: pass the agent directory as the first argument to install the extension, or copy"
    echo "  $ext into <agent directory>/extensions/"
fi
