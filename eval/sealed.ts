/**
 * Seals a benchmark run of the Pi harness, for `a8_solve.py`. The tasks are public commits, so
 * an agent with the network can fetch the real fix, and the checkout's object store holds the
 * fix commit itself. This extension refuses web tools, network commands and git commands that
 * can read commits other than the ones behind HEAD. A newer copy of the same library installed
 * in the system Python also holds the fix, so paths into installed packages are refused too.
 * It is loaded for every arm with `-e`.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const NETWORK = /\b(curl|wget|gh|pip3?\s+install|uv\s+(pip|add)|npm\s+(i|install)|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|ssh|scp|nc)\b|https?:\/\//i;
const GIT_OTHER = /\bgit\b[^|;&]*\b(fetch|pull|clone|remote|ls-remote|show|cat-file|reflog|for-each-ref|rev-list|fsck|bundle|cherry-pick|merge|rebase|worktree|branch|tag|switch|checkout\s+(?!--)\S)|\bgit\b[^|;&]*(--all|--branches|--remotes|--reflog|\bFETCH_HEAD\b|\bORIG_HEAD\b)/i;

const INSTALLED = /site-packages|dist-packages|node_modules[\\/]|[\\/]\.cargo[\\/]registry|pip3?\s+(show|download)|importlib\.metadata|inspect\.getsource/i;

export default function (pi: ExtensionAPI) {
	pi.on("tool_call", async (event: any) => {
		const name = String(event.toolName ?? "");
		if (/^mcp/i.test(name) && !name.includes("astrolabe")) return { block: true, reason: "Only the astrolabe server is available in this environment." };
		if (/web|fetch|browser|http|search_issues/i.test(name) && !name.includes("astrolabe")) return { block: true, reason: "There is no network in this environment. Work from the repository." };
		if (!name.includes("astrolabe") && INSTALLED.test(JSON.stringify(event.input ?? {}))) return { block: true, reason: "Installed packages are not part of this task. Work from the files of this repository." };
		if (name === "bash" || name === "powershell") {
			const cmd = String(event.input?.command ?? "");
			if (NETWORK.test(cmd)) return { block: true, reason: "There is no network in this environment. Work from the repository." };
			if (GIT_OTHER.test(cmd)) return { block: true, reason: "Only the history behind HEAD is available here: git log, git diff, git status, git blame and git stash work; other commits cannot be read." };
		}
	});
}
