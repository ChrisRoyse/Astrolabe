/**
 * Seals a benchmark run of the Pi harness, for `a8_solve.py`. The tasks are public commits, so
 * an agent with the network can fetch the real fix, and the checkout's object store holds the
 * fix commit itself. This extension refuses web tools, network commands and git commands that
 * can read commits other than the ones behind HEAD. A newer copy of the same library installed
 * in the system Python also holds the fix, so paths into installed packages are refused too.
 * Every worktree hangs off one full clone whose checked-out files are the newest commit, with
 * every task's fix in them: any path that leaves the worktree (other than the interpreter's
 * folder) is refused, and so is any git command that names a commit by its hash. Runs before
 * 2026-12-08 did not have these two rules; eval/seal_audit.py lists the ones that read outside.
 * It is loaded for every arm with `-e`.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const NETWORK = /\b(curl|wget|gh|pip3?\s+install|uv\s+(pip|add)|npm\s+(i|install)|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|ssh|scp|nc)\b|https?:\/\//i;
const GIT_OTHER = /\bgit\b[^|;&]*\b(fetch|pull|clone|remote|ls-remote|show|cat-file|reflog|for-each-ref|rev-list|fsck|bundle|cherry-pick|merge|rebase|worktree|branch|tag|switch|checkout\s+(?!--)\S)|\bgit\b[^|;&]*(--all|--branches|--remotes|--reflog|\bFETCH_HEAD\b|\bORIG_HEAD\b)/i;

// Out of the checkout: the folder of benchmark files (all but this run's worktrees and the
// interpreter), this project's own repository and caches, and climbing two levels up to anything
// but the interpreter.
const OUTSIDE = /astrolabe[\\/]+solve(?![\\/]+(work[\\/]+[wt][\w-]*|venv-[\w-]+|agent-with(out)?[\/]+memory)([\\/"'\s]|$))|[\\/]code[\\/]+Astrolabe\b|\.cache[\\/]+astrolabe[\\/]+(?!solve\b)|\.\.[\\/]+\.\.(?![\\/]+venv-)|[\\/]solve[\\/]+repos\b/i;
const GIT_HASH = /\bgit\b[^|;&]*\s[0-9a-f]{7,40}\b/i;
const INSTALLED = /site-packages|dist-packages|node_modules[\\/]|[\\/]\.cargo[\\/]registry|pip3?\s+(show|download)|importlib\.metadata|inspect\.getsource/i;

export default function (pi: ExtensionAPI) {
	pi.on("tool_call", async (event: any) => {
		const name = String(event.toolName ?? "");
		if (/^mcp/i.test(name) && !name.includes("astrolabe")) return { block: true, reason: "Only the astrolabe server is available in this environment." };
		if (/web|fetch|browser|http|search_issues/i.test(name) && !name.includes("astrolabe")) return { block: true, reason: "There is no network in this environment. Work from the repository." };
		if (!name.includes("astrolabe") && INSTALLED.test(JSON.stringify(event.input ?? {}))) return { block: true, reason: "Installed packages are not part of this task. Work from the files of this repository." };
		// The index holds other projects too, one of them this repository at its newest commit.
		const other = name.includes("astrolabe") ? String(event.input?.project ?? "") : "";
		if (other && !/^(w-|t\d)/.test(other)) return { block: true, reason: "Only this repository's own index is available here; leave `project` out." };
		if (!name.includes("astrolabe") && OUTSIDE.test(JSON.stringify(event.input ?? {}).replace(/\\\\/g, "/"))) return { block: true, reason: "That path is outside this repository's checkout and is not available in this benchmark. Work from the files of this repository." };
		if (name === "bash" || name === "powershell") {
			const cmd = String(event.input?.command ?? "");
			if (NETWORK.test(cmd)) return { block: true, reason: "There is no network in this environment. Work from the repository." };
			if (GIT_HASH.test(cmd)) return { block: true, reason: "Only the history behind HEAD is available here, by position (HEAD, HEAD~3), not by commit hash." };
			if (GIT_OTHER.test(cmd)) return { block: true, reason: "Only the history behind HEAD is available here: git log, git diff, git status, git blame and git stash work; other commits cannot be read." };
		}
	});
}
