/**
 * Seal for the real-agent ask runs (#1185): no network, so an agent cannot read a fix or a
 * discussion of the issue it was given. Nothing else is refused. Loaded with `-e`.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const WORDS = ["curl ", "wget ", "gh ", "http://", "https://", "invoke-webrequest", "invoke-restmethod", "iwr ", "irm ", "pip install", "npm install", "ssh ", "git fetch", "git pull", "git clone"];

export default function (pi: ExtensionAPI) {
	pi.on("tool_call", async (event: any) => {
		const name = String(event.toolName ?? "").toLowerCase();
		if (name.startsWith("mcp") && !name.includes("astrolabe")) return { block: true, reason: "Only the astrolabe server is available in this environment." };
		if (!name.includes("astrolabe") && ["web", "fetch", "browser", "search_issues"].some((w) => name.includes(w))) return { block: true, reason: "There is no network in this environment. Work from the repository." };
		const text = JSON.stringify(event.input ?? {}).toLowerCase();
		if (!name.includes("astrolabe") && WORDS.some((w) => text.includes(w))) return { block: true, reason: "There is no network in this environment. Work from the repository." };
		return undefined;
	});
}
