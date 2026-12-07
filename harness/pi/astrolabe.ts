/**
 * Astrolabe copilot for the Pi harness: the index answers before the model has to ask.
 *
 * Four moments, each one process call to the local `astrolabe` binary (a few ms to ~50 ms):
 *  1. Before the first thought on a task: the code to read for it (`context`), what is known to
 *     be wrong in those files (`diagnose`), and once per session what the repository is (`orient`).
 *  2. After each successful edit or write: what usually changes with that file and is absent,
 *     callers outside the change, and the tests to run (`check`, `impact`).
 *  3. After a command that failed: the functions the stack frames point at (`locate`), and the
 *     failure is recorded against that code; when the same command later passes it is recorded
 *     as fixed. `diagnose` lists unresolved failures in every later session.
 *  4. After each turn: names the model used in its reasoning or text that it has not been told
 *     about are looked up (`explain`), and the exact ones are placed before its next thought.
 *
 *  5. Before the run ends: if files were changed and no test command ran after the last change,
 *     the tests that reach those files are named and the model is asked, once, to run them. If a
 *     failure was fixed in this run, it is asked, once, to record the cause in one sentence so a
 *     later session starts knowing it.
 *
 * Nothing here calls a model, and nothing is injected twice. Set ASTROLABE_COPILOT=off to
 * disable, or use /astrolabe off inside a session. A line of counts per run is appended to
 * ~/.cache/astrolabe/harness/log.jsonl.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, relative, resolve } from "node:path";

const EXE = process.env.ASTROLABE_BIN ?? join(process.env.LOCALAPPDATA ?? join(homedir(), ".local"), "Programs", "astrolabe", "astrolabe.exe");
const LOG_DIR = join(homedir(), ".cache", "astrolabe", "harness");
const SESSION_CHARS = 36_000; // most text injected in one session (about 9,000 tokens)
const FAILED = /(Traceback \(most recent call last\)|\bFAILED\b|\b\d+ failed\b|AssertionError|panicked at|--- FAIL|error\[E\d+\]|^E {3}|\berror TS\d+|Exception in thread)/m;
const PASSED = /(\b\d+ passed\b|^ok\b|test result: ok|\bPASS\b)/m;
const NAME = /`([A-Za-z_][\w.:]{3,60})`|\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+|[a-z][a-z0-9]*(?:_[a-z0-9]+){1,5})\b/g;
const TEST_COMMAND = /(pytest|py\.test|unittest|cargo (test|nextest)|go test|npm (run )?test|pnpm (run )?test|yarn test|jest|vitest|mocha|make (test|check)|tox|ctest|dotnet test|mvn (test|verify)|gradle(w)? test|rspec|phpunit)/;
const COMMON = new Set(["file_path", "tool_call", "tool_calls", "to_string", "is_error", "new_string", "old_string"]);

type Packet = { text: string; status: string; items: number };

function call(cwd: string, tool: string, args: Record<string, unknown>, timeout = 6000): Packet | null {
	let text = "";
	try {
		text = execFileSync(EXE, ["call", tool, JSON.stringify(args)], { cwd, timeout, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
	} catch (e: any) {
		text = typeof e?.stdout === "string" ? e.stdout : "";
	}
	if (!text.startsWith("status ")) return null;
	const head = text.slice(0, text.indexOf("\n"));
	return { text: text.trimEnd(), status: head.split(" ")[1] ?? "", items: Number(head.match(/(\d+) items/)?.[1] ?? 0) };
}

function body(p: Packet): string {
	return p.text
		.split("\n")
		.slice(1)
		.filter((l) => !l.startsWith("next  "))
		.join("\n");
}

function textOf(content: any): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content.map((c) => (c?.type === "text" ? c.text : c?.type === "thinking" ? c.thinking : "")).join("\n");
}

export default function (pi: ExtensionAPI) {
	if (!existsSync(EXE)) return;
	let on = (process.env.ASTROLABE_COPILOT ?? "on") !== "off" && !process.env.QWEN_NO_ASTROLABE;
	let root: string | null | undefined; // undefined: not looked up; null: no index here
	let oriented = false;
	let used = 0;
	const told = new Set<string>();
	const failing = new Map<string, string>(); // command -> receipt or "" of the code it failed in
	const counts = { brief: 0, edit: 0, failure: 0, fixed: 0, thought: 0, verify: 0, chars: 0 };
	const edited = new Set<string>(); // files changed since a test command last ran
	let fixedThisRun = false;
	let nudged = false;

	const room = (text: string) => on && used + text.length <= SESSION_CHARS;
	const spend = (kind: keyof typeof counts, text: string) => {
		used += text.length;
		counts[kind] += 1;
		counts.chars += text.length;
	};

	/** The indexed project that holds the working directory, indexing it once if it is new. */
	function project(cwd: string): string | null {
		if (root !== undefined) return root;
		let p = call(cwd, "orient", { area: "index", budget_tokens: 200 }, 20_000);
		if (!p || p.text.includes("project_unknown")) {
			try {
				execFileSync("git", ["rev-parse", "--show-toplevel"], { cwd, timeout: 3000, stdio: ["ignore", "pipe", "ignore"] });
				execFileSync(EXE, ["ensure"], { cwd, timeout: 180_000, stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
				p = call(cwd, "orient", { area: "index", budget_tokens: 200 }, 20_000);
			} catch {
				p = null;
			}
		}
		const line = p?.text.split("\n").find((l) => l.startsWith("project "));
		root = line ? (line.split(" · root ")[1] ?? "").trim() || null : null;
		return root;
	}

	function rel(cwd: string, path: string): string | null {
		const r = project(cwd);
		if (!r) return null;
		const out = relative(resolve(r), resolve(cwd, path)).replace(/\\/g, "/");
		return out.startsWith("..") ? null : out;
	}

	pi.on("before_agent_start", async (event: any, ctx) => {
		nudged = false;
		fixedThisRun = false;
		if (!on || event.messageType !== "user") return;
		const prompt = String(event.prompt ?? "").trim();
		if (prompt.length < 15 || prompt.startsWith("/") || !project(ctx.cwd)) return;
		const parts: string[] = [];
		if (!oriented) {
			const o = call(ctx.cwd, "orient", { budget_tokens: 450 });
			if (o && o.status === "exact") parts.push(`What this repository is:\n${body(o)}`);
			oriented = true;
		}
		const c = call(ctx.cwd, "context", { task: prompt.slice(0, 600), budget_tokens: 1100 });
		if (c && c.items > 0 && c.status !== "error") {
			parts.push(`Code for this task (status ${c.status}; lines marked [..] say why each was chosen):\n${body(c)}`);
			const files = [...new Set([...c.text.matchAll(/^\w+ {2}([\w./@+-]+\.\w+):\d+/gm)].map((m) => m[1]))].slice(0, 3);
			if (files.length) {
				const d = call(ctx.cwd, "diagnose", { files, budget_tokens: 420 });
				if (d && d.items > 0) parts.push(`Known problems in those files:\n${body(d)}`);
			}
		}
		if (!parts.length) return;
		const text =
			"[astrolabe, automatic] Facts from the index of this repository, gathered for this task before you start. " +
			"`exact` facts are recorded; `candidate` lines are leads to verify by reading. r:xxxx receipts can be passed to the astrolabe tools.\n\n" +
			parts.join("\n\n");
		if (!room(text)) return;
		spend("brief", text);
		return { message: { customType: "astrolabe", content: text, display: false } };
	});

	pi.on("tool_result", async (event: any, ctx) => {
		if (!on || event.isError && event.toolName !== "bash" && event.toolName !== "powershell") return;
		const input = (event.input ?? {}) as Record<string, any>;
		let add = "";
		if (event.toolName === "edit" || event.toolName === "write") {
			const file = rel(ctx.cwd, String(input.path ?? input.file_path ?? ""));
			if (!file) return;
			edited.add(file);
			const lines: string[] = [];
			for (const [tool, keep] of [
				["check", /^(usually changes too|departs from a convention)/],
				["impact", /^(callers outside the change|tests to run)/],
			] as const) {
				const p = call(ctx.cwd, tool, { files: [file], budget_tokens: 300 });
				if (!p || p.items === 0) continue;
				let keeping = false;
				for (const l of body(p).split("\n")) {
					if (!l.startsWith(" ")) keeping = keep.test(l);
					if (keeping && !l.includes("left out")) lines.push(l);
				}
			}
			const fresh = lines.filter((l) => l.startsWith(" ") && !told.has(`${file}|${l}`));
			if (!fresh.length) return;
			lines.forEach((l) => told.add(`${file}|${l}`));
			add = `[astrolabe, automatic] ${file} was changed. From the index (before this edit):\n${lines.join("\n")}`;
			if (!room(add)) return;
			spend("edit", add);
		} else if (event.toolName === "bash" || event.toolName === "powershell") {
			const out = textOf(event.content);
			const cmd = String(input.command ?? "").slice(0, 300);
			if (!cmd || !project(ctx.cwd)) return;
			if (TEST_COMMAND.test(cmd)) edited.clear();
			if (FAILED.test(out)) {
				const p = call(ctx.cwd, "locate", { text: out.slice(-2500), limit: 4, budget_tokens: 260 });
				const frames = p && p.items > 0 ? body(p).split("\n").filter((l) => l.includes("[frame ")) : [];
				const receipt = frames[0]?.match(/\br:[0-9a-z]+\b/)?.[0] ?? "";
				if (!failing.has(cmd)) {
					const first = out.split("\n").find((l) => FAILED.test(l)) ?? "";
					call(ctx.cwd, "record", { kind: "test", outcome: "fail", text: `${cmd} :: ${first}`.slice(0, 500), ...(receipt ? { atom: receipt } : {}) });
					failing.set(cmd, receipt);
				}
				if (!frames.length || frames.every((l) => told.has(l))) return;
				frames.forEach((l) => told.add(l));
				add = `[astrolabe, automatic] The failure's stack frames are inside:\n${frames.join("\n")}`;
				if (!room(add)) return;
				spend("failure", add);
			} else if (failing.has(cmd) && PASSED.test(out)) {
				const receipt = failing.get(cmd) ?? "";
				call(ctx.cwd, "record", { kind: "test", outcome: "fixed", text: `${cmd} :: passes`.slice(0, 500), ...(receipt ? { atom: receipt } : {}) });
				failing.delete(cmd);
				counts.fixed += 1;
				fixedThisRun = true;
				return;
			} else return;
		} else return;
		const content = Array.isArray(event.content) ? [...event.content, { type: "text", text: `\n${add}` }] : [{ type: "text", text: `${textOf(event.content)}\n${add}` }];
		return { content };
	});

	pi.on("turn_end", async (event: any, ctx) => {
		if (!on || event.outcome !== "completed" || !(event.toolResults?.length > 0) || !project(ctx.cwd)) return;
		const said = textOf(event.message?.content);
		const names: string[] = [];
		for (const m of said.matchAll(NAME)) {
			const n = (m[1] ?? m[2] ?? "").replace(/[.:]+$/, "");
			if (n.length >= 6 && !COMMON.has(n) && !told.has(n) && !names.includes(n)) names.push(n);
		}
		const cards: string[] = [];
		for (const n of names.slice(0, 12)) {
			told.add(n);
			if (cards.length >= 3) continue;
			const p = call(ctx.cwd, "explain", { atom: n, detail: 2, budget_tokens: 220 }, 3000);
			if (p && p.status === "exact" && p.items === 1) cards.push(body(p));
		}
		if (!cards.length) return;
		const text = `[astrolabe, automatic] Names you just used, as the index records them (exact):\n${cards.join("\n")}`;
		if (!room(text)) return;
		spend("thought", text);
		return { entries: [...event.entries, { type: "custom_message", customType: "astrolabe", content: text, display: false }] };
	});

	pi.on("agent_before_settle", async (event: any, ctx) => {
		if (!on || nudged || !project(ctx.cwd)) return;
		const asks: string[] = [];
		if (edited.size) {
			const files = [...edited].slice(0, 8);
			const p = call(ctx.cwd, "impact", { files, budget_tokens: 320 });
			const tests: string[] = [];
			let keeping = false;
			for (const l of p ? body(p).split("\n") : []) {
				if (!l.startsWith(" ")) keeping = l.startsWith("tests to run");
				else if (keeping && !l.includes("left out")) tests.push(l);
			}
			asks.push(
				`You changed ${files.join(", ")} and no test command has run since. ` +
					(tests.length ? `Tests the index says reach that code:\n${tests.join("\n")}\nRun them (or the project's test command) now and fix what fails.` : "The index records no test reaching that code; run the project's tests or exercise the change directly, and say plainly if it could not be verified."),
			);
		}
		if (fixedThisRun) asks.push("A failing command now passes. Call `record` once with kind `bug`, outcome `fixed`, the atom you fixed, and one sentence saying what the cause was, so a later session starts knowing it.");
		if (!asks.length) return;
		nudged = true;
		const text = `[astrolabe, automatic] Before you finish:\n${asks.join("\n")}`;
		if (!room(text)) return;
		spend("verify", text);
		return { entries: [...event.entries, { type: "custom_message", customType: "astrolabe", content: text, display: false }], continue: true };
	});

	pi.on("agent_settled", async (_e: any, ctx) => {
		if (!counts.chars && !counts.fixed) return;
		try {
			mkdirSync(LOG_DIR, { recursive: true });
			appendFileSync(join(LOG_DIR, "log.jsonl"), `${JSON.stringify({ at: new Date().toISOString(), cwd: ctx.cwd, ...counts })}\n`);
		} catch {}
	});

	pi.registerCommand("astrolabe", {
		description: "Astrolabe copilot: /astrolabe [on|off] shows or switches automatic injection",
		handler: async (args, ctx) => {
			const a = (args ?? "").trim().toLowerCase();
			if (a === "on" || a === "off") on = a === "on";
			ctx.ui.notify(`Astrolabe copilot ${on ? "on" : "off"} · this session: ${JSON.stringify(counts)} · project root: ${root ?? "(not indexed)"}`, "info");
		},
	});
}
