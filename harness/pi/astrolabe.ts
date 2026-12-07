/**
 * Astrolabe copilot for the Pi harness: the index answers the question the model is working on.
 *
 * The extension keeps a picture of the session (the task, the files the model has seen, what it
 * was already told, how its commands ended, what it changed) and at each moment below places
 * the smallest recorded answer in front of the model's next thought. Each answer is one process
 * call to the local `astrolabe` binary (a few ms to ~50 ms). No model is called here.
 *
 *  brief    before the first thought on a task: where the code for it is (`context`), and any
 *           failure recorded against those files that nothing later marked fixed (`diagnose`)
 *  search   when the model searches for a name (grep, find, or a shell grep): where that name is
 *           defined, what calls it and which tests reach it (`explain`)
 *  read     the first time it opens a source file: the tests that reach that file and failures
 *           recorded against it (`impact`, `diagnose`)
 *  thought  after each turn: questions in its reasoning (who calls X, where is X, which tests,
 *           why did X change) and names it used without having been told about them are answered
 *           (`trace`, `explain`, `impact`, `history`)
 *  edit     after a successful edit: what usually changes with that file and is absent, callers
 *           outside the change, tests to run (`check`, `impact`)
 *  failure  after a command that failed: the functions the stack frames point at (`locate`); the
 *           failure is recorded, and recorded as fixed when the same command later passes
 *  verify   before the run ends: if files changed and no test ran since, the tests that reach
 *           them are named and the model is asked, once, to run them
 *
 * Nothing is said twice, every injection is capped, and the session has a total cap. For each
 * injection the extension notes the files it named and counts whether the model then opened
 * one (`followed`) and whether one ended up changed (`hit`). Those counts go to
 * ~/.cache/astrolabe/harness/log.jsonl, one line per run; a kind of injection that the log
 * shows is almost never followed is switched off at the next start (see `policy`).
 *
 * ASTROLABE_COPILOT=off disables everything; ASTROLABE_KINDS=brief,search,... pins the kinds
 * (and turns the self-tuning off, for measurements); /astrolabe inside a session shows counts.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, relative, resolve } from "node:path";

const EXE = process.env.ASTROLABE_BIN ?? join(process.env.LOCALAPPDATA ?? join(homedir(), ".local"), "Programs", "astrolabe", "astrolabe.exe");
const LOG = join(homedir(), ".cache", "astrolabe", "harness", "log.jsonl");
const TRACE = process.env.ASTROLABE_TRACE; // a file that receives every injection in full, for reading afterwards
const KINDS = ["brief", "search", "read", "thought", "edit", "failure", "verify"] as const;
type Kind = (typeof KINDS)[number];
/** Most characters one injection of each kind may carry, and the most for a whole session. */
const CAP: Record<Kind, number> = { brief: 3600, search: 520, read: 420, thought: 900, edit: 700, failure: 600, verify: 700 };
const SESSION_CHARS = 24_000;
/** A kind is switched off when at least this many logged injections were followed or hit less than this often. */
const POLICY_MIN = 40;
const POLICY_RATE = 0.05;

const FAILED = /(Traceback \(most recent call last\)|\bFAILED\b|\b\d+ failed\b|AssertionError|panicked at|--- FAIL|error\[E\d+\]|^E {3}|\berror TS\d+|Exception in thread)/m;
const PASSED = /(\b\d+ passed\b|^ok\b|test result: ok|\bPASS\b)/m;
const NAME = /`([A-Za-z_][\w.:]{3,60})`|\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+|[a-z][a-z0-9]*(?:_[a-z0-9]+){1,5})\b/g;
const TEST_COMMAND = /(pytest|py\.test|unittest|cargo (test|nextest)|go test|npm (run )?test|pnpm (run )?test|yarn test|jest|vitest|mocha|make (test|check)|tox|ctest|dotnet test|mvn (test|verify)|gradle(w)? test|rspec|phpunit)/;
const SHELL_SEARCH = /(?:^|[|;&]\s*)(?:grep|rg|ag|findstr|Select-String)\s+(?:-{1,2}[\w-]+(?:[= ]\d+)?\s+)*(?:"([^"]+)"|'([^']+)'|([^\s|;&"']+))/;
const COMMON = new Set(["file_path", "tool_call", "tool_calls", "to_string", "is_error", "new_string", "old_string", "self", "None", "True", "False"]);
const FILE = /(?:^|[\s(,])([\w./@+-]+\/[\w.@+-]+\.\w{1,6}|[\w@+-]+\.(?:py|rs|go|ts|tsx|js|jsx|java|rb|c|h|cpp|cs|php|rst|md|toml|cfg|json|ya?ml))\b/g;

/** A question in the model's reasoning, by what it asks for. First match wins. */
const ASKS: [RegExp, "callers" | "tests" | "history" | "where"][] = [
	[/\b(who|what|which|where)\b[^.?!\n]{0,40}\b(calls?|callers?|uses?|used|usages?|invoke[sd]?|references?)\b|\b(callers?|call sites?|usages?) of\b|\bcalled from\b/i, "callers"],
	[/\b(which|what|any|where|are there|is there|existing)\b[^.?!\n]{0,40}\btests?\b|\btests?\b[^.?!\n]{0,30}\b(cover|exist|exercise)|\bhow (is|are)\b[^.?!\n]{0,40}\btested\b/i, "tests"],
	[/\bwhy\b[^.?!\n]{0,40}\b(was|is|did|does|were)\b|\b(when|who)\b[^.?!\n]{0,30}\b(added|introduced|changed|removed)\b|\bgit (log|blame)\b/i, "history"],
	[/\b(where|which file)\b[^.?!\n]{0,50}\b(defined|implemented|declared|lives?|located|handled|happens?|comes? from)\b|\b(find|locate|look for|search for|look up|figure out where|check how)\b/i, "where"],
];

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

const body = (p: Packet) => p.text.split("\n").slice(1).filter((l) => !l.startsWith("next  "));

function textOf(content: any): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content.map((c) => (c?.type === "text" ? c.text : c?.type === "thinking" ? c.thinking : "")).join("\n");
}

/** The lines under the headings a caller wants, from a packet whose sections are unindented headings. */
function sections(p: Packet | null, want: RegExp, most: number): string[] {
	const out: string[] = [];
	let keeping = false;
	for (const l of p ? body(p) : []) {
		if (!l.startsWith(" ")) keeping = want.test(l);
		else if (keeping && !l.includes("left out") && out.length < most) out.push(l.trim());
	}
	return out;
}

const filesIn = (text: string) => [...new Set([...text.matchAll(FILE)].map((m) => m[1].replace(/:\d.*$/, "")))];

/** The name a search pattern is looking for, when it is looking for one name. */
function nameIn(pattern: string): string | null {
	const p = pattern
		.replace(/\\[bBswd]|\\s[*+]|[\^$]/g, " ")
		.replace(/\\([.()[\]{}])/g, "$1")
		.replace(/^\s*(def|class|fn|func|function|struct|trait|impl|type|interface|const|let|var|pub)\s+/, "")
		.replace(/[(:=<{\s].*$/, "")
		.trim();
	return /^[A-Za-z_][\w.]{3,60}$/.test(p) && !COMMON.has(p) ? p : null;
}

/** Kinds the log shows are almost never followed. Read once at start; the newest 600 runs. */
function policy(): Set<Kind> {
	const off = new Set<Kind>();
	try {
		const sum: Record<string, { n: number; used: number }> = {};
		for (const line of readFileSync(LOG, "utf8").trim().split("\n").slice(-600)) {
			const by = JSON.parse(line).by ?? {};
			for (const k of Object.keys(by)) {
				sum[k] ??= { n: 0, used: 0 };
				sum[k].n += by[k].n ?? 0;
				sum[k].used += by[k].used ?? 0;
			}
		}
		for (const k of KINDS) if (sum[k] && sum[k].n >= POLICY_MIN && sum[k].used / sum[k].n < POLICY_RATE) off.add(k);
	} catch {}
	return off;
}

export default function (pi: ExtensionAPI) {
	if (!existsSync(EXE)) return;
	let on = (process.env.ASTROLABE_COPILOT ?? "on") !== "off" && !process.env.QWEN_NO_ASTROLABE;
	const pinned = process.env.ASTROLABE_KINDS?.split(",").map((s) => s.trim());
	const off = pinned ? new Set(KINDS.filter((k) => !pinned.includes(k))) : policy();
	let root: string | null | undefined; // undefined: not looked up; null: no index here
	let used = 0;
	let nudged = false;
	let fixedThisRun = false;
	// The picture of the session.
	const seen = new Set<string>(); // files the model has opened or changed
	const told = new Set<string>(); // lines and names already given
	const edited = new Set<string>(); // files changed since a test command last ran
	const changed = new Set<string>(); // files changed in this session
	const failing = new Map<string, string>(); // command -> receipt of the code it failed in
	const marks: { kind: Kind; files: string[]; used: boolean }[] = []; // injections and the files they named
	const by: Record<string, { n: number; chars: number; used: number; hit: number }> = {};
	let fixed = 0;

	/** Admits an injection if its kind is on and there is room; trims it to its cap; notes what it named. */
	function admit(kind: Kind, text: string): string | null {
		if (!on || off.has(kind)) return null;
		if (text.length > CAP[kind]) text = `${text.slice(0, text.lastIndexOf("\n", CAP[kind]))}\n(cut; the astrolabe tools give the rest)`;
		if (used + text.length > SESSION_CHARS) return null;
		used += text.length;
		by[kind] ??= { n: 0, chars: 0, used: 0, hit: 0 };
		by[kind].n += 1;
		by[kind].chars += text.length;
		marks.push({ kind, files: filesIn(text).filter((f) => !seen.has(f)), used: false });
		if (TRACE) {
			try {
				appendFileSync(TRACE, `${JSON.stringify({ kind, text })}\n`);
			} catch {}
		}
		return text;
	}

	/** The model opened or changed a file: injections that named it were followed. */
	function touch(file: string) {
		for (const m of marks) {
			if (!m.used && m.files.includes(file)) {
				m.used = true;
				by[m.kind].used += 1;
			}
		}
		seen.add(file);
	}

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
		if (!r || !path) return null;
		const out = relative(resolve(r), resolve(cwd, path)).replace(/\\/g, "/");
		return out.startsWith("..") ? null : out;
	}

	/** Lines not yet given, remembered as given. */
	const fresh = (lines: string[]) => lines.filter((l) => l && !told.has(l) && (told.add(l), true));

	/** Where a name is defined, what calls it and which tests reach it; null if the index has no single answer. */
	function card(cwd: string, name: string, lead: string, more = false): string | null {
		const p = call(cwd, "explain", { atom: name, detail: 2, budget_tokens: 200 }, 3000);
		if (!p || (p.status !== "exact" && p.status !== "ambiguous") || p.items === 0) return null;
		const lines = body(p)
			.filter((l) => !/^\s+(doc|uses|reads\?|used\?|writes\?)\s/.test(l) && !l.startsWith("`"))
			.map((l) => l.replace(/\s+/g, " ").trim().slice(0, 230));
		const give = fresh(lines).slice(0, 4);
		if (!give.length || !give.some((l) => /^\w+ [\w./@+-]+:\d+/.test(l))) return null;
		if (more && p.status === "exact" && !give.some((l) => /^(used|tests|notes?|recorded) /.test(l))) return null;
		return `${lead}${p.status === "ambiguous" ? ` (${p.items} definitions)` : ""}:\n${give.join("\n")}`;
	}

	pi.on("before_agent_start", async (event: any, ctx) => {
		nudged = false;
		fixedThisRun = false;
		if (!on || event.messageType !== "user") return;
		const task = String(event.prompt ?? "").trim();
		if (task.length < 15 || task.startsWith("/") || !project(ctx.cwd)) return;
		const c = call(ctx.cwd, "context", { task: task.slice(0, 600), budget_tokens: 850 });
		if (!c || c.items === 0 || c.status === "error" || c.status === "not_in_index") return;
		const parts = [`[astrolabe] Where the code for this task is, from the index (${c.status === "exact" ? "recorded" : "leads; confirm by reading"}):`, ...fresh(body(c))];
		const files = [...new Set([...c.text.matchAll(/^\w+ {2}([\w./@+-]+\.\w+):\d+/gm)].map((m) => m[1]))].slice(0, 3);
		const d = files.length ? call(ctx.cwd, "diagnose", { files, budget_tokens: 300 }) : null;
		const recorded = d ? body(d).filter((l) => l.startsWith("  recorded")) : [];
		if (recorded.length) parts.push("failures recorded against those files, not yet marked fixed:", ...fresh(recorded));
		const text = admit("brief", parts.join("\n"));
		if (text) return { message: { customType: "astrolabe", content: text, display: false } };
	});

	pi.on("tool_result", async (event: any, ctx) => {
		if (!on) return;
		const shell = event.toolName === "bash" || event.toolName === "powershell";
		if (event.isError && !shell) return;
		const input = (event.input ?? {}) as Record<string, any>;
		const out = textOf(event.content);
		let add: string | null = null;
		if (event.toolName === "edit" || event.toolName === "write") {
			const file = rel(ctx.cwd, String(input.path ?? input.file_path ?? ""));
			if (!file) return;
			touch(file);
			edited.add(file);
			changed.add(file);
			const lines = [
				...sections(call(ctx.cwd, "check", { files: [file], budget_tokens: 300 }), /^(usually changes too|departs from a convention)/, 3),
				...sections(call(ctx.cwd, "impact", { files: [file], budget_tokens: 300 }), /^(callers outside the change|tests to run)/, 5),
			].filter((l) => ![...changed, ...seen].some((f) => l.startsWith(f)));
			const give = fresh(lines);
			if (give.length) add = admit("edit", `[astrolabe] ${file} changed. Recorded before this edit, not yet touched by you:\n${give.join("\n")}`);
		} else if (event.toolName === "read") {
			const file = rel(ctx.cwd, String(input.path ?? input.file_path ?? ""));
			if (!file) return;
			const first = !seen.has(file);
			touch(file);
			if (!first || /(^|\/)(tests?|testing)\/|(^|\/)test_|_test\.|\.(md|rst|txt|toml|cfg|json|ya?ml|lock)$/.test(file)) return;
			const tests = sections(call(ctx.cwd, "impact", { files: [file], budget_tokens: 260 }), /^tests to run/, 3).map((l) => l.replace(/ {2}reaches (\d+) atoms of .*/, " ($1)"));
			const d = call(ctx.cwd, "diagnose", { files: [file], budget_tokens: 260 });
			const recorded = d ? body(d).filter((l) => l.startsWith("  recorded")).map((l) => l.trim()) : [];
			const lines = [...(fresh(tests).length ? [`tests that reach ${file}: ${tests.join(", ")}`] : []), ...fresh(recorded)];
			if (lines.length) add = admit("read", `[astrolabe] ${lines.join("\n")}`);
		} else if (event.toolName === "grep" || event.toolName === "find" || shell) {
			const cmd = shell ? String(input.command ?? "").slice(0, 300) : "";
			if (shell) {
				if (!cmd || !project(ctx.cwd)) return;
				if (TEST_COMMAND.test(cmd)) {
					edited.clear();
					for (const m of marks) if (m.kind === "verify" && !m.used) (m.used = true), (by.verify.used += 1);
				}
				if (FAILED.test(out)) {
					const p = call(ctx.cwd, "locate", { text: out.slice(-2500), limit: 4, budget_tokens: 260 });
					const frames = p && p.items > 0 ? body(p).filter((l) => l.includes("[frame ")) : [];
					const receipt = frames[0]?.match(/\br:[0-9a-z]+\b/)?.[0] ?? "";
					if (!failing.has(cmd)) {
						const first = out.split("\n").find((l) => FAILED.test(l)) ?? "";
						call(ctx.cwd, "record", { kind: "test", outcome: "fail", text: `${cmd} :: ${first}`.slice(0, 500), ...(receipt ? { atom: receipt } : {}) });
						failing.set(cmd, receipt);
					}
					const give = fresh(frames);
					if (give.length) add = admit("failure", `[astrolabe] The failure's stack frames are inside:\n${give.join("\n")}`);
				} else if (failing.has(cmd) && PASSED.test(out)) {
					const receipt = failing.get(cmd) ?? "";
					call(ctx.cwd, "record", { kind: "test", outcome: "fixed", text: `${cmd} :: passes`.slice(0, 500), ...(receipt ? { atom: receipt } : {}) });
					failing.delete(cmd);
					fixed += 1;
					fixedThisRun = true;
				}
			}
			if (!add) {
				const m = shell ? cmd.match(SHELL_SEARCH) : null;
				const name = nameIn(shell ? (m?.[1] ?? m?.[2] ?? m?.[3] ?? "") : String(input.pattern ?? ""));
				if (name && !told.has(name) && project(ctx.cwd)) {
					told.add(name);
					const c = card(ctx.cwd, name, `[astrolabe] \`${name}\` in the index`, true);
					if (c) add = admit("search", c);
				}
			}
		}
		if (!add) return;
		return { content: Array.isArray(event.content) ? [...event.content, { type: "text", text: `\n${add}` }] : [{ type: "text", text: `${out}\n${add}` }] };
	});

	pi.on("turn_end", async (event: any, ctx) => {
		if (!on || off.has("thought") || event.outcome !== "completed" || !(event.toolResults?.length > 0) || !project(ctx.cwd)) return;
		const said = textOf(event.message?.content);
		const shown = (event.toolResults as any[]).map((r) => textOf(r?.content)).join("\n");
		const answers: string[] = [];
		const named = (s: string) => [...s.matchAll(NAME)].map((m) => (m[1] ?? m[2] ?? "").replace(/[.:]+$/, "")).filter((n) => n.length >= 5 && !COMMON.has(n));
		// Questions first: each sentence that asks something the index can answer.
		for (const sentence of said.split(/(?<=[.?!])\s+|\n+/)) {
			if (answers.length >= 2) break;
			const ask = ASKS.find(([re]) => re.test(sentence))?.[1];
			if (!ask) continue;
			const name = named(sentence).find((n) => !told.has(`${ask}:${n}`));
			if (ask === "tests") {
				const files = (name ? [] : [...changed, ...seen].filter((f) => /\.\w+$/.test(f) && !/(^|\/)tests?\//.test(f))).slice(-2);
				const lines = fresh(sections(call(ctx.cwd, "impact", name ? { atoms: [name], budget_tokens: 260 } : { files, budget_tokens: 260 }), /^tests to run/, 4));
				if (lines.length) answers.push(`tests that reach ${name ?? files.join(", ")}:\n${lines.join("\n")}`);
				continue;
			}
			if (!name) continue;
			told.add(`${ask}:${name}`);
			if (ask === "callers") {
				const p = call(ctx.cwd, "trace", { from: name, direction: "up", depth: 1, budget_tokens: 260 }, 3000);
				const lines = p && p.status === "exact" ? fresh(body(p).slice(1).map((l) => l.replace(/\s+/g, " ").trim().slice(0, 200))).slice(0, 6) : [];
				if (lines.length) answers.push(`what calls \`${name}\` (recorded calls only):\n${lines.join("\n")}`);
			} else if (ask === "history") {
				const p = call(ctx.cwd, "history", { atom: name, budget_tokens: 420 }, 3000);
				const lines = p && p.status === "exact" && p.items > 0 ? fresh(body(p).slice(1).map((l) => l.trim().slice(0, 200))).slice(0, 5) : [];
				if (lines.length) answers.push(`history of \`${name}\`:\n${lines.join("\n")}`);
			} else if (!told.has(name) && !shown.includes(`def ${name}`) && !shown.includes(`class ${name}`)) {
				told.add(name);
				const c = card(ctx.cwd, name, `\`${name}\``);
				if (c) answers.push(c);
			}
		}
		// Then names it reasoned with and has not been told about or shown.
		for (const n of named(said).slice(0, 12)) {
			if (answers.length >= 3) break;
			if (told.has(n) || shown.includes(n)) continue;
			told.add(n);
			const c = card(ctx.cwd, n, `\`${n}\``);
			if (c) answers.push(c);
		}
		if (!answers.length) return;
		const text = admit("thought", `[astrolabe] From the index, on what you are working out:\n${answers.join("\n")}`);
		if (text) return { entries: [...event.entries, { type: "custom_message", customType: "astrolabe", content: text, display: false }] };
	});

	pi.on("agent_before_settle", async (event: any, ctx) => {
		if (!on || nudged || !project(ctx.cwd)) return;
		const asks: string[] = [];
		if (edited.size) {
			const files = [...edited].slice(0, 8);
			const tests = sections(call(ctx.cwd, "impact", { files, budget_tokens: 320 }), /^tests to run/, 5);
			asks.push(
				`You changed ${files.join(", ")} and no test command has run since. ` +
					(tests.length ? `Tests the index says reach that code:\n${tests.join("\n")}\nRun them now and fix what fails.` : "The index records no test reaching that code; exercise the change directly, and say plainly if it could not be verified."),
			);
		}
		if (fixedThisRun) asks.push("A failing command now passes. Call `record` once with kind `bug`, outcome `fixed`, the atom you fixed and one sentence on the cause, so a later session starts knowing it.");
		if (!asks.length) return;
		nudged = true;
		const text = admit("verify", `[astrolabe] Before you finish:\n${asks.join("\n")}`);
		if (text) return { entries: [...event.entries, { type: "custom_message", customType: "astrolabe", content: text, display: false }], continue: true };
	});

	pi.on("agent_settled", async (_e: any, ctx) => {
		if (!used && !fixed) return;
		for (const m of marks) if (m.files.some((f) => changed.has(f))) by[m.kind].hit += 1;
		for (const m of marks) if (!m.used && m.files.some((f) => changed.has(f))) (m.used = true), (by[m.kind].used += 1);
		try {
			mkdirSync(join(LOG, ".."), { recursive: true });
			appendFileSync(LOG, `${JSON.stringify({ at: new Date().toISOString(), cwd: ctx.cwd, chars: used, fixed, changed: changed.size, off: [...off], by })}\n`);
		} catch {}
		marks.length = 0;
	});

	pi.registerCommand("astrolabe", {
		description: "Astrolabe copilot: /astrolabe [on|off] shows or switches automatic injection",
		handler: async (args, ctx) => {
			const a = (args ?? "").trim().toLowerCase();
			if (a === "on" || a === "off") on = a === "on";
			ctx.ui.notify(`Astrolabe copilot ${on ? "on" : "off"} · kinds off: ${[...off].join(",") || "none"} · this session: ${JSON.stringify(by)} · root: ${root ?? "(not indexed)"}`, "info");
		},
	});
}
