/**
 * Astrolabe copilot for the Pi harness: the index answers the question the model is working on.
 *
 * The extension keeps a picture of the session (the task, the files the model has seen, what it
 * was already told, how its commands ended, what it changed) and at each moment below places
 * the smallest recorded answer in front of the model's next thought. Each answer is one process
 * call to the local `astrolabe` binary (a few ms to ~50 ms). No model is called here.
 *
 *  brief    before the first thought on a task: where the code for it is and what is recorded
 *           about it (the test written for it, the last change inside it, how tests are run
 *           here, what already fails), failures recorded against those files, and, when the
 *           task is about speed or cost, the parser's performance signals (`context`, `diagnose`)
 *  search   when the model searches for a name and the search does not show its definition:
 *           where it is defined, if there is exactly one (`explain`)
 *  read     the first time it opens a source file: failures recorded against it (`diagnose`)
 *  thought  after each turn: questions in its reasoning are answered: does type X define
 *           method Y or inherit it (and from where), who calls X, where is X, which tests,
 *           why did X change (`explain`, `trace`, `impact`, `history`). A name it merely used
 *           is not a question and is not looked up.
 *  edit     after a successful edit: what usually changes with that file and is absent, callers
 *           outside the change, tests to run (`check`, `impact`)
 *  failure  after a command that failed: the functions the stack frames point at (`locate`), and
 *           which of the failing tests are recorded as failing here before any change; the
 *           failure is recorded, and recorded as fixed when the same command later passes
 *  verify   before the run ends: if files changed and no test ran since, the tests that reach
 *           them are named and the model is asked, once, to run them
 *
 * It also learns the repository's working knowledge and gives it to later sessions through the
 * brief: the first test command that passes is recorded (`howto`), and tests that fail while the
 * tree is unchanged, or stashed, are recorded as failing before any change (`baseline`).
 *
 * An injection closes a question or it is not made. Paired runs showed that on-topic facts
 * which open new threads (other definitions of a name, tests of a file the model only glanced
 * at, bodies it re-reads anyway) cost turns: the model follows them. So the brief is locations
 * and the facts about them, with no code; a search is answered only when it missed the
 * definition; opening a file brings only failures recorded against it; one answer per turn.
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
import { EXE, LOG, TRACE, KINDS, CAP, BRIEF_KEEP, SESSION_CHARS, FAILED, PASSED, TEST_COMMAND, SHELL_SEARCH, FAILED_IDS, call, body, textOf, sections, filesIn, nameIn, policy } from "./lib.ts";
import type { Kind } from "./lib.ts";
import { Loop } from "./loop.ts";
import { Responses } from "./respond.ts";
import { archive, conclusions } from "./mind.ts";
import { Live, observeOf } from "./live.ts";
import { answers, recall } from "./think.ts";
import { before, keep, record, sentBack } from "./episode.ts";
import { CHANGED_BEFORE_ANY_NO, REPRODUCE_FIRST, checklist, onBefore, requirements, runJudge } from "./judge.ts";

export default function (pi: ExtensionAPI) {
	if (!existsSync(EXE)) return;
	let on = (process.env.ASTROLABE_COPILOT ?? "on") !== "off" && !process.env.QWEN_NO_ASTROLABE;
	const pinned = process.env.ASTROLABE_KINDS?.split(",").map((s) => s.trim());
	const off = pinned ? new Set(KINDS.filter((k) => !pinned.includes(k))) : policy();
	let root: string | null | undefined; // undefined: not looked up; null: no index here
	let used = 0;
	let nudged = 0; // how many times the end of the run was sent back
	let named: string[] = []; // the separate things the task asks for
	let sawNo = false; // some command has shown a failure in this run
	let toldRepro = false;
	let fixedThisRun = false;
	// The picture of the session.
	const seen = new Set<string>(); // files the model has opened or changed
	const told = new Set<string>(); // lines and names already given
	const edited = new Set<string>(); // files changed since a test command last ran
	const live = new Live(EXE, process.env.ASTROLABE_LIVE !== "off"); // background jobs that keep the index in step
	let turnEdited = false; // a file changed in the turn now ending
	let turnTests: string[] | null = null; // a test command ran in it: how to run the same tests under the observer
	let task = ""; // the task as asked
	let lastSaid = "";
	let turnChecked = false;
	const concluded = new Set<string>(); // conclusions already recorded in this session
	const session = `${Date.now().toString(36)}-${process.pid}`;
	const responses = new Responses(); // how the agent takes each injection, decided over its next two turns
	const loop = new Loop(); // the newest answer of each check, and whether the check itself was changed
	const changed = new Set<string>(); // files changed in this session
	const failing = new Map<string, string>(); // command -> receipt of the code it failed in
	const marks: { kind: Kind; files: string[]; used: boolean }[] = []; // injections and the files they named
	const by: Record<string, { n: number; chars: number; used: number; hit: number }> = {};
	let fixed = 0;
	const baseline = new Set<string>(); // tests recorded as failing here before any change
	let howto = false; // a passing test command was recorded in this session
	let ranHere = ""; // a test command known to work here, with `<test files>` where the files go
	let edits = 0; // edits made in this session
	let judgedAt = -1; // the edit count at which the harness last ran the reaching tests itself
	let judgeRuns = 0;
	const readings = () => loop.readings({ "sent-back": nudged, "files-changed": changed.size, "tests-run-by-the-harness": judgeRuns });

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
		const id = responses.give(kind, text);
		if (TRACE) {
			try {
				appendFileSync(TRACE, `${JSON.stringify({ id, at: Date.now(), kind, text })}\n`);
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

	/** True when git reports no tracked file as changed: whatever fails now failed before this work. */
	function clean(cwd: string): boolean {
		try {
			return execFileSync("git", ["status", "--porcelain", "--untracked-files=no"], { cwd, timeout: 4000, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() === "";
		} catch {
			return false;
		}
	}

	/** Lines not yet given, remembered as given. */
	const fresh = (lines: string[]) => lines.filter((l) => l && !told.has(l) && (told.add(l), true));

	/** Test lines whose test file has not been named yet; each file is named once in a session. */
	const freshTests = (lines: string[]) =>
		lines.filter((l) => {
			const f = l.trim().split(/\s/)[0];
			return f && !told.has(`test:${f}`) && (told.add(`test:${f}`), true);
		});

	/** Where a name is defined, what calls it and which tests reach it; null if the index has no single answer. */
	function card(cwd: string, name: string, lead: string, more = false): string | null {
		if (/^(__\w+__|test_\w+|Test[A-Z]\w*)$/.test(name.split(".").pop() ?? "")) return null;
		const p = call(cwd, "explain", { atom: name, detail: 2, budget_tokens: 200 }, 3000);
		if (!p || (p.status !== "exact" && p.status !== "ambiguous") || p.items === 0) return null;
		const lines = body(p)
			.filter((l) => !/^\s+(doc|uses|reads\?|used\?|writes\?)\s/.test(l) && !l.startsWith("`"))
			.map((l) => l.replace(/\s+/g, " ").trim().slice(0, 230));
		const give = fresh(lines).slice(0, 4);
		if (!give.length || !give.some((l) => /^\w+ [\w./@+-]+:\d+/.test(l))) return null;
		const places = give.map((l) => l.match(/^\w+ ([\w./@+-]+):\d+/)?.[1]).filter(Boolean) as string[];
		if (!more && (places.every((f) => seen.has(f)) || p.status !== "exact" || !give[0].includes(name.split(".").pop() ?? name))) return null; // already read, or not one exact answer
		if (more && p.status === "exact" && !give.some((l) => /^(used|tests|notes?|recorded) /.test(l))) return null;
		return `${lead}${p.status === "ambiguous" ? ` (${p.items} definitions)` : ""}:\n${give.join("\n")}`;
	}

	pi.on("before_agent_start", async (event: any, ctx) => {
		nudged = 0;
		sawNo = false;
		toldRepro = false;
		fixedThisRun = false;
		if (!on || event.messageType !== "user") return;
		task = String(event.prompt ?? "").trim();
		if (task.length < 15 || task.startsWith("/") || !project(ctx.cwd)) return;
		// An earlier attempt at this task, whole, with any verdict that came from outside it.
		const was = before(ctx.cwd, session, task);
		const earlier = was ? admit("episode", was) : null;
		if (earlier) for (const n of earlier.match(/[A-Za-z_][\w.]{4,60}/g) ?? []) told.add(`recall:${n}`); // what the account names is not recalled again piece by piece
		const attempt = earlier ? { message: { customType: "astrolabe", content: earlier, display: false } } : undefined;
		const c = call(ctx.cwd, "context", { task: task.slice(0, 600), budget_tokens: 700 });
		if (!c || c.items === 0 || c.status === "error" || c.status === "not_in_index") return attempt;
		for (const l of body(c)) if (l.startsWith("fails-before-any-change  ")) for (const id of l.slice(25).replace(/ {2}\(seen .*$/, "").split(" ; ")) baseline.add(id.trim());
		const seeds = body(c).filter((l) => /^\w+ {2}[\w./@+<>-]+:\d+/.test(l));
		const sure = seeds.filter((l) => /\[(named in the task|focus|name|qualified name)\]/.test(l));
		const places = sure.length ? [...sure, ...seeds.filter((l) => !sure.includes(l)).slice(0, 1)] : seeds.slice(0, 4);
		const facts = body(c).filter((l) => BRIEF_KEEP.test(l));
		const head = sure.length ? "[astrolabe] From the index. Lines marked [named in the task] are exact; any other is a lead." : "[astrolabe] From the index, leads for this task (confirm by reading):";
		const parts = [head, ...fresh([...places, ...facts].map((l) => l.replace(/\s+$/, "")))];
		const files = [...new Set([...c.text.matchAll(/^\w+ {2}([\w./@+-]+\.\w+):\d+/gm)].map((m) => m[1]))].slice(0, 3);
		const d = files.length ? call(ctx.cwd, "diagnose", { files, budget_tokens: 300 }) : null;
		const recorded = d ? body(d).filter((l) => l.startsWith("  recorded")) : [];
		if (recorded.length) parts.push("failures recorded against those files, not yet marked fixed:", ...fresh(recorded));
		// A task about speed or cost gets what the parser saw in those files: scans and allocations
		// inside loops, unguarded recursion, the heaviest functions. Other tasks do not.
		if (d && /\b(slow|perform\w*|optimi[sz]\w*|speed\w*|faster|latenc\w*|memory|cost\w*|hangs?|time ?outs?|efficien\w*|quadratic|bottleneck)\b/i.test(task)) {
			const perf = body(d).filter((l) => /^ {2}(perf|heavy) /.test(l)).slice(0, 4);
			if (perf.length) parts.push("what the parser recorded about speed in those files (signals, not measurements):", ...fresh(perf));
		}
		named = requirements(task);
		// Statements an outside verdict showed failing in earlier attempts are requirements of this one.
		for (const c of (was ?? "").match(/^ {2}case {2}(.+)$/gm) ?? []) if (named.length < 12) named.push(`a case an earlier verdict named: ${c.replace(/^ {2}case {2}/, "").slice(0, 200)}`);
		ranHere = body(c).find((l) => l.startsWith("ran-here  "))?.slice(10).replace(/\s+\(worked [^)]*\)\s*$/, "").trim() ?? ranHere;
		// For code the task names: the kinds of arguments it was seen called with while the tests ran.
		for (const l of sure.slice(0, 2)) {
			const r = l.match(/\br:[0-9a-z]+\b/)?.[0];
			const p = r ? call(ctx.cwd, "explain", { atom: r, detail: 1, budget_tokens: 700, resend: true }, 4000) : null;
			const earlier = r ? call(ctx.cwd, "explain", { atom: r, detail: 2, budget_tokens: 700, resend: true }, 3000) : null;
			const wrote = earlier ? body(earlier).filter((x) => /^\s+note {2}\S+ thought /.test(x)).map((x) => x.trim().replace(/^note {2}(\S+) thought said {2}/, "$1  ").replace(/ {2}n:\d+$/, "").slice(0, 300)) : [];
			if (wrote.length) parts.push(`an earlier session wrote this about ${l.split(/\s{2,}/)[2] ?? "it"} (its own conclusion, not checked by the index):`, ...fresh(wrote.slice(0, 3)));
			const seenCalls = p && !p.text.includes("HAS CHANGED SINCE") ? body(p).filter((x) => /^\s+seen ( \(|with )/.test(x)).map((x) => x.trim().slice(0, 260)) : [];
			if (seenCalls.length) parts.push(`kinds of input ${l.split(/\s{2,}/)[2] ?? "it"} was seen called with while the tests ran (a fix must hold for each kind):`, ...fresh(seenCalls.slice(0, 5)));
		}
		parts.push(REPRODUCE_FIRST);
		const text = admit("brief", parts.join("\n"));
		if (text) return { message: { customType: "astrolabe", content: earlier ? `${earlier}\n\n${text}` : text, display: false } };
		return attempt;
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
			// A file written without having been read is new: a check that runs it is the agent's own.
			const isNew = event.toolName === "write" && !(file && seen.has(file));
			if (!file) return void loop.noteEdit(String(input.path ?? input.file_path ?? ""), isNew);
			touch(file);
			edited.add(file);
			changed.add(file);
			loop.noteEdit(file, isNew);
			turnEdited = true;
			edits += 1;
			if (!sawNo && !toldRepro && !/(^|\/)(tests?\/|test_)|_test\.|\.(md|rst|txt|json|toml|ya?ml)$/.test(file) && project(ctx.cwd)) {
				toldRepro = true;
				add = admit("edit", `[astrolabe] ${CHANGED_BEFORE_ANY_NO}`);
			}
			const impact = call(ctx.cwd, "impact", { files: [file], budget_tokens: 300 });
			const lines = sections(call(ctx.cwd, "check", { files: [file], budget_tokens: 300 }), /^(usually changes too|departs from a convention)/, 2).filter((l) => ![...changed, ...seen].some((f) => l.startsWith(f)));
			const give = [...fresh(lines), ...freshTests(sections(impact, /^tests to run/, 2))];
			if (give.length) add = admit("edit", `[astrolabe] ${file} changed. Recorded before this edit, not yet touched by you:\n${give.join("\n")}`);
		} else if (event.toolName === "read") {
			const file = rel(ctx.cwd, String(input.path ?? input.file_path ?? ""));
			if (!file) return;
			const first = !seen.has(file);
			touch(file);
			if (!first || /(^|\/)(tests?|testing)\/|(^|\/)test_|_test\.|\.(md|rst|txt|toml|cfg|json|ya?ml|lock)$/.test(file)) return;
			const d = call(ctx.cwd, "diagnose", { files: [file], budget_tokens: 260 });
			const lines = fresh(d ? body(d).filter((l) => l.startsWith("  recorded")).map((l) => l.trim()) : []);
			if (lines.length) add = admit("read", `[astrolabe] ${lines.join("\n")}`);
		} else if (event.toolName === "grep" || event.toolName === "find" || shell) {
			const cmd = shell ? String(input.command ?? "").slice(0, 300) : "";
			if (shell) {
				if (!cmd || !project(ctx.cwd)) return;
				if (TEST_COMMAND.test(cmd)) {
					edited.clear();
					for (const m of marks) if (m.kind === "verify" && !m.used) (m.used = true), (by.verify.used += 1);
				}
				const ids = [...new Set([...out.matchAll(FAILED_IDS)].map((m) => (m[1] ?? m[2] ?? m[3]).replace(/\s+-\s.*$/, "")))].slice(0, 6);
				const tested = TEST_COMMAND.test(cmd);
				// A test that fails while nothing is changed, or while the changes are stashed, failed before this work.
				if (tested && ids.length && (clean(ctx.cwd) || /\bgit stash\b(?! pop)/.test(cmd))) {
					for (const id of ids.filter((i) => !baseline.has(i)).slice(0, 4)) {
						call(ctx.cwd, "record", { kind: "baseline", outcome: "known", text: id.slice(0, 200) });
						baseline.add(id);
					}
				}
				if (tested && !howto && !FAILED.test(out) && PASSED.test(out)) {
					howto = true;
					const r = (project(ctx.cwd) ?? "").replace(/\\/g, "/");
					const drive = r.replace(/^([A-Za-z]):/, (_m, d) => `/${d.toLowerCase()}`);
					const how = cmd
						.replace(/\\/g, "/")
						.split(r)
						.join(".")
						.split(drive)
						.join(".")
						.replace(/^cd \.\s*&&\s*/, "")
						.replace(/\s+2>&1.*$|\s+\|\s*(tail|head|grep|tee)\b.*$/s, "")
						.replace(/\s-k\s+("[^"]*"|'[^']*'|\S+)/g, "")
						.replace(/(\s)(?:\.\/)?[\w./-]*(?:tests?\/[\w./:-]*|test_[\w.:-]+|[\w-]+_test\.\w+)(?:\s+(?:\.\/)?[\w./-]*(?:tests?\/[\w./:-]*|test_[\w.:-]+|[\w-]+_test\.\w+))*/, "$1<test files>")
						.trim();
					if (how.length <= 240) call(ctx.cwd, "record", { kind: "howto", outcome: "pass", text: how });
					if (how.includes("<test files>")) ranHere = how;
				}
				if (FAILED.test(out)) {
					const before = ids.filter((i) => baseline.has(i) && changed.size > 0 && !told.has(`base:${i}`));
					before.forEach((i) => told.add(`base:${i}`));
					const p = call(ctx.cwd, "locate", { text: out.slice(-2500), limit: 4, budget_tokens: 260 });
					const frames = p && p.items > 0 ? body(p).filter((l) => l.includes("[frame ") && !/(^|\/|\s)(tests?\/|test_[\w.]+:|[\w-]+_test\.\w+:)/.test(l)) : [];
					const receipt = frames[0]?.match(/\br:[0-9a-z]+\b/)?.[0] ?? "";
					if (tested && !failing.has(cmd)) {
						const first = out.split("\n").find((l) => FAILED.test(l)) ?? "";
						call(ctx.cwd, "record", { kind: "test", outcome: "fail", text: `${cmd} :: ${first}`.slice(0, 500), ...(receipt ? { atom: receipt } : {}) });
						failing.set(cmd, receipt);
					}
					const seenAt = receipt ? call(ctx.cwd, "explain", { atom: receipt, detail: 1, budget_tokens: 360 }, 3000) : null;
					const watched = seenAt && !seenAt.text.includes("HAS CHANGED SINCE") ? body(seenAt).filter((x) => /^\s+seen {2}\(/.test(x)).map((x) => x.trim().slice(0, 170)).slice(0, 3) : [];
					const give = [...fresh(frames), ...(watched.length ? ["calls of it that passed before your change:", ...fresh(watched)] : [])];
					const lines = [
						...(before.length ? [`recorded as failing here before any change (not caused by your edit): ${before.join(", ")}`] : []),
						...(give.length ? ["the failure's stack frames are inside:", ...give] : []),
					];
					if (lines.length) add = admit("failure", `[astrolabe] ${lines.join("\n")}`);
				} else if (failing.has(cmd) && PASSED.test(out)) {
					const receipt = failing.get(cmd) ?? "";
					call(ctx.cwd, "record", { kind: "test", outcome: "fixed", text: `${cmd} :: passes`.slice(0, 500), ...(receipt ? { atom: receipt } : {}) });
					failing.delete(cmd);
					fixed += 1;
					fixedThisRun = true;
				}
			}
			// Every check the model runs goes into the ledger; findings that were not there in the run before come back.
			const ck = shell && !off.has("failure") ? call(ctx.cwd, "record", { command: cmd, output: out.slice(-6000), failed: FAILED.test(out) }, 3000) : null;
			const news = ck && !add ? fresh(body(ck).filter((l) => l.startsWith("  new  ")).map((l) => l.trim().slice(5, 200))) : [];
			if (shell && (FAILED.test(out) || event.isError)) sawNo = true;
			if (shell) turnTests = observeOf(String(input.command ?? "")) ?? turnTests;
			if (ck && /^check \w+ (pass|fail)/m.test(ck.text)) turnChecked = true;
			const judged = ck ? loop.noteCheck(ck.text, cmd) : undefined;
			if (ck && /^check \w+ fail/m.test(ck.text) && (/\bgit stash\b(?! pop)/.test(cmd) || clean(ctx.cwd))) loop.noteBaseline(ck.text);
			if (judged && !add) add = admit("failure", `[astrolabe] ${judged}`);
			// The same kind of failure, closed here before: the change that closed it.
			const recalled = ck ? fresh(body(ck).filter((l) => /^ {2}closed here before| {4}by the change/.test(l)).map((l) => l.trim().slice(0, 420))) : [];
			if (recalled.length && !add) add = admit("failure", `[astrolabe] from this repository's record of checks:\n${recalled.join("\n")}`);
			if (news.length && !add) add = admit("failure", `[astrolabe] not reported by the run of this check before your last changes:\n${news.join("\n")}`);
			if (!add) {
				const m = shell ? cmd.match(SHELL_SEARCH) : null;
				const name = nameIn(shell ? (m?.[1] ?? m?.[2] ?? m?.[3] ?? "") : String(input.pattern ?? ""));
				if (name && !told.has(name) && project(ctx.cwd)) {
					told.add(name);
					const p = call(ctx.cwd, "explain", { atom: name, detail: 0, budget_tokens: 120 }, 3000);
					const line = p && p.status === "exact" && p.items === 1 ? body(p)[0]?.replace(/\s+/g, " ").trim().slice(0, 230) : undefined;
					const where = line?.match(/^\w+ ([\w./@+-]+):\d+/)?.[1];
					// The search already showed that file, or the model has it open: nothing to add.
					if (line && where && !out.includes(where) && !out.replace(/\\/g, "/").includes(where) && !seen.has(where)) add = admit("search", `[astrolabe] \`${name}\` is defined here (exact): ${line}`);
				}
			}
		}
		if (!add) return;
		return { content: Array.isArray(event.content) ? [...event.content, { type: "text", text: `\n${add}` }] : [{ type: "text", text: `${out}\n${add}` }] };
	});

	pi.on("turn_end", async (event: any, ctx) => {
		// Before anything else: what this turn shows about the injections made before it.
		const content = (event.message?.content ?? []) as any[];
		// Nothing the agent said is lost, and what it concluded about named code is kept with that code.
		const root = on ? project(ctx.cwd) : null;
		if (root) {
			archive(root, session, textOf(content), content.filter((c) => c?.type === "toolCall").map((c) => ({ name: c.name, arguments: c.arguments })));
			live.turn(root, turnEdited, turnTests);
			lastSaid = textOf(content.filter((c) => c?.type === "text")) || lastSaid;
			if (turnEdited || turnChecked) keep(ctx.cwd, session, task, false, [...changed], loop.summary(), lastSaid, readings());
			turnEdited = false;
			turnChecked = false;
			turnTests = null;
			// The turn as it happened, findable later by anything it names.
			const results = ((event.toolResults ?? []) as any[]).map((r) => textOf(r?.content).slice(-400)).join("\n---\n");
			const said = textOf(content);
			if (said.length + results.length > 80) call(ctx.cwd, "record", { experience: `${said.slice(0, 2200)}\n== what came back ==\n${results.slice(0, 1600)}`, session, kind: "turn", keys: [...new Set(said.match(/`[^`\n]{3,60}`|\b[A-Z][A-Za-z0-9]+\.\w+|\btest_\w+|\b[A-Z]\w+Error\b/g) ?? [])].slice(0, 30).join(" ") }, 3000);
			for (const c of conclusions(textOf(content), concluded)) {
				const p = call(ctx.cwd, "record", { kind: "thought", outcome: "said", text: c.text.slice(0, 590), atom: c.name }, 3000);
				if (!p || p.status === "error") call(ctx.cwd, "record", { kind: "thought", outcome: "said", text: c.text.slice(0, 590) }, 3000);
			}
		}
		const acts = JSON.stringify(content.filter((c) => c?.type === "toolCall").map((c) => c.arguments ?? {}));
		const decided = responses.observe(textOf(content), acts);
		if (TRACE && decided.length) {
			try {
				appendFileSync(TRACE, decided.map((d) => `${JSON.stringify({ response_to: d.id, at: Date.now(), ...d })}\n`).join(""));
			} catch {}
		}
	});

	pi.on("turn_end", async (event: any, ctx) => {
		if (!on || event.outcome !== "completed" || !(event.toolResults?.length > 0) || !project(ctx.cwd)) return;
		const said = textOf(event.message?.content);
		const shown = (event.toolResults as any[]).map((r) => textOf(r?.content)).join("\n");
		const picture = { told, seen, changed, session, fresh, freshTests, card };
		const found = off.has("thought") ? [] : answers(ctx.cwd, said, shown, picture);
		const met = off.has("recall") || (by.recall?.n ?? 0) >= 3 ? [] : recall(ctx.cwd, said, picture); // at most three times in a session
		const texts = [
			found.length ? admit("thought", `[astrolabe] From the index, on what you are working out:\n${found.join("\n")}`) : null,
			met.length ? admit("recall", `[astrolabe] From memory: earlier sessions met these (what was said and seen then, not checked now):\n${met.join("\n")}`) : null,
		].filter(Boolean);
		if (texts.length) return { entries: [...event.entries, { type: "custom_message", customType: "astrolabe", content: texts.join("\n"), display: false }] };
	});

	pi.on("agent_before_settle", async (event: any, ctx) => {
		if (!on || nudged >= 3 || !project(ctx.cwd)) return;
		const asks: string[] = [];
		// The harness runs the tests that reach the change itself, once per state of the tree: an answer the agent did not choose.
		const source = [...changed].filter((f) => /\.\w+$/.test(f) && !/(^|\/)(tests?\/|test_)|_test\.|\.(md|rst|txt|json|toml|ya?ml)$/.test(f) && existsSync(resolve(root ?? ctx.cwd, f))).slice(0, 6);
		if (process.env.ASTROLABE_JUDGE !== "off" && source.length && edits !== judgedAt && judgeRuns < 3 && ranHere && root) {
			const reach = sections(call(ctx.cwd, "impact", { files: source, budget_tokens: 320 }), /^tests to run/, 2).map((l) => l.split(/\s/)[0]).filter((f) => existsSync(resolve(root, f)));
			const ran = runJudge(root, ranHere, reach);
			if (ran) {
				judgedAt = edits;
				judgeRuns += 1;
				edited.clear();
				const ck = call(ctx.cwd, "record", { command: ran.cmd, output: ran.out.slice(-6000), failed: !ran.pass }, 4000);
				if (ck) loop.noteCheck(ck.text, ran.cmd, true);
				const mine = ran.lines.split("\n").filter((l) => ![...baseline].some((b) => l.includes(b))).join("\n");
				if (TRACE) appendFileSync(TRACE, `${JSON.stringify({ at: Date.now(), judge: ran.cmd, pass: ran.pass, lines: ran.lines.slice(0, 600) })}\n`);
				if (!ran.pass && mine.trim()) asks.push(`The harness ran the tests that reach your change itself (\`${ran.cmd.slice(0, 200)}\`). You did not choose this run, and it failed:\n${mine}\nMake these pass by changing the source, or say plainly which of them failed before your change and how you know.`);
			}
		}
		if (edited.size) {
			const files = [...edited].filter((f) => !/(^|\/)(tests?\/|test_)|_test\./.test(f)).slice(0, 6);
			const top = files.length ? sections(call(ctx.cwd, "impact", { files, budget_tokens: 320 }), /^tests to run/, 1)[0] : undefined;
			if (files.length) {
				asks.push(
					`You changed ${files.join(", ")} and nothing that runs tests has run since. ` +
						(top ? `The test file that reaches most of that code is ${top.split(/\s/)[0]}. Run it and fix what your change broke.` : "The index records no test reaching that code; exercise the change directly, and say plainly if it could not be verified."),
				);
			}
		}
		if (nudged === 0 && named.length) asks.push(checklist(named));
		// A check the session wrote must be able to say no: run it on the code as it was before the change.
		for (const c of root && source.length && process.env.ASTROLABE_JUDGE !== "off" ? loop.untried().slice(0, 2) : []) {
			const how = onBefore(root!, c.raw);
			if (how) loop.noteBefore(c.cmd, how);
			if (TRACE) appendFileSync(TRACE, `${JSON.stringify({ at: Date.now(), before: c.cmd, how })}\n`);
			if (how === "same") asks.push(`Your check \`${c.cmd.slice(0, 160)}\` was run by the harness on the code as it was before your change: it ended the same way and printed the same thing, so it cannot tell your change from no change. Make a check that fails before the change and passes after it (compare by assertion), or run tests that were in the repository before you started.`);
		}
		// Whose "yes" the work rests on: a check the agent wrote agrees with the agent.
		const w = loop.warrant();
		if (nudged === 0 && source.length && !w.conferred.length)
			asks.push(`Nothing you did not write has said yes to this change${w.own.length ? `: the ${w.own.length} check${w.own.length === 1 ? "" : "s"} that passed run code written in this session, and such checks agree with their author` : ": no check has passed at all"}. Run tests that were in the repository before you started and that reach this code, or say plainly in your answer that only your own checks confirm it.${record ? ` ${record}` : ""}`);
		const no = loop.stillNo((f) => existsSync(resolve(ctx.cwd, f)));
		if (no.length) asks.push(`${no.join(" ")} Fix the code and run it again, or say plainly in your answer that it still fails; do not report the work as done.`);
		if (nudged > 0 && !no.length && !edited.size) return; // sent back once already and no judge says no
		if (fixedThisRun && nudged === 0) asks.push("A failing command now passes. Call `record` once with kind `bug`, outcome `fixed`, the atom you fixed and one sentence on the cause, so a later session starts knowing it.");
		if (!asks.length) return;
		nudged += 1;
		sentBack(ctx.cwd, session, asks);
		const text = admit("verify", `[astrolabe] Before you finish:\n${asks.join("\n")}`);
		if (text) return { entries: [...event.entries, { type: "custom_message", customType: "astrolabe", content: text, display: false }], continue: true };
	});

	pi.on("agent_settled", async (_e: any, ctx) => {
		if (on && root && (changed.size || loop.summary().length)) keep(ctx.cwd, session, task, true, [...changed], loop.summary(), lastSaid, readings());
		if (!used && !fixed) return;
		for (const m of marks) if (m.files.some((f) => changed.has(f))) by[m.kind].hit += 1;
		for (const m of marks) if (!m.used && m.files.some((f) => changed.has(f))) (m.used = true), (by[m.kind].used += 1);
		try {
			mkdirSync(join(LOG, ".."), { recursive: true });
			appendFileSync(LOG, `${JSON.stringify({ at: new Date().toISOString(), cwd: ctx.cwd, chars: used, fixed, changed: changed.size, off: [...off], by, loop: loop.counts, responses: responses.counts, live: live.counts })}\n`);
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
