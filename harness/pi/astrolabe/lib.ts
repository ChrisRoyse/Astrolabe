/**
 * What the Astrolabe extension for Pi is built from: where the binary and the logs are, the
 * caps, the patterns that read a command or an output, the decision model that reads a sentence
 * of reasoning or of a task (no pattern reads language), the call to the binary, and the policy
 * read from the log. See index.ts for what the extension does.
 */
import { execFileSync } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, relative, resolve } from "node:path";

export const EXE = process.env.ASTROLABE_BIN ?? join(process.env.LOCALAPPDATA ?? join(homedir(), ".local"), "Programs", "astrolabe", "astrolabe.exe");
export const LOG = join(homedir(), ".cache", "astrolabe", "harness", "log.jsonl");
export const TRACE = process.env.ASTROLABE_TRACE; // a file that receives every injection in full, for reading afterwards
export const KINDS = ["brief", "search", "read", "thought", "edit", "failure", "verify", "recall", "episode"] as const;
export type Kind = (typeof KINDS)[number];
/** Most characters one injection of each kind may carry, and the most for a whole session. */
export const CAP: Record<Kind, number> = { brief: 2800, search: 400, read: 400, thought: 500, edit: 800, failure: 900, verify: 1600, recall: 800, episode: 5000 };
/** Lines of a `context` packet the brief keeps: where the code is and what is known about it. */
export const BRIEF_KEEP = /^(tests|test-by-name|last-changed-inside|ran-here|fails-before-any-change) {2}/;
export const SESSION_CHARS = 32_000;
/** A kind is switched off when at least this many logged injections were followed or hit less than this often. */
export const POLICY_MIN = 40;
export const POLICY_RATE = 0.05;

export const FAILED = /(Traceback \(most recent call last\)|\bFAILED\b|\b\d+ failed\b|AssertionError|panicked at|--- FAIL|error\[E\d+\]|^E {3}|\berror TS\d+|Exception in thread)/m;
export const PASSED = /(\b\d+ passed\b|^ok\b|test result: ok|\bPASS\b)/m;
export const TEST_COMMAND = /(pytest|py\.test|unittest|cargo (test|nextest)|go test|npm (run )?test|pnpm (run )?test|yarn test|jest|vitest|mocha|make (test|check)|tox|ctest|dotnet test|mvn (test|verify)|gradle(w)? test|rspec|phpunit|doctest|bin\/test|\.test\(|\btest_\w+\.\w+|\w+_test\.\w+|(^|[\s"'\/])tests?\/)/;
export const SHELL_SEARCH = /(?:^|[|;&]\s*)(?:grep|rg|ag|findstr|Select-String)\s+(?:-{1,2}[\w-]+(?:[= ]\d+)?\s+)*(?:"([^"]+)"|'([^']+)'|([^\s|;&"']+))/;
export const FAILED_IDS = /^(?:FAILED|ERROR) (\S+)|^test (\S+) \.\.\. FAILED|^--- FAIL: (\S+)/gm;
export const COMMON = new Set(["file_path", "tool_call", "tool_calls", "to_string", "is_error", "new_string", "old_string", "self", "None", "True", "False"]);
export const FILE = /(?:^|[\s(,])([\w./@+-]+\/[\w.@+-]+\.\w{1,6}|[\w@+-]+\.(?:py|rs|go|ts|tsx|js|jsx|java|rb|c|h|cpp|cs|php|rst|md|toml|cfg|json|ya?ml))\b/g;

/** What the decision model makes of a sentence (`astrolabe decide`): the catalog question it reads as
 * (or not_in_corpus), its slot words, what kind of sentence it is, and whether it is about speed. */
export type Reading = { id: string; kind: string; slots: Record<string, string>; second?: string; act?: string; perf?: boolean };

const readings = new Map<string, Reading>();

/** Readings for the sentences, in order (null where the model could not be run); one process for all. */
export function decide(sentences: string[]): (Reading | null)[] {
	const want = [...new Set(sentences.filter((s) => !readings.has(s)))];
	if (want.length) {
		try {
			const out = execFileSync(EXE, ["decide"], { input: want.map((s) => JSON.stringify(s)).join("\n"), encoding: "utf8", timeout: 10000, stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
			const lines = out.split("\n").filter((l) => l.trim());
			if (lines.length === want.length) want.forEach((s, i) => readings.set(s, JSON.parse(lines[i])));
		} catch {}
	}
	return sentences.map((s) => readings.get(s) ?? null);
}

/** The sentences of a text: cut after . ? ! when white space follows, and at every line end. */
export function sentences(text: string): string[] {
	const out: string[] = [];
	let cur = "";
	for (let i = 0; i < text.length; i++) {
		const c = text[i];
		if (c === "\n" || c === "\r") {
			if (cur.trim()) out.push(cur.trim());
			cur = "";
			continue;
		}
		cur += c;
		if ((c === "." || c === "?" || c === "!") && (i + 1 >= text.length || " \t\n\r".includes(text[i + 1]))) {
			if (cur.trim()) out.push(cur.trim());
			cur = "";
		}
	}
	if (cur.trim()) out.push(cur.trim());
	return out;
}

const space = (c: string) => c === " " || c === "\t" || c === "\n" || c === "\r" || c === "\f" || c === "\v";

/** Pieces of a text between characters `cut` says end a piece; empty pieces dropped. */
export function pieces(text: string, cut: (c: string) => boolean): string[] {
	const out: string[] = [];
	let cur = "";
	for (const c of text) {
		if (cut(c)) {
			if (cur) out.push(cur);
			cur = "";
		} else cur += c;
	}
	if (cur) out.push(cur);
	return out;
}

/** White space runs as one space, ends trimmed. */
export const squash = (s: string) => pieces(s, space).join(" ");

const trimEnd = (w: string, chars: string) => {
	while (w && chars.includes(w[w.length - 1])) w = w.slice(0, -1);
	return w;
};

const identChar = (c: string) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c === "_";
const upper = (c: string) => c >= "A" && c <= "Z";

/** Names of code in a text, as written: inside backticks, `Type.member`, paths, test_ names,
 * snake_case and CamelCase words. A plain scan of the characters. */
export function codeNames(text: string): string[] {
	const out: string[] = [];
	const parts = text.split("`");
	for (let i = 1; i < parts.length; i += 2) {
		const t = trimEnd(parts[i].trim(), ".:");
		if (t.length >= 3 && t.length <= 60 && !t.includes(" ") && (identChar(t[0]) || t[0] === ".")) out.push(t);
	}
	for (const raw of pieces(text, (c) => space(c) || ",;()\"'`[]{}<>".includes(c))) {
		const w = trimEnd(raw, ".:?!");
		if (w.length < 4 || w.length > 80 || !identChar(w[0])) continue;
		const dotted = w.includes(".") && upper(w[0]) && w.split(".").every((p) => p.length > 0 && [...p].every(identChar));
		const path = w.includes("/") && w.includes(".");
		const snake = w.includes("_") && [...w].every(identChar);
		let humps = 0;
		for (let k = 1; k < w.length; k++) if (upper(w[k]) && !upper(w[k - 1])) humps++;
		const camel = upper(w[0]) && humps >= 1 && [...w].every(identChar);
		if (dotted || path || snake || camel || w.startsWith("test_") || w.endsWith("Error")) out.push(w);
	}
	return [...new Set(out)];
}

export type Packet = { text: string; status: string; items: number };

export function call(cwd: string, tool: string, args: Record<string, unknown>, timeout = 6000): Packet | null {
	let text = "";
	try {
		text = execFileSync(EXE, ["call", tool, JSON.stringify(args)], { cwd, timeout, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
	} catch (e: any) {
		text = typeof e?.stdout === "string" ? e.stdout : "";
	}
	if (!text.startsWith("status ")) return null;
	const head = text.slice(0, text.indexOf("\n"));
	return { text: text.trimEnd(), status: head.split(" ")[1] ?? "", items: Number(head.split(" · ").find((x) => x.endsWith(" items"))?.split(" ")[0] ?? 0) };
}

export const body = (p: Packet) => p.text.split("\n").slice(1).filter((l) => !l.startsWith("next  "));

export function textOf(content: any): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content.map((c) => (c?.type === "text" ? c.text : c?.type === "thinking" ? c.thinking : "")).join("\n");
}

/** The lines under the headings a caller wants, from a packet whose sections are unindented headings. */
export function sections(p: Packet | null, want: RegExp, most: number): string[] {
	const out: string[] = [];
	let keeping = false;
	for (const l of p ? body(p) : []) {
		if (!l.startsWith(" ")) keeping = want.test(l);
		else if (keeping && !l.includes("left out") && out.length < most) out.push(l.trim());
	}
	return out;
}

export const filesIn = (text: string) => [...new Set([...text.matchAll(FILE)].map((m) => m[1].replace(/:\d.*$/, "")))];

/** The name a search pattern is looking for, when it is looking for one name. */
export function nameIn(pattern: string): string | null {
	const p = pattern
		.replace(/\\[bBswd]|\\s[*+]|[\^$]/g, " ")
		.replace(/\\([.()[\]{}])/g, "$1")
		.replace(/^\s*(def|class|fn|func|function|struct|trait|impl|type|interface|const|let|var|pub)\s+/, "")
		.replace(/[(:=<{\s].*$/, "")
		.trim();
	return /^[A-Za-z_][\w.]{3,60}$/.test(p) && !COMMON.has(p) ? p : null;
}

/** Kinds the log shows are almost never followed. Read once at start; the newest 600 runs. */
export function policy(): Set<Kind> {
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
