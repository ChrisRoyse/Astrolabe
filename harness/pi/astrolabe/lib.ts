/**
 * What the Astrolabe extension for Pi is built from: where the binary and the logs are, the
 * caps, the patterns that read a command, an output or a sentence of reasoning, the call to
 * the binary, and the policy read from the log. See index.ts for what the extension does.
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
export const CAP: Record<Kind, number> = { brief: 2800, search: 400, read: 400, thought: 500, edit: 800, failure: 900, verify: 1600, recall: 800, episode: 3400 };
/** Lines of a `context` packet the brief keeps: where the code is and what is known about it. */
export const BRIEF_KEEP = /^(tests|test-by-name|last-changed-inside|ran-here|fails-before-any-change) {2}/;
export const SESSION_CHARS = 28_000;
/** A kind is switched off when at least this many logged injections were followed or hit less than this often. */
export const POLICY_MIN = 40;
export const POLICY_RATE = 0.05;

export const FAILED = /(Traceback \(most recent call last\)|\bFAILED\b|\b\d+ failed\b|AssertionError|panicked at|--- FAIL|error\[E\d+\]|^E {3}|\berror TS\d+|Exception in thread)/m;
export const PASSED = /(\b\d+ passed\b|^ok\b|test result: ok|\bPASS\b)/m;
export const NAME = /`([A-Za-z_][\w.:]{3,60})`|\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+|[a-z][a-z0-9]*(?:_[a-z0-9]+){1,5})\b/g;
export const TEST_COMMAND = /(pytest|py\.test|unittest|cargo (test|nextest)|go test|npm (run )?test|pnpm (run )?test|yarn test|jest|vitest|mocha|make (test|check)|tox|ctest|dotnet test|mvn (test|verify)|gradle(w)? test|rspec|phpunit|doctest|bin\/test|\.test\(|\btest_\w+\.\w+|\w+_test\.\w+|(^|[\s"'\/])tests?\/)/;
export const SHELL_SEARCH = /(?:^|[|;&]\s*)(?:grep|rg|ag|findstr|Select-String)\s+(?:-{1,2}[\w-]+(?:[= ]\d+)?\s+)*(?:"([^"]+)"|'([^']+)'|([^\s|;&"']+))/;
export const FAILED_IDS = /^(?:FAILED|ERROR) (\S+)|^test (\S+) \.\.\. FAILED|^--- FAIL: (\S+)/gm;
export const COMMON = new Set(["file_path", "tool_call", "tool_calls", "to_string", "is_error", "new_string", "old_string", "self", "None", "True", "False"]);
export const FILE = /(?:^|[\s(,])([\w./@+-]+\/[\w.@+-]+\.\w{1,6}|[\w@+-]+\.(?:py|rs|go|ts|tsx|js|jsx|java|rb|c|h|cpp|cs|php|rst|md|toml|cfg|json|ya?ml))\b/g;

/** `Type.member` as written, and "Type defines/has/inherits/overrides ... member". */
export const MEMBER = /\b([A-Z][A-Za-z0-9]*)\.(__[a-z0-9_]+__|[A-Za-z_][A-Za-z0-9_]{2,})\b/g;
export const OWNS = /\b(?!(?:Let|The|This|That|It|So|But|And|Now|Since|If|Also|Then|Maybe|Does|Is|Actually|Hmm|Wait|Need|Check)\b)([A-Z][A-Za-z0-9]+)(?:'s)?\s+(?:class\s+)?(?:(?:itself|also|actually|even|really)\s+)?(?:(?:does(?:n't| not)?|may|might|should|could)\s+)?(?:defin\w+|has|have|overrid\w+|inherit\w*|implement\w*)\b[^.?!\n]{0,30}?(__[a-z0-9_]+__|\b[a-z_][a-z0-9_]{3,}\b(?=\s*\(|\s*\?|`))/;
export const WONDERS = /\b(check|find|see|look|whether|does|doesn't|if|maybe|probably|inherit\w*|defin\w+|where|which|overrid\w+|verify|confirm|exists?)\b/i;

/** A question in the model's reasoning, by what it asks for. First match wins. */
export const ASKS: [RegExp, "callers" | "tests" | "history" | "where"][] = [
	[/\b(who|what|which|where)\b[^.?!\n]{0,40}\b(calls?|callers?|uses?|used|usages?|invoke[sd]?|references?)\b|\b(callers?|call sites?|usages?) of\b|\bcalled from\b/i, "callers"],
	[/\b(which|what|any|where|are there|is there|existing)\b[^.?!\n]{0,40}\btests?\b|\btests?\b[^.?!\n]{0,30}\b(cover|exist|exercise)|\bhow (is|are)\b[^.?!\n]{0,40}\btested\b/i, "tests"],
	[/\bwhy\b[^.?!\n]{0,40}\b(was|is|did|does|were)\b|\b(when|who)\b[^.?!\n]{0,30}\b(added|introduced|changed|removed)\b|\bgit (log|blame)\b/i, "history"],
	[/\b(where|which file)\b[^.?!\n]{0,50}\b(defined|implemented|declared|lives?|located|handled|happens?|comes? from)\b|\b(find|locate|look for|search for|look up|figure out where|check how)\b/i, "where"],
];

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
	return { text: text.trimEnd(), status: head.split(" ")[1] ?? "", items: Number(head.match(/(\d+) items/)?.[1] ?? 0) };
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
