/**
 * The thought channel: after each turn, what the index and the memory hold about what the
 * agent is working out.
 *
 *  answers  a question in its reasoning that one exact lookup closes: does type X define method
 *           Y or inherit it, who calls X, where is X, which tests, why did X change. One per turn.
 *  recall   a thing it names that earlier sessions met: what was said and seen then. Up to two
 *           per turn, each thing once per session, beside any answer.
 */
import { NAME, COMMON, MEMBER, OWNS, WONDERS, ASKS, call, body, textOf, sections } from "./lib.ts";

export type Picture = {
	told: Set<string>;
	seen: Set<string>;
	changed: Set<string>;
	session: string;
	fresh: (lines: string[]) => string[];
	freshTests: (lines: string[]) => string[];
	card: (cwd: string, name: string, lead: string) => string | null;
};

const named = (s: string) => [...s.matchAll(NAME)].map((m) => (m[1] ?? m[2] ?? "").replace(/[.:]+$/, "")).filter((n) => n.length >= 5 && !COMMON.has(n));
/** Names specific enough to recall by: written in backticks, with a dot or an underscore in them, or a test or an error. */
const specific = (s: string) => [...s.matchAll(/`([A-Za-z_][\w.:]{5,60})`/g)].map((m) => m[1].replace(/[.:]+$/, "")).filter((n) => /[._]|Error$/.test(n) && !COMMON.has(n));

/** What one exact lookup answers about a question in the turn's reasoning. */
export function answers(cwd: string, said: string, shown: string, s: Picture): string[] {
	const out: string[] = [];
	// Which type a member comes from: asked in many forms, and one exact lookup answers it.
	for (const sentence of said.split(/(?<=[.?!])\s+|\n+/)) {
		if (out.length >= 1) break;
		if (!WONDERS.test(sentence)) continue;
		const pairs = [...sentence.matchAll(MEMBER)].map((m) => `${m[1]}.${m[2]}`);
		const owns = sentence.match(OWNS) ?? sentence.replace(/`/g, "").match(OWNS);
		if (owns) pairs.push(`${owns[1]}.${owns[2]}`);
		for (const ref of pairs.slice(0, 3)) {
			if (s.told.has(`member:${ref}`) || out.length >= 1) continue;
			s.told.add(`member:${ref}`);
			const p = call(cwd, "explain", { atom: ref, detail: 1, budget_tokens: 320 }, 3000);
			if (!p || p.status !== "exact" || !/^(Method|Function) /m.test(p.text)) continue;
			// With the place: calls of it that were watched while the tests ran, unless its text has changed since.
			const stale = p.text.includes("HAS CHANGED SINCE");
			const lines = body(p).map((l) => l.replace(/\s+/g, " ").trim().slice(0, 230)).filter((l) => /has no method|^(Method|Function) /.test(l) || (!stale && /^seen \(/.test(l)));
			// A method defined right where the model said, in a file it has open, is not news.
			const inherited = lines.some((l) => l.includes("has no method"));
			const where = lines.map((l) => l.match(/^\w+ ([\w./@+-]+):\d+/)?.[1]).find(Boolean);
			if (!inherited && where && s.seen.has(where) && shown.includes(`def ${ref.split(".")[1]}`) && !lines.some((l) => l.startsWith("seen ("))) continue;
			const give = s.fresh(lines);
			if (give.length) out.push(give.join("\n"));
		}
	}
	// Then each sentence that asks something else the index can answer.
	for (const sentence of said.split(/(?<=[.?!])\s+|\n+/)) {
		if (out.length >= 1) break;
		const ask = ASKS.find(([re]) => re.test(sentence))?.[1];
		if (!ask) continue;
		const name = named(sentence).find((n) => !s.told.has(`${ask}:${n}`));
		if (ask === "tests") {
			const files = [...s.changed, ...s.seen].filter((f) => /\.\w+$/.test(f) && !/(^|\/)(tests?\/|test_)|_test\./.test(f)).slice(-2);
			const lines = files.length ? s.freshTests(sections(call(cwd, "impact", { files, budget_tokens: 260 }), /^tests to run/, 3)) : [];
			if (lines.length) out.push(`tests that reach ${files.join(", ")}:\n${lines.join("\n")}`);
			continue;
		}
		if (!name) continue;
		s.told.add(`${ask}:${name}`);
		if (ask === "callers") {
			const p = call(cwd, "trace", { from: name, direction: "up", depth: 1, budget_tokens: 260 }, 3000);
			const lines = p && p.status === "exact" ? s.fresh(body(p).slice(1).map((l) => l.replace(/\s+/g, " ").trim().slice(0, 200))).slice(0, 6) : [];
			if (lines.length) out.push(`what calls \`${name}\` (recorded calls only):\n${lines.join("\n")}`);
		} else if (ask === "history") {
			const p = call(cwd, "history", { atom: name, budget_tokens: 420 }, 3000);
			const lines = p && p.status === "exact" && p.items > 0 ? s.fresh(body(p).slice(1).map((l) => l.trim().slice(0, 200))).slice(0, 5) : [];
			if (lines.length) out.push(`history of \`${name}\`:\n${lines.join("\n")}`);
		} else if (!s.told.has(name) && !shown.includes(`def ${name}`) && !shown.includes(`class ${name}`)) {
			s.told.add(name);
			const c = s.card(cwd, name, `\`${name}\``);
			if (c) out.push(c);
		}
	}
	return out;
}

/** What earlier sessions said and saw about things this turn names. At most three lookups, two things. */
export function recall(cwd: string, said: string, s: Picture): string[] {
	const out: string[] = [];
	let looked = 0;
	for (const thing of [...new Set(specific(said))]) {
		if (out.length >= 2 || looked >= 3) break;
		if (s.told.has(`recall:${thing}`)) continue;
		s.told.add(`recall:${thing}`);
		looked += 1;
		const p = call(cwd, "history", { recall: thing, session: s.session, budget_tokens: 300 }, 3000);
		const met = p && p.status === "exact" ? s.fresh(body(p).filter((l) => l.startsWith("met before")).map((l) => l.slice(0, 300))).slice(0, 1) : [];
		if (met.length) out.push(`\`${thing}\`:\n${met.join("\n")}`);
	}
	return out;
}

export { textOf };
