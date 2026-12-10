/**
 * The thought channel: after each turn, what the index and the memory hold about what the
 * agent is working out.
 *
 *  answers  a sentence of its reasoning that the decision model reads as setting out to find a
 *           fact the index records (the act `ask`, and a catalog question, not `not_in_corpus`):
 *           the same sentence goes to `query` as `ask`, and an exact answer, or a candidate one
 *           marked as leads, is given back. One per turn. No pattern reads the sentence.
 *  recall   a thing it names that earlier sessions met: what was said and seen then. Up to two
 *           per turn, each thing once per session, beside any answer.
 */
import { call, body, codeNames, decide, sentences, squash, textOf } from "./lib.ts";

export type Picture = {
	told: Set<string>;
	seen: Set<string>;
	changed: Set<string>;
	session: string;
	fresh: (lines: string[]) => string[];
	freshTests: (lines: string[]) => string[];
	card: (cwd: string, name: string, lead: string) => string | null;
};

/** Names specific enough to recall by: with a dot or an underscore in them, or an error. */
const specific = (s: string) => codeNames(s).filter((n) => n.length > 5 && !n.includes("/") && (n.includes(".") || n.includes("_") || n.endsWith("Error")));

/** What the index answers to a sentence of the turn's reasoning that asks for a recorded fact. */
export function answers(cwd: string, said: string, shown: string, s: Picture): string[] {
	const out: string[] = [];
	const ss = sentences(said).filter((x) => x.length >= 12 && x.length <= 400).slice(-40);
	const rs = decide(ss);
	for (let i = 0; i < ss.length && !out.length; i++) {
		const r = rs[i];
		if (!r || r.id === "not_in_corpus" || r.act !== "ask") continue; // a model without the act head never answers reasoning
		const key = `ask:${r.id}:${Object.values(r.slots).join("|")}`;
		if (s.told.has(key)) continue;
		s.told.add(key);
		const p = call(cwd, "query", { ask: ss[i], budget_tokens: 320 }, 3000);
		if (!p || (p.status !== "exact" && p.status !== "candidate") || p.items === 0) continue;
		const lines = s.fresh(body(p).filter((l) => !l.startsWith("as  ") && !l.startsWith("alt  ")).map((l) => squash(l).slice(0, 230))).filter((l) => !shown.includes(l)).slice(0, 8);
		if (lines.length) out.push(`${squash(ss[i]).slice(0, 160)}\n(read as ${r.id}${p.status === "candidate" ? "; leads to verify, not facts" : ""})\n${lines.join("\n")}`);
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
