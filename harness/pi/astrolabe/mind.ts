/**
 * What the agent concluded, kept.
 *
 * An agent works something out about a piece of code, the session ends or its context is cut,
 * and the next session works it out again. Two records stop that:
 *
 *  - every turn's words and calls are appended, whole, to a file per repository
 *    (~/.cache/astrolabe/harness/thoughts/<repository folder name>.jsonl): nothing it said is lost;
 *  - sentences the decision model reads as stating a finding about named code are recorded
 *    against that code through `record` as kind `thought`, outcome `said`. `explain` shows them
 *    with the code, and the brief of a later session gives them back for the code its task names.
 *
 * A conclusion is the agent's claim, not a fact: it is always given back as "an earlier session
 * wrote", never as something the index knows. What a check showed is in the ledger.
 */
import { appendFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import { codeNames, decide, sentences, squash } from "./lib.ts";

export type Conclusion = { text: string; name?: string };

/** A sentence's letters and digits, lower-cased, other runs as one space: the key a sentence is known by. */
const keyOf = (s: string) => {
	let k = "";
	for (const c of s.toLowerCase()) k += (c >= "a" && c <= "z") || (c >= "0" && c <= "9") ? c : k.endsWith(" ") ? "" : " ";
	return k.slice(0, 80);
};

/** Up to two sentences of a turn that the decision model reads as stating a finding (the act
 * `conclude`) about code they name. */
export function conclusions(words: string, already: Set<string>): Conclusion[] {
	const ss = sentences(words).map((r) => squash(r)).filter((s) => s.length >= 50 && s.length <= 300);
	const rs = decide(ss);
	const found: Conclusion[] = [];
	for (let i = 0; i < ss.length && found.length < 2; i++) {
		if (rs[i]?.act !== "conclude") continue;
		const name = codeNames(ss[i]).find((n) => !n.includes("/"));
		if (!name) continue;
		const key = keyOf(ss[i]);
		if (already.has(key)) continue;
		already.add(key);
		found.push({ text: ss[i], name });
	}
	return found;
}

/** Appends one turn, whole, to the repository's archive of what the agent said and did. */
export function archive(root: string, session: string, words: string, calls: unknown[]) {
	if (!words && !calls.length) return;
	try {
		const dir = join(homedir(), ".cache", "astrolabe", "harness", "thoughts");
		mkdirSync(dir, { recursive: true });
		appendFileSync(join(dir, `${basename(root)}.jsonl`), `${JSON.stringify({ at: Date.now(), session, root, words, calls })}\n`);
	} catch {}
}
