/**
 * What the agent concluded, kept.
 *
 * An agent works something out about a piece of code, the session ends or its context is cut,
 * and the next session works it out again. Two records stop that:
 *
 *  - every turn's words and calls are appended, whole, to a file per repository
 *    (~/.cache/astrolabe/harness/thoughts/<repository folder name>.jsonl): nothing it said is lost;
 *  - sentences that state something about named code ("X returns ... because ...") are recorded
 *    against that code through `record` as kind `thought`, outcome `said`. `explain` shows them
 *    with the code, and the brief of a later session gives them back for the code its task names.
 *
 * A conclusion is the agent's claim, not a fact: it is always given back as "an earlier session
 * wrote", never as something the index knows. What a check showed is in the ledger.
 */
import { appendFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";

const STATES = /\b(because|since|so that|therefore|which means|root cause|the (bug|fix|problem|issue|cause) (is|was)|is caused by|fails? (when|because|if)|returns?|raises?|never|always|only (when|if)|does not|doesn't|is not|isn't|must|inherits?|delegates?|calls?)\b/i;
const PLAN = /^(let me|let's|i('ll| will| need| should| can| want)|now|next|first|then|ok|okay|hmm|wait|actually,? let|so,? let)\b/i;
const CODE = /`([A-Za-z_][\w.:]{3,60})`|\b([A-Z][A-Za-z0-9]*\.(?:__[a-z0-9_]+__|[a-z_]\w{2,}))\b/;
const WEIGHT = /\b(because|root cause|the (bug|fix|cause)|is caused by|fails? (when|because))\b/i;

export type Conclusion = { text: string; name?: string };

/** Up to two sentences of a turn that state something about named code. */
export function conclusions(words: string, already: Set<string>): Conclusion[] {
	const found: (Conclusion & { w: number })[] = [];
	for (const raw of words.split(/(?<=[.!?])\s+|\n+/)) {
		const s = raw.replace(/\s+/g, " ").replace(/^[-*>\d.)\s]+/, "").trim();
		if (s.length < 50 || s.length > 300 || s.endsWith("?") || s.endsWith(":") || PLAN.test(s) || !STATES.test(s)) continue;
		const m = CODE.exec(s);
		if (!m) continue;
		const key = s.toLowerCase().replace(/[^a-z0-9]+/g, " ").slice(0, 80);
		if (already.has(key)) continue;
		already.add(key);
		found.push({ text: s, name: (m[1] ?? m[2]).replace(/[.:]+$/, ""), w: WEIGHT.test(s) ? 2 : 1 });
	}
	return found.sort((a, b) => b.w - a.w).slice(0, 2).map(({ text, name }) => ({ text, name }));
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
