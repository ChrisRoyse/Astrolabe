/**
 * How the agent takes what it is given, watched as it happens.
 *
 * Each injection is remembered with the names it gave that the agent had not used in its last
 * turns (files, tests, symbols). The agent's next two turns then put the injection in one class:
 *   acted     a tool call names one of those names
 *   took_up   its reasoning names one, or a sentence takes the injection up (act `cites`)
 *   resisted  a sentence of its reasoning sets the injection aside (the decision model's act `aside`)
 *   ignored   two turns passed with none of these
 * The class is written to the trace as it is decided and the counts go to the session log, so a
 * kind of injection the agent keeps ignoring or resisting is seen at once, not after the run.
 */

import { codeNames, decide, sentences, squash } from "./lib.ts";

export type Response = "acted" | "took_up" | "resisted" | "ignored";
type Pending = { id: number; kind: string; given: string[]; turns: number };

const namesIn = (text: string) => codeNames(text).filter((n) => n.length > 4);

export class Responses {
	private pending: Pending[] = [];
	private recent: string[] = []; // the agent's words and calls of its last two turns
	private next = 0;
	counts: Record<string, Record<Response, number>> = {};

	/** An injection was made. Returns its number, for the trace. */
	give(kind: string, text: string): number {
		const known = this.recent.join(" ");
		this.pending.push({ id: ++this.next, kind, given: namesIn(text).filter((n) => !known.includes(n)).slice(0, 40), turns: 0 });
		return this.next;
	}

	/** A turn of the agent ended. Returns the injections whose class is now decided. */
	observe(words: string, acts: string): { id: number; kind: string; response: Response; words?: string }[] {
		const done: { id: number; kind: string; response: Response; words?: string }[] = [];
		const calls = acts.split("\\\\").join("/");
		// Which sentence sets an injection aside, or takes it up in words: the decision model's act.
		const ss = sentences(words);
		const rs = decide(ss);
		const aside = ss.find((_, i) => rs[i]?.act === "aside");
		const about = ss.find((_, i) => rs[i]?.act === "cites");
		this.pending = this.pending.filter((p) => {
			p.turns += 1;
			const response: Response | null = aside ? "resisted" : p.given.some((g) => calls.includes(g)) ? "acted" : about || p.given.some((g) => words.includes(g)) ? "took_up" : p.turns >= 2 ? "ignored" : null;
			if (!response) return true;
			const c = (this.counts[p.kind] ??= { acted: 0, took_up: 0, resisted: 0, ignored: 0 });
			c[response] += 1;
			const m = aside ?? about;
			done.push({ id: p.id, kind: p.kind, response, ...(m && response !== "acted" ? { words: squash(m).slice(0, 340) } : {}) });
			return false;
		});
		this.recent = [...this.recent, `${words} ${acts}`].slice(-2);
		return done;
	}
}
