/**
 * How the agent takes what it is given, watched as it happens.
 *
 * Each injection is remembered with the names it gave that the agent had not used in its last
 * turns (files, tests, symbols). The agent's next two turns then put the injection in one class:
 *   acted     a tool call names one of those names
 *   took_up   its reasoning names one, or speaks of the injection
 *   resisted  its reasoning sets the injection aside in words
 *   ignored   two turns passed with none of these
 * The class is written to the trace as it is decided and the counts go to the session log, so a
 * kind of injection the agent keeps ignoring or resisting is seen at once, not after the run.
 */

const NAMES = /[\w./-]+\/[\w.-]+\.\w{1,5}|\b[A-Z][A-Za-z0-9]+\.[A-Za-z_]\w+|\btest_\w+|\b[a-z]+_[a-z_0-9]{3,}\b|\b[A-Z][a-z0-9]+[A-Z]\w+/g;
const ABOUT = /astrolabe|the index (says|shows|told|notes)|as (noted|suggested|instructed)|the (reminder|hint|note|instruction)s?\b|i was (asked|told)/i;
const ASIDE = /(astrolabe|reminder|hint|note|instruction|index|message|suggest\w*)[^\n]{0,140}?\b(not relevant|irrelevant|unrelated|ignore|don't need|do not need|doesn't apply|not applicable|not necessary|unnecessary|wrong|incorrect|mistaken|skip|already (did|done|ran|verified|covered))/i;

export type Response = "acted" | "took_up" | "resisted" | "ignored";
type Pending = { id: number; kind: string; given: string[]; turns: number };

const namesIn = (text: string) => [...new Set(text.match(NAMES) ?? [])].filter((n) => n.length > 4);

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
		const calls = acts.replace(/\\\\/g, "/");
		const aside = ASIDE.exec(words);
		const about = ABOUT.exec(words);
		this.pending = this.pending.filter((p) => {
			p.turns += 1;
			const response: Response | null = aside ? "resisted" : p.given.some((g) => calls.includes(g)) ? "acted" : about || p.given.some((g) => words.includes(g)) ? "took_up" : p.turns >= 2 ? "ignored" : null;
			if (!response) return true;
			const c = (this.counts[p.kind] ??= { acted: 0, took_up: 0, resisted: 0, ignored: 0 });
			c[response] += 1;
			const m = aside ?? about;
			done.push({ id: p.id, kind: p.kind, response, ...(m && response !== "acted" ? { words: words.slice(Math.max(0, m.index - 120), m.index + 220).replace(/\s+/g, " ") } : {}) });
			return false;
		});
		this.recent = [...this.recent, `${words} ${acts}`].slice(-2);
		return done;
	}
}
