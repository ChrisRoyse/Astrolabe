/**
 * An attempt at a task, remembered whole.
 *
 * A session that works on a task leaves one account of it: the task as asked, the files it
 * changed, how its own checks ended, what it said last, and the change itself. The account is
 * rewritten as the session goes on (so a session that is killed still leaves one) and marked
 * finished when the run settles. A verdict from outside the session (the project's own tests
 * run afterwards, CI, a reviewer) is kept with it by `record {kind: "verdict"}`.
 *
 * When a later session is asked for the same task, or one like it, the brief gives the account
 * back with its verdict. It is the earlier session's own record: it says what was tried and how
 * that ended, never that it was right. Only a verdict from outside says that.
 */
import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { TRACE, call, body } from "./lib.ts";

function diff(cwd: string): string {
	try {
		const d = execFileSync("git", ["diff", "HEAD", "--no-color", "--unified=1"], { cwd, timeout: 5000, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 8_000_000 });
		// File headers and changed lines; index lines and mode lines say nothing a later session needs.
		return d.split("\n").filter((l) => !/^(diff --git|index |new file mode|old mode|new mode|--- )/.test(l)).join("\n");
	} catch {
		return "";
	}
}

/** Writes (or rewrites) this session's account of its attempt. */
export function keep(cwd: string, session: string, task: string, finished: boolean, changed: string[], checks: string[], last: string, readings = "") {
	if (!task) return;
	const d = diff(cwd);
	const text = [
		`task: ${task.replace(/\s+/g, " ").slice(0, 360)}`,
		`state: ${finished ? "the session finished and reported its work as done" : "the session was still working when this was last written (it may have been stopped)"}`,
		`files changed: ${changed.length ? changed.slice(0, 8).join(", ") : "none"}`,
		`its own checks, newest run of each: ${checks.length ? checks.join("; ") : "it ran no check that was recorded"}`,
		readings ? `readings: ${readings}` : "",
		last ? `what it said last: ${last.replace(/\s+/g, " ").slice(-520)}` : "",
		d ? `the change it made:\n${d.slice(0, 1900)}${d.length > 1900 ? "\n(cut)" : ""}` : "",
	].filter(Boolean).join("\n");
	const p = call(cwd, "record", { experience: text, session, kind: "episode", keys: task.slice(0, 900) }, 4000);
	record = (p ? body(p).find((l) => l.startsWith("Recorded here:")) : "") || "";
}

/** The kinds of "no" the harness sends an attempt back with, by how each begins; kept so the record can say what followed each. */
const ASKS: [string, string][] = [["The harness ran the tests", "the harness's own test run failed"], ["You changed ", "changed and no test ran since"], ["The task names ", "the task's requirements listed"], ["Nothing you did not write", "nothing it did not write had said yes"], ["Your check ", "its own check cannot tell the change from no change"], ["A failing command now passes", ""]];
export function sentBack(cwd: string, session: string, asks: string[]) {
	const kinds = asks.map((a) => ASKS.find(([start]) => a.startsWith(start))?.[1] ?? "a check still failing").filter(Boolean);
	if (kinds.length) call(cwd, "record", { experience: kinds.join(","), session, kind: "ask" }, 4000);
}

/** What the track record holds for an attempt that stops as this one stands; empty when too few were judged. */
export let record = "";

/** Earlier attempts at this task, as lines for the brief; empty when none is remembered. */
export function before(cwd: string, session: string, task: string): string | null {
	const p = call(cwd, "history", { task: task.slice(0, 900), session, budget_tokens: 1300 }, 10_000);
	if (TRACE) {
		try {
			appendFileSync(TRACE, `${JSON.stringify({ at: Date.now(), asked: "earlier attempts", answer: p ? p.text.split(String.fromCharCode(10))[0] : "no answer (the call failed or timed out)" })}${String.fromCharCode(10)}`);
		} catch {}
	}
	if (!p || p.status !== "exact" || p.items === 0) return null;
	const lines = body(p);
	const failed = lines.some((l) => /verdict from outside the session\s+.*\b(fail|failed|FAILED|not solved|rejected)\b/.test(l));
	const passed = lines.some((l) => /verdict from outside the session\s+.*\b(passed|solved|accepted)\b/.test(l)) && !failed;
	const lead = failed
		? "A verdict from outside says an earlier attempt did not do what was asked: find what that attempt missed before writing; repeating its change unchanged repeats its result."
		: passed
			? "A verdict from outside says an earlier attempt did what was asked: its change is the known answer."
			: "No verdict from outside is recorded: its own checks are all that is known about whether it was right.";
	// Whose "yes" the earlier attempt rested on: its own checks agree with it and prove little.
	const ownOnly = lines.some((l) => l.includes("passed [a check the session wrote itself]")) && !lines.some((l) => l.includes("passed [a check the session did not write]") || l.includes("passed [run by the harness"));
	const rested = ownOnly ? " Every check that passed in that attempt was one the attempt wrote itself: nothing it did not write had said yes." : "";
	return `[astrolabe] From memory: this task was attempted here before. This is the earlier session's own account (what it tried and how its checks ended), not checked now. ${lead}${rested}\n${lines.join("\n")}`;
}
