/**
 * Making the judge exist, and holding the work to it.
 *
 * Read from the runs: when the tests that will decide a task are not in front of the agent, no
 * command ever says "no" to it. It confirms its change with probes it wrote itself, covers part
 * of what the task names, and reports the work as done. Three plain remedies, none of which
 * calls a model:
 *
 *  - reproduce first: until some command has shown the fault, the agent is asked to write a
 *    reproduction that fails, covering every case the task names, and to keep it as its judge;
 *  - what the task names: the separate things the task text asks for are listed back at the end,
 *    each to be shown by a command, not by reasoning;
 *  - the inputs the code really gets: for code the task names, the kinds of arguments it was
 *    seen called with while the tests ran, so a fix is not made for one kind and left broken
 *    for another.
 */
import { spawnSync } from "node:child_process";

/** The separate things a task asks for: the parts of its title, and body lines that state a case. */
export function requirements(task: string): string[] {
	const lines = task.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
	if (!lines.length) return [];
	const title = lines[0].replace(/^(make this change in this repository|task in this repository)\s*:\s*/i, "").replace(/\s*\(#\d+\)\s*$/, "");
	const out: string[] = [];
	// "Fix A and B when C": A and B are separate things to show; the condition belongs to both.
	const [head, ...cond] = title.split(/\s+(?=when |if |while |unless )/i);
	// "A and B" is two things only when each side stands on its own; "for Ray and Segment" is one.
	const fine = head.split(/\s*(?:;|, and | and |, (?=[A-Z`]))\s*/).map((p) => p.trim()).filter((p) => p.length > 3);
	const parts = fine.every((p) => /\s/.test(p)) ? fine : head.split(/\s*;\s*/).map((p) => p.trim()).filter((p) => p.length > 3);
	const tail = cond.length ? ` ${cond.join(" ")}` : "";
	if (parts.length > 1) for (const p of parts) out.push(`${p.replace(/^(fix|fixes|fixed|add|support|handle)\s+/i, "")}${tail}`);
	else out.push(title);
	for (const l of lines.slice(1)) {
		if (out.length >= 8) break;
		const item = l.replace(/^[-*\d.)\s]+/, "");
		const states = /`[^`]+`|==|=>|->|→|\bshould\b|\bmust\b|\breturns?\b|\braises?\b|\binstead of\b|\bexpected\b/i.test(item);
		if (/^[-*]|^\d+[.)]/.test(l) || states) if (item.length > 8 && item.length < 240 && !/^(change the source|when you are done|the python interpreter|you have about|keep the change)/i.test(item)) out.push(item);
	}
	return [...new Set(out)].slice(0, 8);
}

export const REPRODUCE_FIRST =
	"No command has said no yet. Before you change source, make the fault visible: write a short reproduction (a scratch script, or a test if you may add tests) that states what the task requires for every case it names, run it, and see it fail. Keep it: it is the judge of your change, and it must pass afterwards.";

export const CHANGED_BEFORE_ANY_NO =
	"You changed source before any command had shown the fault. A probe written after a change tends to confirm the change. Write the reproduction for every case the task names now, and check it against the code as it was (git stash, run, git stash pop): it should fail there and pass with your change.";

export function checklist(items: string[]): string {
	return `The task names ${items.length === 1 ? "this" : "these"}:\n${items.map((r, i) => `  ${i + 1}. ${r}`).join("\n")}\nFor each, a command you ran in this session should show it holds now, for every kind of input it covers. If one is not shown, show it or say plainly that it is not covered.`;
}

/**
 * The harness as a judge of its own: at the end of a run it runs the tests that reach the
 * change itself, with the command that is known to work here. The agent chose what it ran and
 * how it read the result; this run it did not choose, and its failure comes back as printed.
 */
export function runJudge(root: string, how: string, tests: string[], timeoutMs = 180_000): { cmd: string; pass: boolean; lines: string; out: string } | null {
	if (!how.includes("<test files>") || !tests.length) return null;
	const cmd = how.replace("<test files>", tests.join(" "));
	const r = spawnSync("bash", ["-c", cmd], { cwd: root, timeout: timeoutMs, encoding: "utf8", windowsHide: true, maxBuffer: 16_000_000 });
	if (r.error || r.status === null) return null; // no bash here, or the run did not finish: no verdict
	const out = `${r.stdout ?? ""}\n${r.stderr ?? ""}`;
	const shown = out.split("\n").filter((l) => /^(FAILED|ERROR) |^E {2}|^> {2}|panicked at|^error(\[E\d+\])?:|^--- FAIL|\.py:\d+: \w*(Error|Exception)/.test(l)).map((l) => l.trim());
	return { cmd, pass: r.status === 0, lines: [...new Set(shown)].join("\n").slice(-1100), out };
}
