/**
 * The agent's loop inside one session: claim, act, echo, correction.
 *
 * A check (tests, a build, a linter, a type checker) is the judge of the agent's work: it answers
 * with something the agent did not write. Two things follow, and both are stated to the agent as
 * plain facts from the record, never as blame:
 *
 *  - A judge that said "no" and has not since said "yes" still says no. If the agent is about to
 *    finish while the newest run of a check failed, it is told which check and what it reported.
 *  - A "yes" that came only after the judge itself was changed is not the same "yes". If a check
 *    failed, test files were then changed, and the check now passes, the agent is told so.
 *
 * What the agent does straight after a "no" is the most informative moment of a run; the
 * counts kept here go to the session log so later versions can be built from them.
 */

const IS_TEST = /(^|[\\/])(tests?[\\/]|__tests__[\\/]|test_[^\\/]*$|conftest\.py$)|(_test|\.test|\.spec)\.\w+$/;

type Echo = { kind: string; pass: boolean; findings: number; first: string };

export class Loop {
	private last = new Map<string, Echo>();
	/** Test files changed since each check last failed. */
	private judgeChanged = new Map<string, Set<string>>();
	counts = { no: 0, yesAfterNo: 0, yesAfterJudgeChanged: 0, endedOnNo: 0 };
	/** Checks that failed while the tree was unchanged or stashed: their "no" was there before this work. */
	private before = new Set<string>();
	/** Checks whose standing "no" the agent has already been sent back for. */
	private saidNo = new Set<string>();

	noteEdit(file: string) {
		if (!IS_TEST.test(file)) return;
		for (const [cmd, echo] of this.last) if (!echo.pass) (this.judgeChanged.get(cmd) ?? this.judgeChanged.set(cmd, new Set()).get(cmd)!).add(file);
	}

	/** Takes the packet `record` returned for a check. Returns a fact worth telling the model, if any. */
	noteCheck(packet: string): string | undefined {
		const m = /^check (\w+) (pass|fail)\s+(\d+) findings?\s+`(.+)`$/m.exec(packet);
		if (!m) return undefined;
		const [, kind, verdict, n, cmd] = m;
		const pass = verdict === "pass";
		const before = this.last.get(cmd);
		const first = packet.split("\n").find((l) => l.startsWith("  new  "))?.trim().slice(5, 160) ?? "";
		this.last.set(cmd, { kind, pass, findings: Number(n), first: first || before?.first || "" });
		if (pass) this.saidNo.delete(cmd);
		if (!pass) {
			this.counts.no += 1;
			this.judgeChanged.set(cmd, new Set());
			return undefined;
		}
		if (!before || before.pass) return undefined;
		this.counts.yesAfterNo += 1;
		const touched = [...(this.judgeChanged.get(cmd) ?? [])];
		this.judgeChanged.delete(cmd);
		if (!touched.length) return undefined;
		this.counts.yesAfterJudgeChanged += 1;
		return `\`${cmd}\` passes now. Between its failing run and this one, ${touched.slice(0, 3).join(", ")} changed: the tests are not the tests that failed. If the task was to make the code right, show the tests as they were passing, or say in your answer that you changed them and why.`;
	}

	/** A failing check was run on the tree as it was before any change (clean, or stashed). */
	noteBaseline(packet: string) {
		const m = /^check \w+ fail\s+\d+ findings?\s+`(.+)`$/m.exec(packet);
		if (m) this.before.add(m[1]);
	}

	private failedBefore(cmd: string): boolean {
		const core = (c: string) => c.replace(/^.*\bgit stash\s*(&&|;)\s*/, "").replace(/\s*(&&|;)\s*git stash pop.*$/, "").trim();
		for (const b of this.before) if (b === cmd || (core(b).length > 12 && cmd.includes(core(b))) || (core(cmd).length > 12 && b.includes(core(cmd)))) return true;
		return false;
	}

	/** The newest answer of each check, for the account of the attempt. */
	summary(): string[] {
		return [...this.last].slice(-6).map(([cmd, e]) => `\`${cmd.slice(0, 140)}\` ${e.pass ? "passed" : `failed${e.first ? ` (${e.first.slice(0, 120)})` : ""}`}`);
	}

	/** Checks whose newest run failed, as sentences for the end of a run. */
	stillNo(exists: (file: string) => boolean = () => true): string[] {
		const out: string[] = [];
		for (const [cmd, e] of this.last) {
			// A scratch script the agent has since deleted cannot be run again: its last answer is not a standing "no".
			const scripts = [...cmd.matchAll(/(?:^|[\s"'])([\w./:\-]+\.(?:py|js|ts|sh|rb))(?=["'\s]|$)/g)].map((m) => m[1]);
			if (scripts.length && scripts.some((f) => !exists(f))) continue;
			// It failed the same way before any change: not this work's "no".
			if (!e.pass && this.failedBefore(cmd)) continue;
			// Sent back once for it: the agent has either fixed it or said plainly that it fails. Saying it again buys nothing.
			if (!e.pass && this.saidNo.has(cmd)) continue;
			if (!e.pass) this.saidNo.add(cmd);
			if (!e.pass) out.push(`The newest run of \`${cmd}\` failed${e.findings ? ` (${e.findings} finding${e.findings === 1 ? "" : "s"}${e.first ? `, such as ${e.first}` : ""})` : ""} and it has not passed since.`);
		}
		this.counts.endedOnNo = out.length;
		return out.slice(0, 3);
	}
}
