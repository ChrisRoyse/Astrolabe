/**
 * The agent's loop inside one session: claim, act, echo, correction.
 *
 * A check (tests, a build, a linter, a type checker) answers the agent's work. What the answer
 * is worth depends on who wrote the judge. Three things are kept here, the three dials of the
 * loop, and each is told to the agent as a plain fact from the record, never as blame:
 *
 *  how many judges it did not write   A check is `conferred` when the agent did not write what
 *      it runs (tests that were in the repository, a build, a linter, a run the harness made)
 *      and `own` when it runs a file or inline code written in this session. An agent's own
 *      checks agree with the agent: in the measurements an attempt whose own checks all passed
 *      was made again unchanged, and only an answer it did not write moved it.
 *  what a "yes" cost   A "yes" that came only after the judge was changed, narrowed or removed
 *      is not the "yes" that was asked for. A judge that said "no" and has not since said
 *      "yes" still says no.
 *  where the correction went   After a "no" the work can be corrected, or the judge can be:
 *      its test edited, its command narrowed to leave the failing part out, its script deleted.
 *      Each of those is counted and said.
 *
 * What the agent does straight after a "no" is the most informative moment of a run; the
 * counts kept here go to the session log so later versions can be built from them.
 */

const IS_TEST = /(^|[\\/])(tests?[\\/]|__tests__[\\/]|test_[^\\/]*$|conftest\.py$)|(_test|\.test|\.spec)\.\w+$/;
const SCRIPT = /(?:^|[\s"'=])([\w./:\\-]+\.(?:py|js|mjs|ts|sh|rb|go|rs))(?=["'\s:]|$)/g;
/** Flags that leave part of a check out, or throw its answer away. */
const NARROWS = /\s(-k|--deselect|--ignore|-m\s+["']?not\b|--lf|--skip|-x\b.*\|\|\s*true|--exclude)\b|\|\|\s*true\b|;\s*true\s*$/;

export type Whose = "conferred" | "own" | "harness";
/** How a check the session wrote ends on the code as it was before the change: the test of whether it can say no. */
export type Before = "fails" | "same" | "differs";
type Echo = { kind: string; pass: boolean; findings: number; first: string; whose: Whose; raw: string; before?: Before };
const BEFORE: Record<Before, string> = {
	fails: " (it fails on the code as it was before the change)",
	same: " (it ends the same way on the code as it was before the change: it shows nothing about the change)",
	differs: " (its output differs from the code before the change, but it fails on neither)",
};

export class Loop {
	private last = new Map<string, Echo>();
	/** Test files changed since each check last failed. */
	private judgeChanged = new Map<string, Set<string>>();
	/** Files written for the first time in this session, and test files it edited: judges of its own making. */
	private authored = new Set<string>();
	counts = { no: 0, yesAfterNo: 0, yesAfterJudgeChanged: 0, endedOnNo: 0, judgeRemoved: 0, judgeNarrowed: 0, yesConferred: 0, yesOwn: 0, harnessNo: 0, oldTestEdited: 0 };
	/** Files this session created. */
	private created = new Set<string>();
	/** Whether some check had said no when the first source file was changed. */
	private noBeforeFirstChange: boolean | undefined;
	/** Checks that failed while the tree was unchanged or stashed: their "no" was there before this work. */
	private before = new Set<string>();
	/** Checks whose standing "no" the agent has already been sent back for. */
	private saidNo = new Set<string>();
	private told = new Set<string>();

	/** A file was written or edited. `isNew`: it did not exist before this session. */
	noteEdit(file: string, isNew = false) {
		const name = file.replace(/\\/g, "/");
		if (isNew) this.created.add(name);
		// A test that was in the repository before the session is a judge the session did not write: editing it is counted.
		else if (IS_TEST.test(name) && !this.created.has(name)) this.counts.oldTestEdited += 1;
		if (isNew || IS_TEST.test(name)) this.authored.add(name.split("/").pop() ?? name);
		if (!IS_TEST.test(name)) return void (this.noBeforeFirstChange ??= isNew ? undefined : this.counts.no > 0);
		for (const [cmd, echo] of this.last) if (!echo.pass) (this.judgeChanged.get(cmd) ?? this.judgeChanged.set(cmd, new Set()).get(cmd)!).add(file);
	}

	/** Who wrote what a command runs: the agent in this session, or someone else. */
	private whoseIs(raw: string): Whose {
		if (/\s-c\s+["']|<<-?\s*['"]?\w+|\bnode\s+-e\b|\bpython[\d.]*\s+-\s*</.test(raw)) return "own"; // inline code
		for (const m of raw.matchAll(SCRIPT)) if (this.authored.has(m[1].replace(/\\/g, "/").split("/").pop() ?? "")) return "own";
		return "conferred";
	}

	/** Takes the packet `record` returned for a check. Returns a fact worth telling the model, if any. */
	noteCheck(packet: string, raw = "", byHarness = false): string | undefined {
		const m = /^check (\w+) (pass|fail)\s+(\d+) findings?\s+`(.+)`$/m.exec(packet);
		if (!m) return undefined;
		const [, kind, verdict, n, cmd] = m;
		const pass = verdict === "pass";
		const before = this.last.get(cmd);
		const first = packet.split("\n").find((l) => l.startsWith("  new  "))?.trim().slice(5, 160) ?? "";
		const whose: Whose = byHarness ? "harness" : this.whoseIs(raw || cmd);
		this.last.set(cmd, { kind, pass, findings: Number(n), first: first || before?.first || "", whose, raw: raw || cmd, before: before?.raw === (raw || cmd) ? before?.before : undefined });
		if (pass) this.saidNo.delete(cmd);
		if (!pass) {
			this.counts.no += 1;
			if (byHarness) this.counts.harnessNo += 1;
			this.judgeChanged.set(cmd, new Set());
			return undefined;
		}
		if (whose === "own") this.counts.yesOwn += 1;
		else this.counts.yesConferred += 1;
		// A "yes" from a narrowed form of a check that still says "no" is not that check's "yes".
		if (NARROWS.test(` ${raw || cmd}`)) {
			const target = (c: string) => [...c.matchAll(SCRIPT)].map((x) => x[1].split(/[\\/]/).pop()).filter(Boolean);
			const mine = target(cmd);
			for (const [other, e] of this.last) {
				if (other === cmd || e.pass || NARROWS.test(` ${other}`) || !target(other).some((t) => mine.includes(t)) || this.told.has(`narrow:${other}`)) continue;
				this.told.add(`narrow:${other}`);
				this.counts.judgeNarrowed += 1;
				return `\`${cmd.slice(0, 160)}\` passes, and it is a narrower form of \`${other.slice(0, 160)}\`, which last failed${e.first ? ` (${e.first})` : ""}. Leaving the failing part out does not answer it: the whole check has not passed.`;
			}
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

	/** What has said "yes" so far, by who wrote the judge. */
	warrant(): { conferred: string[]; own: string[] } {
		const yes = [...this.last].filter(([, e]) => e.pass);
		return { conferred: yes.filter(([, e]) => e.whose !== "own").map(([c]) => c), own: yes.filter(([, e]) => e.whose === "own").map(([c]) => c) };
	}

	/** Passing checks of the session's own making that have not yet been run on the code before the change. */
	untried(): { cmd: string; raw: string }[] {
		return [...this.last].filter(([, e]) => e.pass && e.whose === "own" && !e.before).map(([cmd, e]) => ({ cmd, raw: e.raw }));
	}

	noteBefore(cmd: string, how: Before) {
		const e = this.last.get(cmd);
		if (e) e.before = how;
	}

	/**
	 * What was observed about the attempt, each thing its own count. They are kept apart in the
	 * track record and each is measured there against the verdict of a judge the attempt did
	 * not write; none is fed back to a model until that measurement admits it.
	 */
	readings(more: Record<string, number> = {}): string {
		const c = this.counts;
		const own = [...this.last.values()].filter((e) => e.pass && e.whose === "own");
		const all: Record<string, number> = {
			"checks-that-said-no": c.no,
			"yes-after-a-no": c.yesAfterNo,
			"yes-after-the-judge-was-changed": c.yesAfterJudgeChanged,
			"judge-narrowed": c.judgeNarrowed,
			"judge-removed": c.judgeRemoved,
			"harness-run-said-no": c.harnessNo,
			"test-from-before-the-session-edited": c.oldTestEdited,
			"a-no-seen-before-the-first-change": this.noBeforeFirstChange ? 1 : 0,
			"own-check-same-before-the-change": own.filter((e) => e.before === "same").length,
			"own-check-fails-before-the-change": own.filter((e) => e.before === "fails").length,
			...more,
		};
		return Object.entries(all).map(([k, v]) => `${k}=${Math.max(0, Math.round(v))}`).join(" ");
	}

	/** The newest answer of each check and whose judge it was, for the account of the attempt. */
	summary(): string[] {
		const by = (w: Whose) => (w === "own" ? "a check the session wrote itself" : w === "harness" ? "run by the harness, not chosen by the session" : "a check the session did not write");
		return [...this.last].slice(-6).map(([cmd, e]) => `\`${cmd.slice(0, 130)}\` ${e.pass ? "passed" : `failed${e.first ? ` (${e.first.slice(0, 120)})` : ""}`} [${by(e.whose)}]${e.pass && e.before ? BEFORE[e.before] : ""}`);
	}

	/** Checks whose newest run failed, as sentences for the end of a run. */
	stillNo(exists: (file: string) => boolean = () => true): string[] {
		const out: string[] = [];
		for (const [cmd, e] of this.last) {
			if (e.pass) continue;
			const scripts = [...cmd.matchAll(SCRIPT)].map((m) => m[1]);
			if (scripts.length && scripts.some((f) => !exists(f))) {
				// The script that said "no" is gone. That removes the judge; it does not answer it.
				if (!this.told.has(`gone:${cmd}`)) {
					this.told.add(`gone:${cmd}`);
					this.counts.judgeRemoved += 1;
					out.push(`\`${cmd.slice(0, 160)}\` last said no${e.first ? ` (${e.first})` : ""}, and the file it ran no longer exists. Deleting a check that failed does not make it pass: say in your answer what it was showing, or put it back and make it pass.`);
				}
				continue;
			}
			// It failed the same way before any change: not this work's "no".
			if (this.failedBefore(cmd)) continue;
			// Sent back once for it: the agent has either fixed it or said plainly that it fails. Saying it again buys nothing.
			if (this.saidNo.has(cmd)) continue;
			this.saidNo.add(cmd);
			out.push(`The newest run of \`${cmd}\` failed${e.findings ? ` (${e.findings} finding${e.findings === 1 ? "" : "s"}${e.first ? `, such as ${e.first}` : ""})` : ""} and it has not passed since.`);
		}
		this.counts.endedOnNo = out.length;
		return out.slice(0, 3);
	}
}
