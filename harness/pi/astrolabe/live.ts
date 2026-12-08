/**
 * Keeping what the index knows in step with the session, while the agent works.
 *
 * Nothing here blocks a turn. Work is queued and run one job at a time in the background:
 *
 *  overlay   after a turn that changed files: `astrolabe live` indexes the changed files alone
 *            (a few seconds), so the next lookup of a changed or new symbol is current
 *  observe   after the agent ran tests: the same tests are run once more under the observer, so
 *            what the changed code now does (who calls it, with what, returning what) is current
 *  full      once two turns pass without an edit: `astrolabe ensure` rebuilds the whole index
 *            (callers, tests and history across files)
 *
 * A newer request for the same kind of job replaces an older one that has not started. Jobs
 * die with the session.
 */
import { spawn, type ChildProcess } from "node:child_process";

type Job = { kind: "overlay" | "observe" | "full"; args: string[] };

/** The interpreter and the test arguments of a pytest command line, if it is one. */
export function pytestOf(cmd: string): { python: string; tests: string[] } | null {
	const seg = cmd.split(/&&|;|\|\|/).map((s) => s.trim()).find((s) => /(^|\s|\/|\\|")(pytest|py\.test)(\s|$)|-m\s+pytest\b/.test(s));
	if (!seg) return null;
	const cut = seg.replace(/\s+(2>&1|[|>]).*$/s, "");
	const m = /^(?:\S+=\S+\s+)*(?:"([^"]+)"|(\S+))\s+-m\s+pytest\b(.*)$/.exec(cut) ?? /^(?:\S+=\S+\s+)*()(pytest|py\.test)\b(.*)$/.exec(cut);
	if (!m) return null;
	const python = m[1] || (m[2] && !/^(pytest|py\.test)$/.test(m[2]) ? m[2] : "python");
	const tests = (m[3] ?? "").trim().split(/\s+/).filter((t) => /\.py(::[\w:\[\]-]+)?$|(^|\/)tests?(\/|$)/.test(t) && !t.startsWith("-"));
	return tests.length ? { python, tests: tests.slice(0, 6) } : null;
}

export class Live {
	private queue: Job[] = [];
	private running: ChildProcess | null = null;
	private quietTurns = 0;
	counts = { overlay: 0, observe: 0, full: 0 };

	private exe: string;
	private enabled: boolean;

	constructor(exe: string, enabled: boolean) {
		this.exe = exe;
		this.enabled = enabled;
		process.on("exit", () => this.running?.kill());
	}

	private push(job: Job) {
		if (!this.enabled) return;
		this.queue = [...this.queue.filter((j) => j.kind !== job.kind), job];
		this.next();
	}

	private next() {
		if (this.running || !this.queue.length) return;
		const job = this.queue.shift()!;
		try {
			this.running = spawn(this.exe, job.args, { stdio: "ignore", windowsHide: true });
			this.counts[job.kind] += 1;
			const done = () => {
				this.running = null;
				this.next();
			};
			this.running.on("exit", done);
			this.running.on("error", done);
		} catch {
			this.running = null;
		}
	}

	/** A turn ended. `edited`: files changed in it. `tests`: a pytest command the agent ran in it. */
	turn(root: string, edited: boolean, tests: { python: string; tests: string[] } | null) {
		if (edited) {
			this.quietTurns = 0;
			this.push({ kind: "overlay", args: ["live", root] });
		} else if (++this.quietTurns === 2) {
			this.push({ kind: "full", args: ["ensure", root] });
		}
		if (tests) this.push({ kind: "observe", args: ["observe", root, "--python", tests.python, "--", ...tests.tests] });
	}

	stop() {
		this.queue = [];
		this.running?.kill();
	}
}
