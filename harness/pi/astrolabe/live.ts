/**
 * Keeping what the index knows in step with the session, while the agent works.
 *
 * Nothing here blocks a turn. Work is queued and run one job at a time in the background:
 *
 *  overlay   after a turn that changed files: `astrolabe live` indexes the changed files alone
 *            (a few seconds), so the next lookup of a changed or new symbol is current
 *  observe   after the agent ran tests (pytest, or `cargo test`): the same tests are run once
 *            more under the observer, so what the changed code now does (Python: who calls it,
 *            with what, returning what; Rust: which tests reach which functions) is current
 *  full      once two turns pass without an edit: `astrolabe ensure` rebuilds the whole index
 *            (callers, tests and history across files)
 *
 * A newer request for the same kind of job replaces an older one that has not started. Jobs
 * die with the session, and never hold its process open.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";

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

/** The arguments of a `cargo test` command line up to `--`, if it is one. */
export function cargoOf(cmd: string): string[] | null {
	const seg = cmd.split(/&&|;|\|\|/).map((s) => s.trim()).find((s) => /^(?:\S+=\S+\s+)*cargo\s+(?:\+\S+\s+)?test\b/.test(s));
	if (!seg) return null;
	const rest = seg.replace(/\s+(2>&1|[|>]).*$/s, "").replace(/^.*?\bcargo\s+(?:\+\S+\s+)?test\b/, "").split(/\s--(\s|$)/)[0].trim();
	return rest.split(/\s+/).filter((t) => t && !/^(-q|--quiet|--no-fail-fast|--nocapture|--release)$/.test(t)).slice(0, 8);
}

/** How to run under the observer the tests a command line ran: the arguments after `astrolabe observe <root>`. */
export function observeOf(cmd: string): string[] | null {
	const py = pytestOf(cmd);
	if (py) return ["--python", py.python, "--", ...py.tests];
	const cargo = cargoOf(cmd);
	return cargo ? ["--cargo", "--", ...cargo] : null;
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
		process.on("exit", () => this.stop());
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
			this.running.unref(); // a job never keeps the agent's process alive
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

	/** A turn ended. `edited`: files changed in it. `tests`: how to observe the tests the agent ran in it. */
	turn(root: string, edited: boolean, tests: string[] | null) {
		if (edited) {
			this.quietTurns = 0;
			this.push({ kind: "overlay", args: ["live", root] });
		} else if (++this.quietTurns === 2) {
			this.push({ kind: "full", args: ["ensure", root] });
		}
		if (tests) this.push({ kind: "observe", args: ["observe", root, ...tests] });
	}

	/** Ends the running job and everything it started (the indexer, a test run). */
	stop() {
		this.queue = [];
		const pid = this.running?.pid;
		if (!pid) return;
		if (process.platform === "win32") spawnSync("taskkill", ["/T", "/F", "/PID", String(pid)], { stdio: "ignore", windowsHide: true });
		else this.running?.kill();
		this.running = null;
	}
}
