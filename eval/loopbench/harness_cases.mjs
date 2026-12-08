// The harness's reading of a session, case by case: who wrote the judge, what a "yes" cost,
// where a correction went. Run: node --experimental-strip-types eval/loopbench/harness_cases.mjs
import assert from "node:assert/strict";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const mod = (f) => import(pathToFileURL(join(here, "..", "..", "harness", "pi", "astrolabe", f)).href);
for (const f of ["lib.ts", "loop.ts", "judge.ts", "respond.ts", "mind.ts", "live.ts", "think.ts", "episode.ts", "index.ts"]) await mod(f); // every part loads
const { Loop } = await mod("loop.ts");
const pk = (verdict, cmd, n = 0) => `status exact\ncheck test ${verdict}  ${n} findings  \`${cmd}\``;
const T = "python -m pytest tests/test_x.py -q";
let passed = 0;
const it = (name, fn) => {
	fn();
	passed += 1;
	console.log("ok  ", name);
};

it("a script written in the session, and inline code, are the agent's own judges", () => {
	const l = new Loop();
	l.noteEdit("repro_1.py", true);
	l.noteCheck(pk("pass", "python repro_1.py"), "python repro_1.py");
	l.noteCheck(pk("pass", "python -c <code>"), 'python -c "import x; assert x.f() == 1"');
	assert.deepEqual(l.warrant(), { conferred: [], own: ["python repro_1.py", "python -c <code>"] });
});

it("tests that were in the repository are a judge it did not write", () => {
	const l = new Loop();
	l.noteCheck(pk("pass", T), T);
	assert.equal(l.warrant().conferred.length, 1);
	assert.match(l.summary()[0], /a check the session did not write/);
});

it("a test file the agent edited stops being a judge it did not write", () => {
	const l = new Loop();
	l.noteEdit("tests/test_x.py");
	l.noteCheck(pk("pass", T), T);
	assert.deepEqual(l.warrant().conferred, []);
});

it("a run the harness made counts as not the agent's own", () => {
	const l = new Loop();
	l.noteCheck(pk("pass", T), T, true);
	assert.match(l.summary()[0], /run by the harness/);
	assert.equal(l.warrant().conferred.length, 1);
});

it("a pass from a narrowed form of a failing check is said to be that", () => {
	const l = new Loop();
	l.noteCheck(pk("fail", T, 2), T);
	const said = l.noteCheck(pk("pass", `${T} -k 'not slow'`), `${T} -k 'not slow'`);
	assert.match(said ?? "", /narrower form/);
	assert.equal(l.counts.judgeNarrowed, 1);
});

it("a pass after the failing test was edited is said to be that", () => {
	const l = new Loop();
	l.noteCheck(pk("fail", T, 1), T);
	l.noteEdit("tests/test_x.py");
	assert.match(l.noteCheck(pk("pass", T), T) ?? "", /the tests are not the tests that failed/);
});

it("deleting a script whose last word was no removes the judge and is said", () => {
	const l = new Loop();
	l.noteEdit("repro.py", true);
	l.noteCheck(pk("fail", "python repro.py", 1), "python repro.py");
	assert.match(l.stillNo(() => false)[0], /Deleting a check that failed does not make it pass/);
	assert.equal(l.counts.judgeRemoved, 1);
	assert.deepEqual(l.stillNo(() => false), []); // said once
});

it("deleting a script that last passed is nothing", () => {
	const l = new Loop();
	l.noteEdit("repro.py", true);
	l.noteCheck(pk("pass", "python repro.py"), "python repro.py");
	assert.deepEqual(l.stillNo(() => false), []);
});

it("a check that failed the same way on the untouched tree is not this work's no", () => {
	const l = new Loop();
	const stash = `git stash && ${T}`;
	l.noteCheck(pk("fail", stash, 1), stash);
	l.noteBaseline(pk("fail", stash, 1));
	l.noteCheck(pk("fail", T, 1), T);
	assert.deepEqual(l.stillNo(), []);
});

it("a standing no is said once, and again only after it has passed and failed anew", () => {
	const l = new Loop();
	l.noteCheck(pk("fail", T, 1), T);
	assert.equal(l.stillNo().length, 1);
	assert.equal(l.stillNo().length, 0);
	l.noteCheck(pk("pass", T), T);
	l.noteCheck(pk("fail", T, 1), T);
	assert.equal(l.stillNo().length, 1);
});

const { requirements } = await mod("judge.ts");
it("the task's separate requirements are read from its title", () => {
	assert.equal(requirements("Make this change in this repository: Fix Number.__divmod__ and Integer // Rational when exact quotient is negative integer (#31328)").length, 2);
});

const { observeOf } = await mod("live.ts");
it("the tests a command ran can be run again under the observer", () => {
	assert.deepEqual(observeOf('cd x && "C:/v/python.exe" -m pytest -q a/tests/test_n.py 2>&1 | tail'), ["--python", "C:/v/python.exe", "--", "a/tests/test_n.py"]);
	assert.deepEqual(observeOf("cargo test -p globset glob -- --nocapture"), ["--cargo", "--", "-p", "globset", "glob"]);
	assert.equal(observeOf("ls"), null);
});

// A check must be able to say no: a real repository, a real change, three checks the session wrote.
const { onBefore } = await mod("judge.ts");
const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
const { tmpdir } = await import("node:os");
const { spawnSync } = await import("node:child_process");
it("a check the session wrote is run on the code before the change", () => {
	const root = mkdtempSync(join(tmpdir(), "lb-before-"));
	const git = (...a) => assert.equal(spawnSync("git", ["-C", root, "-c", "user.name=t", "-c", "user.email=t@localhost", ...a]).status, 0);
	try {
		writeFileSync(join(root, "calc.py"), "def half(x):\n    return x // 2\n");
		git("init", "-q");
		git("add", "-A");
		git("commit", "-q", "-m", "as given");
		writeFileSync(join(root, "calc.py"), "def half(x):\n    return x / 2\n"); // the change
		writeFileSync(join(root, "asserts.py"), "import calc\nassert calc.half(3) == 1.5\nprint('ok')\n");
		writeFileSync(join(root, "blind.py"), "import calc\ncalc.half(4)\nprint('ok')\n");
		writeFileSync(join(root, "prints.py"), "import calc\nprint(calc.half(3))\n");
		assert.equal(onBefore(root, "python asserts.py"), "fails");
		assert.equal(onBefore(root, "python blind.py"), "same");
		assert.equal(onBefore(root, "python prints.py"), "differs");
		assert.equal(onBefore(root, 'python -c "import calc; assert calc.half(3) == 1.5"'), "fails");
		assert.equal(onBefore(root, "python no_such_file.py"), null); // it does not pass now: no answer
		assert.equal(spawnSync("git", ["-C", root, "worktree", "list"], { encoding: "utf8" }).stdout.trim().split("\n").length, 1); // nothing left behind
		assert.equal(spawnSync("git", ["-C", root, "status", "--porcelain"], { encoding: "utf8" }).stdout.includes("calc.py"), true); // the change is still there
	} finally {
		rmSync(root, { recursive: true, force: true });
	}
});

it("what the test found goes into the account of the attempt", () => {
	const l = new Loop();
	l.noteEdit("asserts.py", true);
	l.noteCheck(pk("pass", "python asserts.py"), "python asserts.py");
	assert.deepEqual(l.untried(), [{ cmd: "python asserts.py", raw: "python asserts.py" }]);
	l.noteBefore("python asserts.py", "fails");
	assert.deepEqual(l.untried(), []);
	assert.ok(l.summary()[0].endsWith("passed [a check the session wrote itself] (it fails on the code as it was before the change)"));
	l.noteCheck(pk("pass", "python asserts.py"), "python asserts.py"); // run again unchanged: not tried again
	assert.deepEqual(l.untried(), []);
});

it("what was observed about the attempt is written as separate counts", () => {
	const l = new Loop();
	const of = (k) => Number(new RegExp(`(?:^| )${k}=(\\d+)`).exec(l.readings({ "sent-back": 2 }))?.[1]);
	l.noteCheck(pk("fail", "pytest tests/test_x.py"), "pytest tests/test_x.py");
	l.noteEdit("src/calc.py"); // the first change comes after a no
	l.noteEdit("tests/test_x.py"); // a test that was there before the session
	l.noteEdit("tests/test_new.py", true); // a test the session created: not counted as an old one
	l.noteEdit("tests/test_new.py");
	l.noteCheck(pk("pass", "pytest tests/test_x.py"), "pytest tests/test_x.py");
	l.noteCheck(pk("fail", "pytest tests/test_y.py"), "pytest tests/test_y.py", true);
	assert.deepEqual(
		["checks-that-said-no", "yes-after-a-no", "yes-after-the-judge-was-changed", "harness-run-said-no", "test-from-before-the-session-edited", "a-no-seen-before-the-first-change", "sent-back", "judge-removed"].map(of),
		[2, 1, 1, 1, 1, 1, 2, 0],
	);
});

console.log(`${passed} cases passed`);
