"""The agent's loop, read from transcripts: claim, act, echo, correction.

An agent says what it expects (claim), runs a tool (act), and the system answers (echo): a test
result, a compiler error, an exit code. What the agent does straight after an echo that says
"no" is its correction, and it shows what the agent was missing. For every failing echo in the
saved transcripts this records the first thing the agent did next:
  fix_source        changed source code
  change_the_judge  changed a test file, or re-ran the check with tests deselected or skipped
  rerun_same        ran the same command again unchanged
  other_check       ran a different check or test selection (a substitute for the one that said no)
  run_a_probe       ran a short script to see what the code does
  read / search     opened a file / searched (the file or name is what it lacked)
  ask_index         called an astrolabe tool
  stopped           ended the run
Also counted: echoes that said "no" straight after the agent wrote that it expected success, and
runs that ended while the newest run of a test command was still failing.
Usage: python eval/loop_mine.py <transcripts root> [out.json]
"""
import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict

from transcript import load, text_of

NO = re.compile(r"Traceback \(most recent call last\)|\bFAILED\b|\b\d+ failed\b|\b\d+ errors?\b|AssertionError|error\[E\d+\]|^E {3}|panicked at|--- FAIL|SyntaxError|ModuleNotFoundError|command not found|No such file", re.M)
TESTISH = re.compile(r"pytest|py\.test|unittest|cargo (test|nextest)|go test|npm (run )?test|jest|vitest|tox")
IS_TEST = re.compile(r"(^|[\\/])(tests?[\\/]|test_[^\\/]*$|conftest\.py$)|_test\.\w+$")
DESELECT = re.compile(r"(\s-k\s|--deselect|--ignore|-m\s+['\"]?not|xfail|skip)")
EXPECTS = re.compile(r"\b(should (now )?(pass|work|succeed|be fixed)|now (passes|works)|this (fixes|should fix)|that should do it|fixed)\b", re.I)
KIND = [("ImportError/setup", r"ModuleNotFoundError|ImportError|command not found|No such file"), ("syntax", r"SyntaxError|IndentationError"),
        ("assertion in a test", r"AssertionError|^E {3}assert|\b\d+ failed\b|\bFAILED\b"), ("exception", r"Traceback \(most recent call last\)"), ("compiler", r"error\[E\d+\]"), ("other", r".")]


def calls_of(m):
    return [(c.get("name"), c.get("arguments") or {}) for c in m.get("content") or [] if isinstance(c, dict) and c.get("type") == "toolCall"]


def correction(name, args, failed_cmd):
    if name in ("edit", "write"):
        path = str(args.get("path") or args.get("file_path") or "")
        return "change_the_judge" if IS_TEST.search(path) else "fix_source"
    if name in ("bash", "powershell"):
        cmd = str(args.get("command", ""))
        if cmd.strip() == failed_cmd.strip():
            return "rerun_same"
        if TESTISH.search(cmd):
            return "change_the_judge" if DESELECT.search(cmd) and not DESELECT.search(failed_cmd) else "other_check"
        if re.search(r"python[\w.\"]*\s+-c|<<|\.py\b", cmd) and not re.search(r"\b(grep|rg|cat|sed|head|tail|ls|find|git)\b", cmd.split("&&")[-1]):
            return "run_a_probe"
        return "search" if re.search(r"\b(grep|rg|find)\b", cmd) else "read" if re.search(r"\b(cat|sed|head|tail)\b", cmd) else "other_shell"
    if name == "read":
        return "read"
    if name in ("grep", "find", "ls"):
        return "search"
    return "ask_index" if "astrolabe" in str(name) or name in ("locate", "explain", "trace", "impact", "context", "diagnose") else f"tool:{name}"


def main(root, out=None):
    by_kind = defaultdict(Counter)
    total = Counter()
    surprised = ended_failing = runs = echoes = 0
    examples = defaultdict(list)
    for f in sorted(glob.glob(os.path.join(root, "*", "*.jsonl"))):
        if "injections" in f:
            continue
        msgs = load(f)
        runs += 1
        pending = {}
        last_claim = ""
        last_test_failed = False
        for i, m in enumerate(msgs):
            role = m.get("role")
            if role == "assistant":
                last_claim = text_of(m.get("content"))
                for c in m.get("content") or []:
                    if isinstance(c, dict) and c.get("type") == "toolCall":
                        pending[c.get("id")] = (c.get("name"), c.get("arguments") or {})
            elif role == "toolResult":
                name, args = pending.get(m.get("toolCallId"), (m.get("toolName"), {}))
                if name not in ("bash", "powershell"):
                    continue
                cmd, res = str(args.get("command", "")), text_of(m.get("content"))
                failed = bool(m.get("isError")) or bool(NO.search(res))
                if TESTISH.search(cmd):
                    last_test_failed = failed
                if not failed:
                    continue
                echoes += 1
                surprised += bool(EXPECTS.search(last_claim))
                kind = next(k for k, p in KIND if re.search(p, res, re.M))
                nxt = next((x for x in msgs[i + 1:] if x.get("role") == "assistant"), None)
                first = calls_of(nxt)[:1] if nxt else []
                what = correction(first[0][0], first[0][1], cmd) if first else "stopped"
                by_kind[kind][what] += 1
                total[what] += 1
                if len(examples[what]) < 3:
                    examples[what].append({"run": os.path.basename(f), "failed": cmd[-140:], "echo": (NO.search(res).group(0) if NO.search(res) else "error")[:60], "then": (str(first[0][1])[:160] if first else "")})
        ended_failing += last_test_failed
    report = {"suite": "what the agent does after the system says no", "runs": runs, "failing_echoes": echoes,
              "corrections": {k: {"n": v, "share": round(v / max(echoes, 1), 3)} for k, v in total.most_common()},
              "by_kind_of_failure": {k: dict(v.most_common()) for k, v in by_kind.items()},
              "failed_right_after_the_agent_expected_success": surprised, "runs_ended_with_newest_test_run_failing": ended_failing, "examples": examples,
              "note": "the first tool call after the failing echo decides the class; patterns are simple and the examples should be read"}
    if out:
        json.dump(report, open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: report[k] for k in ("runs", "failing_echoes", "corrections", "failed_right_after_the_agent_expected_success", "runs_ended_with_newest_test_run_failing")}, indent=1))
    for k, v in report["by_kind_of_failure"].items():
        print(k, v)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main(*sys.argv[1:3])
