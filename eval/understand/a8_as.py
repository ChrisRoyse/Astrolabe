"""#1183 phase 4: does the model use the `as` line? Suite A8's model arm with the line on and off.

Same tasks, model, instructions, tool limit and judge as eval/a8_agent.py: a task is the subject of
a real fix or feature commit after the cut, the answer is the non-test code files it changed, and a
task is solved when a submitted file is one of them. Two arms of the same Astrolabe server and the
same manifest: `on` as built, `off` with ASTROLABE_AS=off (no `as` or `alt` lines in any packet).
Every tool call is logged. A correction is a call that passes `mean` or `corrects`; it is right when
its packet's items name a truth file, and it improved when the call it corrects (same `u:` id) did
not. Usage: python eval/understand/a8_as.py <out.json> <tasks per project> <project>...
"""
import json
import os
import random
import re
import sqlite3
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from a8_agent import MAX_CALLS, MODEL, SUBMIT, SYSTEM, chat  # noqa: E402
from a8_proxy import CUT_BACK, git, is_test, words  # noqa: E402
from common import BIN, HOME, base_db, clopper_pearson, run  # noqa: E402

SEED = 20261209
SKIP = ("status ", "as  ", "alt  ", "kept  ", "next  ")


class Arm:
    """One Astrolabe server session; `off` sets ASTROLABE_AS=off for it."""

    def __init__(self, project, off):
        self.project = project
        env = dict(os.environ, **({"ASTROLABE_AS": "off"} if off else {}))
        self.p = subprocess.Popen([BIN, "serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", env=env)
        self.n = 0
        self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "a8-as", "version": "0"}})
        self.tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["inputSchema"]}}
                      for t in self.rpc("tools/list", {})["tools"]]

    def rpc(self, method, params):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params}) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())["result"]

    def call(self, name, a):
        if name == "record":
            return "this tool is not available in this session"
        a = dict(a)
        a.setdefault("project", self.project)
        return self.rpc("tools/call", {"name": name, "arguments": a})["content"][0]["text"]

    def close(self):
        self.p.stdin.close()
        self.p.wait()


def notes_top(project):
    """Highest notes row id now (0 without a file), so rows a run adds can be told apart."""
    path = os.path.join(HOME, "side", project + ".notes.db")
    if not os.path.exists(path):
        return 0
    con = sqlite3.connect(path)
    top = con.execute("select coalesce(max(id), 0) from notes").fetchone()[0]
    con.close()
    return top


def drop_pins(project, above):
    """Removes the `misread` rows one arm-run kept, so every run starts from the same pins."""
    path = os.path.join(HOME, "side", project + ".notes.db")
    if not os.path.exists(path):
        return 0
    con = sqlite3.connect(path)
    n = con.execute("delete from notes where kind = 'misread' and id > ?", (above,)).rowcount
    con.commit()
    con.close()
    return n


def names_truth(packet, truth):
    body = [l for l in packet.splitlines() if not l.startswith(SKIP)]
    return any(t in l for l in body for t in truth)


def solve(arm, task, truth):
    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": f"Change needed: {task}"}]
    tools = arm.tools + [SUBMIT]
    used = {"tokens": 0, "calls": 0, "turns": 0, "tool_result_chars": 0}
    log = []
    for _ in range(MAX_CALLS + 3):
        try:
            r = chat(messages, tools)
        except Exception as e:  # the endpoint failing is recorded, not hidden
            return [], dict(used, error=str(e)[:200]), log
        used["turns"] += 1
        used["tokens"] += r.get("usage", {}).get("total_tokens", 0)
        m = r["choices"][0]["message"]
        calls = m.get("tool_calls") or []
        messages.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": calls} if calls else {"role": "assistant", "content": m.get("content") or ""})
        if not calls:
            messages.append({"role": "user", "content": "Call `submit` with your answer now."})
            continue
        for c in calls:
            name = c["function"]["name"]
            try:
                a = json.loads(c["function"]["arguments"] or "{}")
            except json.JSONDecodeError:
                a = {}
            a = a if isinstance(a, dict) else {}
            if name == "submit":
                files = a.get("files") or []
                return [str(f).replace("\\", "/").lstrip("./") for f in files if isinstance(f, str)][:3], used, log
            if used["calls"] >= MAX_CALLS:
                text = "No tool calls left. Call `submit` now."
            else:
                used["calls"] += 1
                try:
                    text = str(arm.call(name, a))
                except Exception as e:
                    text = f"tool error: {e}"
                as_line = next((l for l in text.splitlines() if l.startswith("as  ")), None)
                log.append({"tool": name, "args": a, "head": text.split("\n", 1)[0], "as": as_line,
                            "uid": as_line.rsplit(" · ", 1)[-1] if as_line else None,
                            "kept": next((l for l in text.splitlines() if l.startswith("kept  ")), None),
                            "alts": [l for l in text.splitlines() if l.startswith("alt  ")], "names_truth": names_truth(text, truth)})
            used["tool_result_chars"] += len(text)
            messages.append({"role": "tool", "tool_call_id": c.get("id", ""), "content": text})
    return [], dict(used, error="no answer submitted"), log


def corrections(log):
    out = []
    for i, c in enumerate(log):
        if "mean" not in c["args"] and "corrects" not in c["args"]:
            continue
        target = next((p for p in reversed(log[:i]) if p["uid"] and p["uid"] == c["args"].get("corrects")), None)
        out.append({"at": i, "tool": c["tool"], "mean": c["args"].get("mean"), "corrects": c["args"].get("corrects"), "kept": c["kept"] is not None,
                    "right": c["names_truth"], "corrected_named_truth": target["names_truth"] if target else None,
                    "improved": bool(target) and c["names_truth"] and not target["names_truth"]})
    return out


def pool(project, rng, n):
    con = base_db(project)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    code_files = {r[0] for r in con.execute("select distinct file_path from nodes where project=? and label in ('Function','Method')", (project,))}
    con.close()
    hashes = git(root, "log", "-n", str(CUT_BACK + 1), "--no-merges", "--format=%H").split()
    cut = hashes[min(CUT_BACK, len(hashes) - 1)]
    out = []
    for block in git(root, "log", f"{cut}..HEAD", "--no-merges", "--name-only", "--format=%x01%H%x02%s").split("\x01")[1:]:
        lines = [l for l in block.split("\n") if l.strip()]
        h, subject = lines[0].split("\x02", 1)
        truth = [f for f in lines[1:] if f in code_files and not is_test(f)]
        task = re.sub(r"\(#\d+\)|#\d+", "", subject).strip()
        if 1 <= len(truth) <= 5 and len(lines) - 1 <= 12 and len(words(task)) >= 3 and not task.lower().startswith(("revert", "bump", "release", "merge")):
            out.append({"project": project, "commit": h, "task": task, "truth": truth})
    return cut, rng.sample(out, min(n, len(out)))


def summary(rows):
    n, solved, tokens = len(rows), sum(r["solved"] for r in rows), sum(r["tokens"] for r in rows)
    return {"tasks": n, "solved": solved, "solved_rate": round(solved / n, 4) if n else None, "solved_ci95": list(clopper_pearson(solved, n)),
            "tokens_mean": round(tokens / n, 1) if n else None, "tokens_per_solved": round(tokens / solved, 1) if solved else None,
            "tool_calls_mean": round(sum(r["calls"] for r in rows) / n, 2) if n else None, "errors": sum(1 for r in rows if "error" in r)}


def sign_test(on, off):
    """Exact two-sided sign test on the tasks the arms disagree on."""
    b = sum(1 for x, y in zip(on, off) if x["solved"] and not y["solved"])
    c = sum(1 for x, y in zip(on, off) if y["solved"] and not x["solved"])
    n = b + c
    from math import comb
    p = min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2**n) if n else 1.0
    return {"on_only": b, "off_only": c, "p": round(p, 4)}


def bootstrap(on, off, key, rng):
    d = [float(x[key]) - float(y[key]) for x, y in zip(on, off)]
    if not d:
        return None
    means = sorted(sum(d[rng.randrange(len(d))] for _ in d) / len(d) for _ in range(2000))
    return {"mean": round(sum(d) / len(d), 4), "ci95": [round(means[50], 4), round(means[1949], 4)]}


def main(out, n_tasks, projects):
    rng = random.Random(SEED)
    rows = {"on": [], "off": []}
    log_rows, cuts = [], {}
    partial = out + ".partial"
    for project in projects:
        cut, tasks = pool(project, rng, n_tasks)
        cuts[project] = cut
        code, _, e = run("enrich", project, env={"ASTROLABE_HISTORY_UNTIL": cut})
        assert code == 0, e
        for t in tasks:
            for arm_name in ("on", "off"):
                top = notes_top(project)
                arm = Arm(project, arm_name == "off")
                files, used, log = solve(arm, t["task"], t["truth"])
                arm.close()
                used["pins_dropped"] = drop_pins(project, top)
                row = dict(used, solved=any(f in t["truth"] for f in files), first=bool(files) and files[0] in t["truth"])
                rows[arm_name].append(row)
                log_rows.append({**t, "arm": arm_name, "submitted": files, **row, "calls_log": log, "corrections": corrections(log),
                                 "as_lines_seen": sum(1 for c in log if c["as"])})
                json.dump(log_rows, open(partial, "w", encoding="utf-8", newline="\n"), indent=1)
                print(project, arm_name, int(row["solved"]), row["tokens"], row["calls"], len(log_rows[-1]["corrections"]), t["task"][:60], flush=True)
        code, _, _ = run("enrich", project)
        assert code == 0, f"restoring the history of {project} failed"
    on_runs = [r for r in log_rows if r["arm"] == "on"]
    corr = [c for r in on_runs for c in r["corrections"]]
    off_corr = [c for r in log_rows if r["arm"] == "off" for c in r["corrections"]]
    report = {"suite": "#1183 phase 4: A8 with the as line on and off", "model": MODEL, "seed": SEED, "binary": BIN, "projects": projects, "cut_commits": cuts,
              "max_tool_calls": MAX_CALLS, "arms": {k: summary(v) for k, v in rows.items()},
              "on_minus_off": {"solved": bootstrap(rows["on"], rows["off"], "solved", rng), "tokens": bootstrap(rows["on"], rows["off"], "tokens", rng),
                               "sign_test": sign_test(rows["on"], rows["off"])},
              "on_arm": {"tool_calls": sum(len(r["calls_log"]) for r in on_runs), "calls_with_as_line": sum(r["as_lines_seen"] for r in on_runs),
                         "corrections": len(corr), "tasks_with_a_correction": sum(1 for r in on_runs if r["corrections"]),
                         "with_corrects_id": sum(1 for c in corr if c["corrects"]), "kept": sum(1 for c in corr if c["kept"]),
                         "right": sum(1 for c in corr if c["right"]), "improved": sum(1 for c in corr if c["improved"])},
              "off_arm_calls_with_mean_or_corrects": len(off_corr),
              "caveat": "locating, not editing; one model, temperature 0, one run per task; the manifest is the same in both arms (it describes the lines the off arm does not show)",
              "runs": log_rows}
    json.dump(report, open(out, "w", encoding="utf-8", newline="\n"), indent=1)
    print(json.dumps({k: report[k] for k in ("arms", "on_minus_off", "on_arm", "off_arm_calls_with_mean_or_corrects")}, indent=1))


def report(run_file):
    """The verdicts of FORECASTS-a8.md, from the stored run file (no typed numbers)."""
    d = json.load(open(run_file, encoding="utf-8"))
    on = [r for r in d["runs"] if r["arm"] == "on"]
    off = [r for r in d["runs"] if r["arm"] == "off"]
    on_calls = [c for r in on for c in r["calls_log"]]
    corr = [c for r in on for c in r["corrections"]]
    off_args = [c for r in off for c in r["calls_log"] if "mean" in c["args"] or "corrects" in c["args"]]
    t_corr = sum(1 for r in on if r["corrections"])
    lo1, hi1 = clopper_pearson(t_corr, len(on))
    right = sum(1 for c in corr if c["right"])
    lo2, hi2 = clopper_pearson(right, len(corr))
    a, o, st = d["arms"]["on"], d["arms"]["off"], d["on_minus_off"]["sign_test"]
    tk = d["on_minus_off"]["tokens"]
    k7 = sum(1 for c in on_calls if c["as"])
    lo7, hi7 = clopper_pearson(k7, len(on_calls))
    rows = [
        (1, f"tasks with a correction: {t_corr}/{len(on)}, 95% [{lo1:.3f}, {hi1:.3f}]", "met" if lo1 >= 0.1 else "missed" if hi1 < 0.1 else "underpowered"),
        (2, f"right corrections: {right}/{len(corr)}" + (f", 95% [{lo2:.3f}, {hi2:.3f}]" if corr else ""), "underpowered" if len(corr) < 10 else "met" if lo2 >= 0.5 else "missed" if hi2 < 0.5 else "underpowered"),
        (3, f"solved: on {a['solved']}, off {o['solved']} of {a['tasks']}", "met" if a["solved"] >= o["solved"] else "missed"),
        (4, f"sign test: on only {st['on_only']}, off only {st['off_only']}, p {st['p']}", "met" if st["p"] < 0.05 else "missed"),
        (5, f"tokens per solved: on {a['tokens_per_solved']}, off {o['tokens_per_solved']}; paired tokens per task on - off {tk['mean']}, 95% {tk['ci95']}",
         "underpowered" if tk["ci95"][0] <= 0 <= tk["ci95"][1] else "met" if a["tokens_per_solved"] <= o["tokens_per_solved"] else "missed"),
        (6, f"off-arm calls passing mean or corrects: {len(off_args)} (" + "; ".join(c["head"].split(" · ")[0] + " " + c["head"].split(" · ")[-1] for c in off_args) + ")", "met" if off_args else "missed"),
        (7, f"on-arm calls with an `as` line: {k7}/{len(on_calls)}, 95% [{lo7:.3f}, {hi7:.3f}]", "met" if lo7 >= 0.2 else "missed" if hi7 < 0.2 else "underpowered"),
    ]
    print("| # | Measured | Verdict |\n|---|---|---|")
    for n, m, v in rows:
        print(f"| {n} | {m} | {v} |")


if __name__ == "__main__":
    if sys.argv[1] == "report":
        report(sys.argv[2])
    else:
        main(sys.argv[1], int(sys.argv[2]), sys.argv[3:])
