"""Mines real coding tasks from a repository's own history, for suite A8's solving arm.

A task is a commit that changed source and tests together. It is kept only if, with the
commit's tests applied to the parent commit, those tests fail, and with the commit's source
changes applied as well, they pass. So each task has a check that the repository's own
authors wrote, and a state in which it fails.
Usage: python eval/solve_tasks.py <repository> <python-with-deps> <out.json> [commits] [most_tasks]
"""
import json
import os
import shutil
import subprocess
import sys
import time

SCRATCH = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "solve", "work")


def git(root, *args, check=False):
    r = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError(r.stderr[:300])
    return r.stdout


def is_test(path):
    name = path.rsplit("/", 1)[-1]
    return path.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py") and "/" in path


def run_tests(python, tree, tests):
    env = dict(os.environ, PYTHONPATH=os.path.join(tree, "src") if os.path.isdir(os.path.join(tree, "src")) else tree, PYTHONDONTWRITEBYTECODE="1")
    try:
        r = subprocess.run([python, "-m", "pytest", "-q", "-x", "--no-header", "-p", "no:cacheprovider", *tests], cwd=tree, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env=env, timeout=300)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    return r.returncode, (r.stdout + r.stderr)[-1500:]


def worktree(root, commit, name):
    path = os.path.join(SCRATCH, name)
    # A process the last run left behind (an index or a test run) can hold a file for a moment.
    for _ in range(20):
        if not os.path.isdir(path):
            break
        git(root, "worktree", "remove", "--force", path)
        shutil.rmtree(path, ignore_errors=True)
        if os.path.isdir(path):
            time.sleep(3)
    git(root, "worktree", "prune")
    os.makedirs(SCRATCH, exist_ok=True)
    git(root, "worktree", "add", "--detach", path, commit, check=True)
    return path


def drop(root, path):
    git(root, "worktree", "remove", "--force", path)
    shutil.rmtree(path, ignore_errors=True)


def main(root, python, out, limit, most=10**9):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    log = git(root, "log", "--no-merges", "-n", str(limit), "--name-status", "--format=%x01%H%x02%s%x02%b%x03")
    tasks, seen = [], 0
    for block in log.split("\x01")[1:]:
        head, _, rest = block.partition("\x03")
        h, subject, body = (head.split("\x02") + ["", ""])[:3]
        changes = [l.split("\t") for l in rest.split("\n") if "\t" in l]
        if any(c[0][0] not in "MA" for c in changes):
            continue
        files = [c[-1] for c in changes]
        tests = [f for f in files if is_test(f) and not f.endswith("conftest.py")]
        source = [f for f in files if f.endswith(".py") and not is_test(f) and not f.startswith(("docs/", "examples/"))]
        if not tests or not source or len(files) > 8 or len(source) > 3:
            continue
        seen += 1
        tree = worktree(root, h + "~1", "mine")
        try:
            test_side = [f for f in files if is_test(f)]
            git(tree, "checkout", h, "--", *test_side, check=True)
            before, tail = run_tests(python, tree, tests)
            git(tree, "checkout", h, "--", *source, check=True)
            after, _ = run_tests(python, tree, tests)
        except RuntimeError as e:
            before, after, tail = None, None, str(e)
        finally:
            drop(root, tree)
        kept = before not in (0, None) and after == 0
        print(h[:8], "kept" if kept else f"dropped (before {before}, after {after})", subject[:70], flush=True)
        if kept:
            tasks.append({"commit": h, "subject": subject.strip(), "body": body.strip()[:800], "tests": tests, "test_side": test_side, "source": source, "failure_tail": tail[-600:]})
            json.dump({"repository": root, "commits_read": limit, "candidates": seen, "tasks": tasks}, open(out, "w"), indent=1)
            if len(tasks) >= most:
                break
    json.dump({"repository": root, "commits_read": limit, "candidates": seen, "tasks": tasks}, open(out, "w"), indent=1)
    print("tasks", len(tasks), "of", seen, "candidates")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 600, int(sys.argv[5]) if len(sys.argv) > 5 else 10**9)
