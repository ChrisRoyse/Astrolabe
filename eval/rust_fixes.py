"""What fixes change in Rust code, counted across the corpus.

For every commit in the corpus whose subject says it fixes something and that changes few Rust
lines, each replaced line is compared with the line that replaced it, token by token. The part
that changed is written as a shape: project names become `_` (the same name keeps the same
letter on both sides), strings become "..", numbers other than 0, 1, 2 become N; keywords,
method names (after a dot), macros and well-known std names stay as written. A shape is one
kind of repair, for example `.unwrap()` => `?`. Shapes are counted by commit and by repository;
a shape seen in several unrelated repositories is something Rust programmers repeatedly got
wrong and repaired the same way.

Also counted: lines that fixes only add (a guard, a check), by their shape.
This is counting, not judgement: a shape says "this was changed in N fix commits in K
repositories", never "this is a bug".
Usage: python eval/rust_fixes.py <corpus root> <out.json> [min repositories]
"""
import difflib
import json
import os
import re
import subprocess
import sys
from collections import defaultdict

FIX = re.compile(r"\b(fix(e[sd])?|bug|panic(s|ked)?|crash(es|ed)?|overflow|underflow|regression|deadlock|leak|unsound(ness)?|race|off[- ]by[- ]one|incorrect|wrong)\b", re.I)
NOT_CODE = re.compile(r"\b(typo|docs?|comment|readme|changelog|fmt|rustfmt|format(ting)?|clippy|lint|ci|workflow|bump|release|deps?|dependabot|spelling|grammar)\b", re.I)
SKIP_PATH = re.compile(r"(^|/)(tests?|benches|examples|fuzz|testdata|fixtures)/|_tests?\.rs$|(^|/)tests?\.rs$")
TOKEN = re.compile(r"""r?#*"(?:[^"\\]|\\.)*"#*|b?'(?:[^'\\]|\\.)'|'[A-Za-z_]\w*|\d[\w.]*|[A-Za-z_]\w*!?|::|->|=>|==|!=|<=|>=|&&|\|\||\.\.=|\.\.|<<|>>|[-+*/%^&|]=|\S""")
KEYWORDS = set("as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type unsafe use where while".split())
STD = set("""Option Some None Result Ok Err Vec String str Box Rc Arc Mutex RwLock RefCell Cell Cow HashMap HashSet BTreeMap BTreeSet VecDeque Path PathBuf OsStr OsString Duration Instant
u8 u16 u32 u64 u128 usize i8 i16 i32 i64 i128 isize f32 f64 bool char Default Clone Copy Send Sync Sized Drop Debug Display Iterator IntoIterator From Into TryFrom TryInto AsRef AsMut
Pin Future Ordering Error PhantomData NonNull MaybeUninit ManuallyDrop Weak Wrapping Range std core alloc mem ptr slice iter fmt io fs env thread sync time cmp ops""".split())
MAX_CHANGED = 40
MAX_LINE = 200


def tokens(line):
    line = line.split("//")[0] if '"' not in line.split("//")[0] or line.split("//")[0].count('"') % 2 == 0 else line
    return TOKEN.findall(line.strip())


def shape(before, after):
    """The changed part of two token lists, abstracted. None when nothing comparable changed."""
    sm = difflib.SequenceMatcher(a=before, b=after, autojunk=False)
    ops = [o for o in sm.get_opcodes() if o[0] != "equal"]
    if not ops or len(ops) > 2:
        return None
    lo_a, hi_a, lo_b, hi_b = ops[0][1], ops[-1][2], ops[0][3], ops[-1][4]
    # An insertion or a deletion needs a neighbour to say where it happened.
    if lo_a == hi_a or lo_b == hi_b:
        if lo_a > 0:
            lo_a, lo_b = lo_a - 1, lo_b - 1
        elif hi_a < len(before):
            hi_a, hi_b = hi_a + 1, hi_b + 1
    a, b = before[lo_a:hi_a], after[lo_b:hi_b]
    if len(a) > 12 or len(b) > 12 or (not a and not b):
        return None
    names = {}

    def abstract(toks, full, start):
        out = []
        for i, t in enumerate(toks):
            prev = full[start + i - 1] if start + i > 0 else ""
            if t[0] in "\"r" and '"' in t:
                out.append('".."')
            elif t[0] == "'" and len(t) > 2 and not t.endswith("'"):
                out.append("'_")
            elif t[0].isdigit():
                out.append(t if t in ("0", "1", "2") else "N")
            elif t[0].isalpha() or t[0] == "_":
                if t in KEYWORDS or t in STD or t.endswith("!") or prev == ".":
                    out.append(t)
                else:
                    out.append(names.setdefault(t, "_" + "abcdefgh"[min(len(names), 7)]))
            else:
                out.append(t)
        return " ".join(out)

    left, right = abstract(a, before, lo_a), abstract(b, after, lo_b)
    if left == right:
        return None  # only a project name changed
    return f"{left}  =>  {right}"


def added_shape(toks):
    names = {}
    out = []
    for i, t in enumerate(toks[:16]):
        prev = toks[i - 1] if i else ""
        if '"' in t and t[0] in "\"rb":
            out.append('".."')
        elif t[0].isdigit():
            out.append(t if t in ("0", "1", "2") else "N")
        elif t[0].isalpha() or t[0] == "_":
            out.append(t if t in KEYWORDS or t in STD or t.endswith("!") or prev == "." else names.setdefault(t, "_" + "abcdefgh"[min(len(names), 7)]))
        else:
            out.append(t)
    return " ".join(out)


def commits(repo):
    """Yields (hash, subject, [(path, removed lines, added lines) per hunk]) for fix commits."""
    p = subprocess.Popen(["git", "-C", repo, "log", "--no-merges", "--unified=0", "--no-color", "--format=\x01%H\t%s", "-p", "--", "*.rs"], stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    head, hunks, path, rem, add = None, [], "", [], []

    def flush():
        nonlocal rem, add
        if rem or add:
            hunks.append((path, rem, add))
        rem, add = [], []

    for line in p.stdout:
        line = line.rstrip("\n")
        if line.startswith("\x01"):
            flush()
            if head:
                yield (*head, hunks)
            h, _, s = line[1:].partition("\t")
            head, hunks = (h, s), []
        elif line.startswith("+++ "):
            flush()
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("@@"):
            flush()
        elif line.startswith("-") and not line.startswith("---"):
            rem.append(line[1:])
        elif line.startswith("+") and not line.startswith("+++"):
            add.append(line[1:])
    flush()
    if head:
        yield (*head, hunks)


def main(root, out, min_repos=4):
    corpus = json.load(open(os.path.join(root, "corpus.json")))["repositories"]
    pairs = defaultdict(lambda: {"repos": set(), "commits": 0, "examples": []})
    adds = defaultdict(lambda: {"repos": set(), "commits": 0, "examples": []})
    stats = {"repositories": 0, "commits_read": 0, "fix_commits": 0, "fix_commits_small": 0, "replaced_lines": 0, "added_only_lines": 0}
    for r in corpus:
        repo = os.path.join(root, "repos", r["dir"])
        stats["repositories"] += 1
        for h, subject, hunks in commits(repo):
            stats["commits_read"] += 1
            if not FIX.search(subject) or NOT_CODE.search(subject):
                continue
            stats["fix_commits"] += 1
            hunks = [x for x in hunks if x[0] and not SKIP_PATH.search(x[0])]
            if not hunks or sum(len(a) + len(b) for _, a, b in hunks) > MAX_CHANGED:
                continue
            stats["fix_commits_small"] += 1
            seen = set()
            for path, rem, add in hunks:
                if rem and len(rem) == len(add) and len(rem) <= 3:
                    for x, y in zip(rem, add):
                        if len(x) > MAX_LINE or len(y) > MAX_LINE:
                            continue
                        s = shape(tokens(x), tokens(y))
                        stats["replaced_lines"] += 1
                        if s and s not in seen:
                            seen.add(s)
                            e = pairs[s]
                            e["repos"].add(r["fullName"])
                            e["commits"] += 1
                            if len(e["examples"]) < 4 and not any(z["repo"] == r["fullName"] for z in e["examples"]):
                                e["examples"].append({"repo": r["fullName"], "commit": h[:10], "subject": subject[:90], "file": path, "before": x.strip()[:160], "after": y.strip()[:160]})
                elif add and not rem and len(add) <= 3:
                    for y in add:
                        t = tokens(y)
                        if len(t) < 3 or len(y) > MAX_LINE or y.strip().startswith(("//", "#[", "use ")):
                            continue
                        s = added_shape(t)
                        stats["added_only_lines"] += 1
                        if s not in seen:
                            seen.add(s)
                            e = adds[s]
                            e["repos"].add(r["fullName"])
                            e["commits"] += 1
                            if len(e["examples"]) < 3 and not any(z["repo"] == r["fullName"] for z in e["examples"]):
                                e["examples"].append({"repo": r["fullName"], "commit": h[:10], "subject": subject[:90], "file": path, "added": y.strip()[:160]})
        print(r["fullName"], stats["fix_commits_small"], len(pairs), flush=True)

    def table(d):
        rows = [{"shape": k, "repositories": len(v["repos"]), "commits": v["commits"], "examples": v["examples"]} for k, v in d.items() if len(v["repos"]) >= int(min_repos)]
        return sorted(rows, key=lambda x: (-x["repositories"], -x["commits"]))

    report = {"suite": "what fixes change in Rust, across the corpus", "stats": stats, "min_repositories": int(min_repos), "distinct_shapes": len(pairs),
              "replacements": table(pairs), "additions": table(adds),
              "note": "a shape is a count of repairs with the same form, not a rule; read the examples before using one"}
    json.dump(report, open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps(stats), "kept", len(report["replacements"]), "replacements,", len(report["additions"]), "additions")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main(*sys.argv[1:4])
