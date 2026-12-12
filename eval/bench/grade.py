"""Grade benchmark sessions (#1185 W1, family 1) and read their cost.

  python eval/bench/grade.py <run dir> [<run dir> ...] > graded.jsonl

The answer key is built from the repository's tracked files (`git ls-files`) by plain text, not
from Astrolabe's index, so it does not rest on the index alone: every line where the symbol's name
stands as a whole word, the definition line left out. A file "uses" the symbol when one of its
occurrences has a call or reference form (`name(`, `.name`, `->name`, `::name`, `&name`); in a
language whose calls need no parentheses (none of a repository's occurrences has a call form) every
occurrence counts. Files are product or test by the same path rule the tasks use.

Per job, from the session's final answer:
  localize (ContextBench) correct when every gold file is cited; line recall and precision of the
          cited `path:start-end` ranges against the gold lines are reported beside it.
  impact  correct when the answer names at least 80% of the files that use the symbol (recall).
  usage   correct when it cites at least two file:line places, in two different files or 10 lines
          apart, whose line (within 3) holds the name.
  count   correct when it states a number within 25% (at least 2) of the product call-site count,
          and, when tests call it, one within 25% of the test call-site count. Call sites are the
          call nodes (calls, method calls, `new`, macro calls, decorators) whose callee's last name
          is the symbol, found by tree-sitter (tree-sitter-language-pack, imported from
          ~/.cache/astrolabe/pylib when not installed); comments, strings, imports and the
          definition are not calls. The callee is matched by name only, so a same-named function
          of another module counts too. Only files a parser here reads are counted; a symbol whose
          own language has none falls back to the use count above. The result says which key.
  chain   correct when it names a function that the index records as calling the symbol and whose
          file the text key confirms uses it. This is a loose check: it shows the chain starts at
          a real caller, not that the rest of the chain is right.
Cost per session: turns (distinct assistant messages), tool calls by tool, cumulative input tokens
(uncached, cache writes and cache reads, per message), output tokens, wall seconds, tool errors.
"""
import json
import os
import re
import sqlite3
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "decide"))
from usagetasks import is_test  # noqa: E402

try:
    import tree_sitter
    from tree_sitter_language_pack import get_language
except ImportError:
    sys.path.insert(0, os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "pylib"))
    import tree_sitter
    from tree_sitter_language_pack import get_language

# Extension -> tree-sitter language, for the call-site count.
TS_LANG = {"py": "python", "rs": "rust", "go": "go", "js": "javascript", "mjs": "javascript", "cjs": "javascript",
           "jsx": "javascript", "ts": "typescript", "mts": "typescript", "cts": "typescript", "tsx": "tsx", "java": "java",
           "kt": "kotlin", "kts": "kotlin", "cs": "csharp", "php": "php", "c": "c", "h": "cpp", "cc": "cpp", "cpp": "cpp",
           "cxx": "cpp", "hpp": "cpp", "hh": "cpp", "hxx": "cpp", "scala": "scala", "rb": "ruby", "swift": "swift", "dart": "dart"}
CALL_NODES = {"call", "call_expression", "method_invocation", "object_creation_expression", "invocation_expression",
              "function_call_expression", "member_call_expression", "scoped_call_expression", "nullsafe_member_call_expression",
              "new_expression", "macro_invocation", "explicit_constructor_invocation", "decorator"}
NOT_CALLEE = {"type_arguments", "type_argument_list", "arguments", "argument_list", "value_arguments", "call_suffix",
              "template_argument_list", "comment"}
NAME_LEAF = {"identifier", "field_identifier", "property_identifier", "simple_identifier", "name", "type_identifier",
             "private_property_identifier"}
_parsers = {}


def callee_name(node):
    """The node that names what a call node calls: the last name of its callee."""
    for f in ("function", "macro", "name", "method", "constructor", "type"):
        c = node.child_by_field_name(f)
        if c is not None:
            break
    else:
        kids = [k for k in node.named_children if k.type not in NOT_CALLEE]
        c = kids[0] if kids else None
    while c is not None:
        if c.type in NAME_LEAF and c.named_child_count == 0:
            return c
        nxt = None
        for f in ("name", "field", "property", "attribute", "function", "member"):
            nxt = c.child_by_field_name(f)
            if nxt is not None:
                break
        if nxt is None:
            kids = [k for k in c.named_children if k.type not in NOT_CALLEE]
            nxt = kids[-1] if kids else None
        c = nxt
    return None


def ts_lang(f):
    base = f.rsplit("/", 1)[-1]
    return TS_LANG.get(base.rsplit(".", 1)[-1].lower()) if "." in base else None


def call_sites(root, files, name, def_file):
    """{file: [line, ...]} of the calls to `name` in the files a parser here reads, or None when the
    definition's own language has none. A Python decorator counts once, as its call or bare. Rust
    macro arguments are token trees: there `name` followed by a `(...)` tree, not after `fn`, is a call."""
    if ts_lang(def_file) is None:
        return None
    out, nb = {}, name.encode()
    for f in files:
        lang = ts_lang(f)
        if lang is None:
            continue
        try:
            src = open(os.path.join(root, f), "rb").read()
        except OSError:
            continue
        if nb not in src:
            continue
        if lang not in _parsers:
            _parsers[lang] = tree_sitter.Parser(get_language(lang))
        stack, lines = [_parsers[lang].parse(src).root_node], []
        while stack:
            n = stack.pop()
            if n.type in CALL_NODES and not (n.type == "decorator" and any(k.type == "call" for k in n.named_children)):
                c = callee_name(n)
                if c is not None and c.text == nb:
                    lines.append(c.start_point[0] + 1)
            if n.type == "token_tree":
                kids = n.children
                for i, c in enumerate(kids):
                    if c.type == "identifier" and c.text == nb and i + 1 < len(kids) and kids[i + 1].type == "token_tree" \
                            and kids[i + 1].text.startswith(b"(") and not (i > 0 and kids[i - 1].text == b"fn"):
                        lines.append(c.start_point[0] + 1)
            stack.extend(n.children)
        if lines:
            out[f] = sorted(lines)
    return out

BASE = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "base")
NOT_CODE = (".md", ".rst", ".txt", ".json", ".yml", ".yaml", ".toml", ".lock", ".csv", ".svg", ".xml", ".html", ".adoc", ".po", ".ini", ".cfg")
_keys = {}


def tracked(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True)
    return [f for f in out.stdout.decode("utf-8", "replace").split("\0") if f and not f.lower().endswith(NOT_CODE)]


def key(t):
    k = (t["project"], t["symbol"], t["file"], t["line"])
    if k in _keys:
        return _keys[k]
    name, root = t["symbol"], t["root"]
    word = re.compile(r"(?<![\w$])" + re.escape(name) + r"(?![\w$])")
    form = re.compile(r"(?:[.&]|->|::)\s*" + re.escape(name) + r"(?![\w$])|(?<![\w$])" + re.escape(name) + r"\s*\(")
    occ, formed = {}, {}
    files = tracked(root)
    for f in files:
        try:
            text = open(os.path.join(root, f), encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if name not in text:
            continue
        for i, line in enumerate(text.split("\n"), 1):
            if f == t["file"] and i == t["line"]:
                continue
            if word.search(line):
                occ.setdefault(f, []).append(i)
                if form.search(line):
                    formed.setdefault(f, []).append(i)
    uses = formed if formed else occ
    prod = {f: v for f, v in uses.items() if not is_test(f)}
    test = {f: v for f, v in uses.items() if is_test(f)}
    db = sqlite3.connect(f"file:{os.path.join(BASE, t['project'] + '.db')}?mode=ro", uri=True)
    # The symbol by file, name and line: node ids change with every full re-index (the base upgrade
    # of 2026-12-11 renumbered them, and every chain answer then graded wrong in both arms).
    row = db.execute("select id from nodes where file_path = ? and name = ? and start_line = ? order by id limit 1", (t["file"], t["symbol"], t["line"])).fetchone()
    node = row[0] if row else t["node"]
    callers = {n for n, f in db.execute("select distinct m.name, m.file_path from edges e join nodes m on m.id = e.source_id where e.target_id = ? and e.type in ('CALLS','USAGE')", (node,)) if f in uses}
    base_count = {}
    for f in files:
        b = f.rsplit("/", 1)[-1]
        base_count[b] = base_count.get(b, 0) + 1
    calls = call_sites(root, files, name, t["file"])
    _keys[k] = {"uses": uses, "occ": occ, "prod": prod, "test": test, "callers": callers, "unique_base": {b for b, n in base_count.items() if n == 1},
                "calls": calls}
    return _keys[k]


def named(answer, f, unique_base):
    if f in answer:
        return True
    base = f.rsplit("/", 1)[-1]
    if base in unique_base and re.search(r"(?<![\w./-])" + re.escape(base) + r"(?![\w])", answer):
        return True
    parts = f.split("/")
    return len(parts) > 1 and "/".join(parts[-2:]) in answer


CITE = re.compile(r"([\w./\\-]+\.[A-Za-z0-9]+)(?:`|\*\*)?\s*(?::|, line |#L| line )\s*(\d+)")


RANGE = re.compile(r"([\w./\\-]+\.[A-Za-z0-9]+)(?:`|\*\*)?\s*:\s*L?(\d+)(?:\s*[-–]\s*L?(\d+))?")


def localize(t, answer):
    """ContextBench family: the cited `path:start-end` ranges against the published gold."""
    gold = {}
    for g in t["gold"]:
        gold.setdefault(g["file"].replace("\\", "/"), set()).update(range(g["start_line"], g["end_line"] + 1))
    got = {}
    for path, a, b in RANGE.findall(answer):
        f = path.replace("\\", "/").lstrip("./")
        f = next((g for g in gold if g == f or g.endswith("/" + f)), f)
        lo, hi = int(a), int(b or a)
        got.setdefault(f, set()).update(range(lo, max(lo, hi) + 1))
    files = sum(1 for f in gold if f in got) / len(gold) if gold else 1.0
    want = sum(len(v) for v in gold.values())
    hit = sum(len(got.get(f, set()) & v) for f, v in gold.items())
    cited = sum(len(v) for v in got.values())
    return files == 1.0, {"file_recall": round(files, 3), "line_recall": round(hit / want, 3) if want else None,
                          "line_precision": round(hit / cited, 3) if cited else 0.0, "gold_files": len(gold)}


def grade(t, answer):
    job = t["job"]
    if job == "localize":
        return localize(t, answer)
    k = key(t)
    if job == "impact":
        want = set(k["uses"])
        got = {f for f in want if named(answer, f, k["unique_base"])}
        r = len(got) / len(want) if want else 1.0
        return r >= 0.8, {"recall": round(r, 3), "files": len(want)}
    if job == "usage":
        good = []
        for path, line in CITE.findall(answer):
            path = path.replace("\\", "/").lstrip("./")
            full = os.path.join(t["root"], path)
            if not os.path.isfile(full):
                cand = [f for f in k["occ"] if f.endswith("/" + path) or f == path]
                if len(cand) != 1:
                    continue
                path, full = cand[0], os.path.join(t["root"], cand[0])
            lines = open(full, encoding="utf-8", errors="replace").read().split("\n")
            n = int(line)
            if any(t["symbol"] in l for l in lines[max(0, n - 4):n + 3]) and not (path == t["file"] and abs(n - t["line"]) <= 3):
                good.append((path, n))
        distinct = []
        for g in good:
            if all(g[0] != d[0] or abs(g[1] - d[1]) > 10 for d in distinct):
                distinct.append(g)
        return len(distinct) >= 2, {"valid_citations": len(distinct)}
    if job == "count":
        nums = [int(x) for x in re.findall(r"(?<![\w.:/-])(\d{1,6})(?![\w.:/-])", answer.replace(",", ""))]
        if k["calls"] is not None:
            kind = "call sites"
            p = sum(len(v) for f, v in k["calls"].items() if not is_test(f))
            q = sum(len(v) for f, v in k["calls"].items() if is_test(f))
        else:
            kind = "uses"
            p, q = sum(map(len, k["prod"].values())), sum(map(len, k["test"].values()))
        near = lambda want: any(abs(x - want) <= max(2, 0.25 * want) for x in nums)
        return near(p) and (q == 0 or near(q)), {"product": p, "test": q, "key": kind}
    if job == "chain":
        hit = [c for c in k["callers"] if re.search(r"(?<![\w$])" + re.escape(c) + r"(?![\w$])", answer) and c != t["symbol"]]
        return bool(hit), {"real_callers_named": len(hit), "callers": len(k["callers"])}
    raise ValueError(job)


def cost(lines):
    msgs, tools, errors, answer = {}, {}, 0, ""
    for e in lines:
        m = e.get("message") if isinstance(e.get("message"), dict) else None
        if e.get("type") == "assistant" and m:
            u = m.get("usage") or {}
            msgs[m.get("id")] = (u.get("input_tokens", 0) + u.get("cache_creation_input_tokens", 0) + u.get("cache_read_input_tokens", 0),
                                 u.get("cache_read_input_tokens", 0), u.get("output_tokens", 0))
            for b in m.get("content") or []:
                if b.get("type") == "tool_use":
                    n = b["name"].replace("mcp__astrolabe__", "astrolabe:")
                    tools[n] = tools.get(n, 0) + 1
        if e.get("type") == "user" and m:
            for b in m.get("content") or []:
                if isinstance(b, dict) and b.get("type") == "tool_result":
                    c = b.get("content")
                    txt = c if isinstance(c, str) else " ".join(x.get("text", "") for x in c or [] if isinstance(x, dict))
                    errors += bool(b.get("is_error")) or txt.startswith("status error")
        if e.get("type") == "result":
            answer = e.get("result") or ""
    astro = sum(v for n, v in tools.items() if n.startswith("astrolabe:"))
    search = astro + tools.get("Grep", 0) + tools.get("Glob", 0)
    return {"turns": len(msgs), "input": sum(v[0] for v in msgs.values()), "cached": sum(v[1] for v in msgs.values()), "output": sum(v[2] for v in msgs.values()),
            "tools": tools, "calls": sum(tools.values()), "errors": errors, "astro_share": round(astro / search, 3) if search else None}, answer


OUTWARD = {"ListAgents", "SendMessage", "SendToProject", "SendToProjectContext", "Workflow", "Skill", "RemoteTrigger",
           "PushNotification", "CronCreate", "Monitor", "PowerShell", "Bash", "Agent", "Task", "WebFetch", "WebSearch"}


def reached_out(lines):
    """Outward tools whose call succeeded; a refused attempt (`No such tool available`) is not one."""
    asked, done = {}, set()
    for e in lines:
        m = e.get("message") if isinstance(e.get("message"), dict) else None
        for b in (m or {}).get("content") or []:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use" and b.get("name") in OUTWARD:
                asked[b["id"]] = b["name"]
            if b.get("type") == "tool_result" and b.get("tool_use_id") in asked and not b.get("is_error"):
                done.add(asked[b["tool_use_id"]])
    return sorted(done)


def main():
    for d in sys.argv[1:]:
        for name in sorted(os.listdir(d)):
            if not name.endswith(".jsonl"):
                continue
            lines = []
            for l in open(os.path.join(d, name), encoding="utf-8"):
                try:
                    lines.append(json.loads(l))
                except ValueError:
                    pass
            meta = next((e for e in lines if e.get("type") == "task"), None)
            if not meta:
                continue
            t = meta["task"]
            c, answer = cost(lines)
            ok, detail = grade(t, answer) if answer else (False, {"no_answer": True})
            # The agent's endpoint failed (pre-flight 5): a void session, run again, never scored.
            # Or it reached outside itself (another session, a shell): not the arm it claims to be.
            outward = reached_out(lines)
            void = answer.startswith("API Error") or (not answer and c["turns"] == 0) or bool(outward)
            if outward:
                c["outward"] = outward
            print(json.dumps({"id": t["id"], "project": t["project"], "split": t["split"], "job": t["job"], "agent": meta["agent"], "arm": meta.get("arm", "pilot"), "tag": meta.get("tag"),
                              "correct": ok, "void": void, "detail": detail, "secs": round(meta["secs"], 1), "timed_out": meta.get("timed_out", False), **c}))


if __name__ == "__main__":
    main()
