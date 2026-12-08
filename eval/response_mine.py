"""How the agent responds to what is injected, read from transcripts.

Every `[astrolabe]` message (a message of its own, or text added to a tool result) is followed
through the agent's next two turns and put in one class:
  acted      a tool call in those turns names a file, test or symbol the injection gave and the
             agent had not named in its two turns before
  took_up    no such call, but its reasoning names something the injection gave (new to it), or
             speaks of the injection
  resisted   its reasoning sets the injection aside in words, or the injection asked for
             something before finishing and the agent finished without a tool call
  ignored    none of the above
Counted by kind of injection (the first words say which). The agent's own words about the
injections are kept as examples: they are the evidence of how it takes them.
Usage: python eval/response_mine.py <transcripts folder>... [--out file.json]
"""
import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict

from transcript import load, text_of

NAMES = re.compile(r"[\w./-]+/[\w.-]+\.\w{1,5}|\b[A-Z][A-Za-z0-9]+\.[A-Za-z_]\w+|\btest_\w+|\b[a-z]+_[a-z_0-9]{3,}\b|\b[A-Z][a-z0-9]+[A-Z]\w+")
ABOUT = re.compile(r"astrolabe|the index (says|shows|told|notes)|as (noted|suggested|instructed)|the (reminder|hint|note|instruction)s?\b|i was (asked|told)|before (i|you) finish", re.I)
ASIDE = re.compile(r"(astrolabe|reminder|hint|note|instruction|index|message|suggest\w*)[^\n]{0,140}?\b(not relevant|irrelevant|unrelated|ignore|don't need|do not need|doesn't apply|not applicable|not necessary|unnecessary|wrong|incorrect|mistaken|skip|already (did|done|ran|verified|covered))", re.I)
KIND = [("thought", r"on what you are working out"), ("brief", r"From the index\b|Where the code"), ("verify", r"Before you finish"), ("judge", r"passes now\. Between|No command has said no|You changed source before"), ("recalled", r"record of checks"),
        ("new findings", r"not reported by the run"), ("failure", r"stack frames are inside|recorded as failing here before"), ("edit", r"changed\. Recorded before this edit"),
        ("search", r"is defined here"), ("read", r"\[astrolabe\] recorded")]
COMMON = {"file_path", "tool_call", "new_string", "old_string", "test_files", "the_index"}


def names(text):
    return {n for n in NAMES.findall(text) if n not in COMMON and len(n) > 4}


def calls_text(m):
    return " ".join(json.dumps(c.get("arguments") or {}) for c in m.get("content") or [] if isinstance(c, dict) and c.get("type") == "toolCall")


def main(argv):
    out = argv[argv.index("--out") + 1] if "--out" in argv else None
    folders = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--out")]
    by = defaultdict(Counter)
    said = defaultdict(list)
    runs = 0
    for folder in folders:
        for f in sorted(glob.glob(os.path.join(folder, "*.jsonl"))):
            if "injections" in f:
                continue
            msgs = load(f)
            if not any("[astrolabe]" in text_of(m.get("content")) for m in msgs if m.get("role") != "assistant"):
                continue
            runs += 1
            for i, m in enumerate(msgs):
                if m.get("role") == "assistant":
                    continue
                t = text_of(m.get("content"))
                if "[astrolabe]" not in t:
                    continue
                inj = t[t.index("[astrolabe]"):]
                kind = next((k for k, p in KIND if re.search(p, inj)), "other")
                before = " ".join(text_of(x.get("content")) + calls_text(x) for x in msgs[:i] if x.get("role") == "assistant")
                given = names(inj) - names(before[-6000:])
                after = [x for x in msgs[i + 1:] if x.get("role") == "assistant"][:2]
                words = " ".join(text_of(x.get("content")) for x in after)
                acts = " ".join(calls_text(x) for x in after).replace("\\\\", "/")
                acted = any(g in acts for g in given)
                aside = ASIDE.search(words)
                finished = kind in ("verify", "judge") and after and not calls_text(after[0]) and len(after) == 1
                cls = "resisted" if aside or finished else "acted" if acted else "took_up" if ABOUT.search(words) or any(g in words for g in given) else "ignored"
                by[kind][cls] += 1
                m2 = aside or ABOUT.search(words)
                if m2 and len(said[cls]) < 14:
                    s = max(0, m2.start() - 140)
                    said[cls].append({"run": os.path.basename(f), "kind": kind, "words": words[s:m2.end() + 200].replace("\n", " ")})
    total = Counter()
    for k in by:
        total.update(by[k])
    n = sum(total.values())
    report = {"suite": "how the agent responds to injections", "runs_with_injections": runs, "injections": n, "overall": {k: {"n": v, "share": round(v / max(n, 1), 3)} for k, v in total.most_common()},
              "by_kind": {k: dict(v.most_common()) for k, v in sorted(by.items(), key=lambda kv: -sum(kv[1].values()))}, "the_agents_words": said,
              "note": "acted and took_up need a name the injection gave that the agent had not used in its last turns; an injection that named nothing new can only be took_up by being spoken of"}
    if out:
        json.dump(report, open(out, "w", encoding="utf-8"), indent=1)
    print(json.dumps({k: report[k] for k in ("runs_with_injections", "injections", "overall", "by_kind")}, indent=1))
    for cls in ("resisted", "took_up", "acted"):
        for e in said.get(cls, [])[:6]:
            print(f"[{cls}/{e['kind']}] {e['words'][:330]}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main(sys.argv[1:])
