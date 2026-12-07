"""Reads the transcripts `a8_solve.py` keeps (SOLVE_TRANSCRIPTS) and shows what the agent did.

For one transcript: each turn's reasoning (start of it), each tool call with its arguments in
short, how many characters each result put into the context, and every automatic Astrolabe
message in full. For a folder: one line per run with the calls by tool and where the context
went. Usage: python eval/transcript.py <file.jsonl | folder> [--full]
"""
import json
import os
import sys
from collections import Counter


def text_of(content):
    if isinstance(content, str):
        return content
    return "\n".join(c.get("text") or c.get("thinking") or "" for c in content or [] if isinstance(c, dict))


def load(path):
    out = []
    for line in open(path, encoding="utf-8"):
        try:
            out.append(json.loads(line)["message"])
        except (json.JSONDecodeError, KeyError):
            pass
    return out


def short(args):
    if not isinstance(args, dict):
        return str(args)[:120]
    return " ".join(f"{k}={str(v)[:90]!r}" for k, v in args.items() if k not in ("content", "new_string", "newText", "edits"))[:230]


def stats(msgs):
    calls, chars, injected, inj_chars, turns = Counter(), Counter(), 0, 0, 0
    names = {}
    for m in msgs:
        role = m.get("role")
        if role == "assistant":
            turns += 1
            for c in m.get("content") or []:
                if isinstance(c, dict) and c.get("type") == "toolCall":
                    calls[c.get("name")] += 1
                    names[c.get("id")] = c.get("name")
        elif role == "toolResult":
            t = text_of(m.get("content"))
            chars[names.get(m.get("toolCallId"), m.get("toolName", "?"))] += len(t)
            if "[astrolabe]" in t:
                injected += 1
                inj_chars += len(t) - t.index("[astrolabe]")
        elif m.get("customType") == "astrolabe":
            injected += 1
            inj_chars += len(text_of(m.get("content")))
    return {"turns": turns, "calls": dict(calls), "result_chars": dict(chars), "injected": injected, "injected_chars": inj_chars}


def show(path, full):
    names = {}
    for m in load(path):
        role = m.get("role")
        if role == "assistant":
            u = (m.get("usage") or {}).get("totalTokens", 0)
            print(f"--- turn · context {u} tokens")
            for c in m.get("content") or []:
                if not isinstance(c, dict):
                    continue
                if c.get("type") == "thinking":
                    t = c.get("thinking", "").strip()
                    print("  think:", (t if full else t[:500]).replace("\n", "\n         "))
                elif c.get("type") == "text" and c.get("text", "").strip():
                    print("  says:", c["text"].strip()[: 4000 if full else 300].replace("\n", " "))
                elif c.get("type") == "toolCall":
                    names[c.get("id")] = c.get("name")
                    print(f"  CALL {c.get('name')}  {short(c.get('arguments'))}")
        elif role == "toolResult":
            t = text_of(m.get("content"))
            print(f"  result {names.get(m.get('toolCallId'), '')}: {len(t)} chars" + (" ERROR" if m.get("isError") else ""))
            if "[astrolabe]" in t:
                print("  INJECTED (in result):\n    " + t[t.index("[astrolabe]"):].replace("\n", "\n    "))
        elif m.get("customType") == "astrolabe":
            print("  INJECTED:\n    " + text_of(m.get("content")).replace("\n", "\n    "))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    target, full = sys.argv[1], "--full" in sys.argv
    if os.path.isdir(target):
        for f in sorted(os.listdir(target)):
            if f.endswith(".jsonl"):
                print(f, json.dumps(stats(load(os.path.join(target, f)))))
    else:
        show(target, full)
