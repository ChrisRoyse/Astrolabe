"""Claude Code PostToolUse hook (#1185 W9.4): after a Grep or Glob call, one line naming the
Astrolabe call that answers the same search. It suggests; it never blocks or changes the result.

Reads the hook event from stdin; prints the hook's JSON reply with `additionalContext`.
"""
import json
import sys


def main():
    try:
        e = json.load(sys.stdin)
    except ValueError:
        return
    tool, inp = e.get("tool_name", ""), e.get("tool_input") or {}
    if tool == "Grep" and inp.get("pattern"):
        where = f" in={inp['path']}" if inp.get("path") else (f" in={inp['glob']}" if inp.get("glob") else "")
        line = f"Astrolabe: `locate text={inp['pattern']}{where}` gives every occurrence with its enclosing function's signature and statement in one call (`detail: 3` for whole bodies)."
    elif tool == "Glob" and inp.get("pattern"):
        line = f"Astrolabe: `orient area=<folder>` lists a folder's files and symbols; `locate text=<name> in={inp['pattern']}` finds code inside those files."
    else:
        return
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": line}}))


if __name__ == "__main__":
    main()
