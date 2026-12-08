"""Runs under the task's own interpreter with the work tree on the path: no model, no hidden test.

Reads a config (JSON file, argv[1]) and prints one JSON object:
  table   {expression: repr of its value, or "RAISES <type>"} over a grid of inputs
  refusals  what a ground the model did not write says no to (see GROUNDS)

The inputs are not chosen by a model: they are harvested by rule from the repository's own test
file as it was BEFORE the commit (every argument given to a call of the named family there), each
also negated and each number also as an exact Rational and as a Float, then crossed.
"""
import ast
import json
import sys
from fractions import Fraction

cfg = json.load(open(sys.argv[1], encoding="utf-8"))
import sympy  # noqa: E402  (the tree's own copy)
from sympy import Float, Rational, S, conjugate  # noqa: E402

ENV = {}
exec("from sympy import *", ENV)
exec(cfg.get("imports", ""), ENV)
CAP = cfg.get("cap", 24)


def harvest(text, names):
    """Argument values by position, from every call of a family name in the test file."""
    slots = {}
    for fn in [n for n in ast.walk(ast.parse(text)) if isinstance(n, ast.FunctionDef)]:
        env = dict(ENV)
        for st in fn.body:  # the test's own symbols (n = Symbol('n'), ...), nothing else
            if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call) and getattr(st.value.func, "id", "") in ("Symbol", "symbols", "Dummy"):
                try:
                    exec(ast.unparse(st), env)
                except Exception:
                    pass
        for call in [n for n in ast.walk(fn) if isinstance(n, ast.Call) and getattr(n.func, "id", "") in names]:
            for i, a in enumerate(call.args):
                try:
                    v = sympy.sympify(eval(ast.unparse(a), env))
                except Exception:
                    continue
                slots.setdefault(i, [])
                if v not in slots[i] and all(type(v) is not type(w) or v != w for w in slots[i]):
                    slots[i].append(v)
    return slots


def widen(values):
    out = []
    for v in values:
        forms = [v, -v]
        if v.is_Number and v.is_finite:
            forms += [Rational(str(v)), -Rational(str(v)), Float(str(v)), -Float(str(v))]
        for f in forms:
            if not any(type(f) is type(o) and f == o for o in out):
                out.append(f)
    return out[:CAP]


def show(v):
    return sympy.srepr(v) if not isinstance(v, tuple) else "(" + ", ".join(sympy.srepr(sympy.sympify(x)) for x in v) + ")"


def value(template, args):
    env = dict(ENV, **{k: v for k, v in zip("abcd", args)})
    try:
        return eval(template, env), None
    except Exception as e:
        return None, "RAISES " + type(e).__name__


def exact(v):
    r = Rational(v)  # a Float's exact binary value
    return Fraction(int(r.p), int(r.q))


def ground_floor_division(template, args, got):
    """Reference: Python's exact rational arithmetic. q must be floor(a/b) on the exact values, and a = b*q + r."""
    a, b = args
    if not (a.is_Number and b.is_Number and a.is_finite and b.is_finite) or b == 0 or not isinstance(got, (tuple, sympy.Tuple)):
        return None
    q = exact(a) // exact(b)
    if sympy.sympify(got[0]) != q:
        return f"quotient is {got[0]}; floor of the exact quotient is {q}"
    if abs(exact(a) - exact(b) * q - exact(sympy.sympify(got[1]))) > Fraction(1, 10**9):
        return f"remainder is {got[1]}; a - b*q is {float(exact(a) - exact(b) * q)!r}"
    return None


def close(u, v):
    try:
        u, v = complex(u), complex(v)
    except Exception:
        return None
    if u != u or v != v or abs(u) == float("inf") or abs(v) == float("inf"):
        return None
    return abs(u - v) <= 1e-9 * max(1.0, abs(u), abs(v))


def ground_numeric(template, args, got):
    """Reference: numeric evaluation. A returned form must agree with the number it stands for; and a
    numeric input left unevaluated must not equal, as a number, a closed form of the same family."""
    if any(x.free_symbols for x in args) or got is None:
        return None
    inner, _ = value(cfg["inner"], args)  # the expression before the operation (e.g. hn1(a, b))
    if inner is None:
        return None
    truth = cfg_op(inner.evalf(30))
    if got.has(OPHEAD):  # left unevaluated: is a closed form of the family equal here?
        for head in cfg["family"]:
            for variant in ([args[0], args[1]], [conjugate(args[0]), conjugate(args[1])]):
                cand, _ = value(f"{head}(a, b)", variant)
                if cand is not None and close(cand.evalf(30), truth):
                    return f"left unevaluated, but as a number it equals {cand} (checked to 9 digits)"
        return None
    ok = close(got.evalf(30), truth)
    return None if ok or ok is None else f"gives {got}, which as a number is {complex(got.evalf(15))}; the true value is {complex(truth)}"


GROUNDS = {"floor_division": ground_floor_division, "numeric": ground_numeric}
OPHEAD = ENV.get(cfg.get("op_head", ""), None)
cfg_op = ENV.get(cfg.get("op", ""), lambda v: v)

slots = harvest(open(cfg["test_file"], encoding="utf-8").read(), set(cfg["family"]) | set(cfg.get("harvest_also", [])))
grid = [widen(slots.get(i, [])) for i in range(cfg["arity"])]
table, refusals = {}, []
for template in cfg["templates"]:
    for a in grid[0]:
        for b in grid[1]:
            got, err = value(template, (a, b))
            table[f"{template} with a={sympy.srepr(a)}, b={sympy.srepr(b)}"] = err or show(got)
            if template in cfg.get("ground_on", cfg["templates"]):
                why = GROUNDS[cfg["ground"]](template, (a, b), got)
                if why:
                    refusals.append(f"{template} with a={sympy.srepr(a)}, b={sympy.srepr(b)}: {why}")
print(json.dumps({"grid": [[sympy.srepr(v) for v in g] for g in grid], "table": table, "refusals": refusals}))
