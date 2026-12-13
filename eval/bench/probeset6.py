"""Probe set 6 (#1185): a set large enough to read a round's move below probe set 5's +-5%.

  python eval/bench/probeset6.py <out.json>

The train tasks of tasks-1.json (keys made before any loop round read them) for the projects in
the ten languages this programme serves (TypeScript and JavaScript, Python, Java, C#, C++, C, Go,
Rust, PHP, Kotlin), and the 44 tasks of sealed set sealed1, spent at milestone m1 and readable
since. Four jobs per symbol (chain, count, impact, usage). The file's SHA-256 and counts are
printed.
"""
import hashlib
import json
import os
import sys

BENCH = os.path.join(os.path.expanduser("~"), ".cache", "astrolabe", "bench")
TOP10 = [
    "corpus-black", "corpus-caddy", "corpus-cargo", "corpus-clap", "corpus-cobra", "corpus-commons-lang",
    "corpus-core", "corpus-django", "corpus-fastapi", "corpus-gin", "corpus-jinja", "corpus-prettier",
    "corpus-prometheus", "corpus-pytest", "corpus-ripgrep", "corpus-serde", "lang-train-app-vnext-polly",
    "lang-train-colinhacks-zod", "lang-train-fmtlib-fmt", "lang-train-jetbrains-exposed", "lang-train-slimphp-slim",
    "lang-train-sveltejs-kit", "qual-click", "qual-flask", "qual-kubernetes", "qual-requests", "qual-tokio",
]


def main(out):
    train = [t for t in json.load(open(os.path.join(BENCH, "tasks-1.json"), encoding="utf-8")) if t["split"] == "train" and t["project"] in TOP10]
    sealed = json.load(open(os.path.join(BENCH, "tasks-sealed1.json"), encoding="utf-8"))
    tasks = []
    for t in train + sealed:
        t = dict(t)
        # One split, the default run.py reads.
        t["split"] = "train"
        tasks.append(t)
    ids = [t["id"] for t in tasks]
    assert len(ids) == len(set(ids)), "duplicate task ids"
    data = json.dumps(tasks, indent=1).encode()
    open(out, "wb").write(data)
    jobs = {}
    for t in tasks:
        jobs[t["job"]] = jobs.get(t["job"], 0) + 1
    print(f"{len(tasks)} tasks, {len({t['project'] for t in tasks})} projects, jobs {jobs}, sha256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main(sys.argv[1])
