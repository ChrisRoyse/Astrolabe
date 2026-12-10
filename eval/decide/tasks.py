"""Tasks for the real-agent ask runs (#1185): open bug reports of the held-out repositories.

An issue still open is unfixed in the indexed checkout, so neither the code nor its history holds
the answer. The task asks the agent to investigate and explain, changing nothing: the questions
it asks along the way come from the work, not from a prompt that names a question. Selection is
seeded and written once; the file is frozen before any agent runs.
Django is left out: its bugs are tracked in Trac, not on GitHub.
Usage: python eval/decide/tasks.py <out.json> [per_repo]
"""
import json
import random
import subprocess
import sys

REPOS = {"corpus-etcd": "etcd-io/etcd", "corpus-hyper": "hyperium/hyper", "corpus-junit5": "junit-team/junit5",
         "corpus-vite": "vitejs/vite", "corpus-curl": "curl/curl", "corpus-redis": "redis/redis"}
SKIP_LABELS = ("feature", "enhancement", "question", "discussion", "documentation", "docs", "proposal", "rfc", "help wanted")


def issues(repo):
    out = subprocess.run(["gh", "issue", "list", "-R", repo, "--state", "open", "--limit", "200", "--json", "number,title,body,labels"],
                         capture_output=True, text=True, encoding="utf-8")
    rows = json.loads(out.stdout or "[]")
    keep = []
    for r in rows:
        labels = " ".join(l["name"].lower() for l in r.get("labels", []))
        body = (r.get("body") or "").strip()
        if any(s in labels for s in SKIP_LABELS) or not (200 <= len(body) <= 4000):
            continue
        keep.append({"number": r["number"], "title": r["title"], "body": body, "labels": labels})
    return keep


def main():
    per = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    rng = random.Random(20261210)
    tasks = []
    for project, repo in sorted(REPOS.items()):
        got = sorted(issues(repo), key=lambda r: r["number"])
        rng.shuffle(got)
        for r in got[:per]:
            tasks.append({"project": project, "repo": repo, **r})
        print(project, len(got), "eligible,", min(per, len(got)), "taken")
    json.dump(tasks, open(sys.argv[1], "w", encoding="utf-8"), indent=1)


if __name__ == "__main__":
    main()
