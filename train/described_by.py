"""Trains the `described-by` lens: commit subjects and the files those commits changed.

One table of 64-number rows, addressed by hashing words and their character 3- to 5-grams.
A text (a task, or a file's path and the names it defines) is the mean of its rows, scaled to
length one; a task and a file are close when their dot product is high. Trained by contrast
within a repository: a commit subject against the code files it changed, other files of the
same batch as negatives. CPU only (numpy); nothing here runs in the serving binary.

Splits: by repository (held-out repositories are never read here) and by time (the newest
`VAL` commits of each training repository are kept for validation).
Controls: an untrained table (what hashing overlap alone gives) and a table trained on
shuffled pairs (what the procedure gives when subjects say nothing about files).
Usage: python train/described_by.py <out_dir> <project> [<project> ...]
"""
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time

import numpy as np

SEED = 20261208
BUCKETS = 1 << 17
DIM = 64
MAX_IDS = 192
BATCH = 256
EPOCHS = 4
LR = 0.3
TAU = 0.07
VAL = 300
COMMITS = 6000
HOME = os.environ.get("ASTROLABE_HOME") or os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")
STOP = set("the and for with from that this into when not are was use using new add adds added fix fixes fixed update updated remove removed make more all can "
           "should does has have how why what where which its out now merge pull request branch change changes".split())
TEST_DIRS = {"test", "tests", "testing", "__tests__", "spec", "e2e", "testdata"}
_cache = {}


def words(text):
    """Case-split, lowercased words: the same rule as `pathkind::words` in the binary."""
    out = []
    for chunk in re.split(r"[^A-Za-z0-9]+", text):
        cur, prev_lower = "", False
        for c in chunk:
            if c.isupper() and prev_lower and cur:
                out.append(cur)
                cur = ""
            prev_lower = c.islower() or c.isdigit()
            cur += c.lower()
        if cur:
            out.append(cur)
    return out


def fnv(data):
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def ids_of_word(w):
    got = _cache.get(w)
    if got is None:
        marked = f"<{w}>"
        grams = {marked}
        for n in (3, 4, 5):
            grams.update(marked[i:i + n] for i in range(len(marked) - n + 1))
        got = sorted({fnv(g.encode()) % BUCKETS for g in grams})
        _cache[w] = got
    return got


def ids_of_text(ws):
    out = []
    for w in dict.fromkeys(ws):
        out.extend(ids_of_word(w))
        if len(out) >= MAX_IDS:
            break
    return out[:MAX_IDS]


def task_words(text):
    return [w for w in words(text) if len(w) >= 3 and w not in STOP]


def is_test(path):
    stem = path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    return stem.startswith("test_") or re.search(r"(_test|\.test|\.spec|_spec|Tests|Test)$", stem) is not None or any(c in TEST_DIRS for c in path.lower().split("/"))


def file_docs(project):
    """Code file -> the words of its path and of the names it defines, path first."""
    path = os.path.join(HOME, "base", project + ".db").replace("\\", "/")
    con = sqlite3.connect("file:" + path + "?mode=ro", uri=True)
    root = con.execute("select root_path from projects where name=?", (project,)).fetchone()[0]
    docs = {}
    q = "select file_path, name from nodes where project=? and label in ('Class','Struct','Interface','Enum','Type','Function','Method') and file_path<>'' order by file_path, label, start_line"
    for f, name in con.execute(q, (project,)):
        if not is_test(f):
            docs.setdefault(f, words(f)).extend(words(name))
    con.close()
    return root, docs


def commits(root, skip, count):
    log = subprocess.run(["git", "-C", root, "log", "--no-merges", "--skip", str(skip), "-n", str(count), "--name-only", "--format=%x01%s"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    for block in log.split("\x01")[1:]:
        lines = [l for l in block.split("\n") if l.strip()]
        if lines:
            yield re.sub(r"\(#\d+\)|#\d+", "", lines[0]).strip(), lines[1:]


def pairs(project, skip, count):
    root, docs = file_docs(project)
    out = []
    for subject, files in commits(root, skip, count):
        tw = task_words(subject)
        code = [f for f in files if f in docs]
        if len(tw) >= 3 and 1 <= len(code) <= 5 and len(files) <= 12 and not subject.lower().startswith(("revert", "bump", "release", "merge")):
            out.extend((tw, f) for f in code)
    return docs, out


def pad(lists):
    m = np.zeros((len(lists), MAX_IDS), dtype=np.int64)
    mask = np.zeros((len(lists), MAX_IDS), dtype=np.float32)
    for i, l in enumerate(lists):
        m[i, :len(l)] = l
        mask[i, :len(l)] = 1.0
    return m, mask


def embed(table, idx, mask):
    summed = (table[idx] * mask[:, :, None]).sum(1)
    n = np.maximum(mask.sum(1, keepdims=True), 1.0)
    mean = summed / n
    norm = np.maximum(np.linalg.norm(mean, axis=1, keepdims=True), 1e-6)
    return mean / norm, norm, n


def back(table, acc, idx, mask, grad_unit, unit, norm, n):
    """Gradient of the loss through the scaling to length one and the mean, into the table rows."""
    g = (grad_unit - unit * (grad_unit * unit).sum(1, keepdims=True)) / norm / n
    rows = (g[:, None, :] * mask[:, :, None]).reshape(-1, DIM)
    flat = idx.reshape(-1)
    touched, inverse = np.unique(flat, return_inverse=True)
    total = np.zeros((len(touched), DIM), dtype=np.float32)
    np.add.at(total, inverse, rows)
    acc[touched] += (total ** 2).sum(1)
    table[touched] -= LR * total / np.sqrt(acc[touched] + 1e-8)[:, None]


def train(data, rng, shuffle_pairs=False):
    table = (rng.standard_normal((BUCKETS, DIM)) * 0.1).astype(np.float32)
    acc = np.zeros(BUCKETS, dtype=np.float32)
    losses = []
    for epoch in range(EPOCHS):
        order = [(p, i) for p, d in enumerate(data) for i in range(0, len(d["pairs"]), BATCH)]
        rng.shuffle(order)
        for p, start in order:
            d = data[p]
            chunk = d["pairs"][start:start + BATCH]
            if len(chunk) < 8:
                continue
            files = [f for _, f in chunk]
            if shuffle_pairs:
                files = list(rng.permutation(files))
            q_idx, q_mask = pad([ids_of_text(tw) for tw, _ in chunk])
            d_idx, d_mask = pad([d["doc_ids"][f] for f in files])
            q, qn, qc = embed(table, q_idx, q_mask)
            v, vn, vc = embed(table, d_idx, d_mask)
            logits = q @ v.T / TAU
            same = np.array([[a == b for b in files] for a in files])
            logits = np.where(same & ~np.eye(len(files), dtype=bool), -1e9, logits)
            target = np.eye(len(files), dtype=np.float32)
            p_row = np.exp(logits - logits.max(1, keepdims=True))
            p_row /= p_row.sum(1, keepdims=True)
            p_col = np.exp(logits - logits.max(0, keepdims=True))
            p_col /= p_col.sum(0, keepdims=True)
            losses.append(float(-np.log(np.maximum(np.diag(p_row), 1e-9)).mean()))
            g = ((p_row - target) + (p_col - target)) / (2 * len(files) * TAU)
            back(table, acc, q_idx, q_mask, g @ v, q, qn, qc)
            back(table, acc, d_idx, d_mask, g.T @ q, v, vn, vc)
        print(f"epoch {epoch + 1} loss {np.mean(losses[-200:]):.3f}", flush=True)
    return table


def rank_eval(table, data):
    """Mean recall at 10 and mean reciprocal rank of the changed file among a repository's code files."""
    hit = rr = n = 0
    for d in data:
        names = list(d["doc_ids"])
        d_idx, d_mask = pad([d["doc_ids"][f] for f in names])
        docs = np.concatenate([embed(table, d_idx[i:i + 2048], d_mask[i:i + 2048])[0] for i in range(0, len(names), 2048)])
        where = {f: i for i, f in enumerate(names)}
        for start in range(0, len(d["val"]), 512):
            chunk = d["val"][start:start + 512]
            q_idx, q_mask = pad([ids_of_text(tw) for tw, _ in chunk])
            scores = embed(table, q_idx, q_mask)[0] @ docs.T
            for row, (_, f) in zip(scores, chunk):
                rank = int((row > row[where[f]]).sum()) + 1
                hit += rank <= 10
                rr += 1.0 / rank
                n += 1
    return {"pairs": n, "recall_at_10": round(hit / max(n, 1), 4), "mrr": round(rr / max(n, 1), 4)}


def main(out_dir, projects):
    rng = np.random.default_rng(SEED)
    t0 = time.time()
    data = []
    for p in projects:
        docs, val = pairs(p, 0, VAL)
        _, tr = pairs(p, VAL, COMMITS)
        if len(tr) < 50:
            print("skipped", p, "too few pairs", len(tr))
            continue
        data.append({"project": p, "doc_ids": {f: ids_of_text(ws) for f, ws in docs.items()}, "pairs": tr, "val": val})
        print(p, "files", len(docs), "train pairs", len(tr), "validation pairs", len(val), flush=True)
    untrained = (np.random.default_rng(SEED).standard_normal((BUCKETS, DIM)) * 0.1).astype(np.float32)
    report = {"lens": "described-by", "seed": SEED, "buckets": BUCKETS, "dim": DIM, "epochs": EPOCHS, "projects": [d["project"] for d in data],
              "train_pairs": sum(len(d["pairs"]) for d in data), "control_untrained": rank_eval(untrained, data)}
    table = train(data, rng)
    report["validation"] = rank_eval(table, data)
    shuffled = train(data, np.random.default_rng(SEED + 1), shuffle_pairs=True)
    report["control_shuffled_pairs"] = rank_eval(shuffled, data)
    scale = float(np.abs(table).max()) / 127.0
    q = np.clip(np.round(table / scale), -127, 127).astype(np.int8)
    report["validation_int8"] = rank_eval(q.astype(np.float32), data)
    os.makedirs(out_dir, exist_ok=True)
    blob = q.tobytes()
    report["weights_sha256"] = hashlib.sha256(blob).hexdigest()
    report["weights_bytes"] = len(blob)
    report["seconds"] = round(time.time() - t0, 1)
    open(os.path.join(out_dir, "described_by.i8"), "wb").write(blob)
    for name, t in (("control_untrained", untrained), ("control_shuffled", shuffled)):
        open(os.path.join(out_dir, name + ".i8"), "wb").write(np.clip(np.round(t / (float(np.abs(t).max()) / 127.0)), -127, 127).astype(np.int8).tobytes())
    json.dump(report, open(os.path.join(out_dir, "described_by.json"), "w"), indent=1)
    print(json.dumps({k: report[k] for k in ("train_pairs", "control_untrained", "validation", "control_shuffled_pairs", "validation_int8", "seconds")}))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
