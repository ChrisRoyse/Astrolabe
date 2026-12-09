"""changes-with lens: train on the base's own rows (issue #1179).

Tokens are the ontology itself — resolver-backed call edges (lsp_* and import_map
strategies only; the heuristic strategies are not facts), the file's folder, the symbol
kind, and the commit classes of the commits that touched the file. Never serialised
source, never symbol names as lexical text: those belong to the trigram control.

Positive pairs are two symbols whose files one commit touched together, before the cut.
Same-file and same-document pairs are masked as false negatives, as in described_by:
symbols in one file co-change trivially and are neither proven positives nor proven
negatives. Negative pairs are the rest of the batch. The loss is the symmetric in-batch
InfoNCE of described_by.

Splits: by repository (qual-tokio is held out and never read here) and by time (the
newest 15% of each repository's eligible commits are validation; the training corpus
ends before the first validation commit of every repository).

Controls through the same code: an untrained table and a table trained on shuffled
positive pairs (what the procedure gives when co-change says nothing).

Usage: python train/changes_with.py <out_dir>
Writes changes_with_s{0..4}.i8, changes_with_untrained.i8, changes_with_shuffled.i8
and changes_with.json (manifest pinned by commit, sha256 per table, calibration data).
"""
import hashlib
import json
import os
import sqlite3
import sys
import time
from subprocess import run as _run

import numpy as np

SEED = 20261209
BUCKETS = 1 << 17
DIM = 64
MAX_IDS = 96
BATCH = 256
EPOCHS = 3
LR = 0.3
TAU = 0.07
PAIR_CAP = 20          # cross-file symbol pairs sampled per eligible commit
MAX_FILES = 12         # commits touching more files than this are mass edits, skipped
VAL_FRAC = 0.85        # oldest 85% of eligible commits train, newest 15% validate
SEEDS = 5
NEIGHBOR_CAP = 24      # resolver-backed neighbours per symbol token set
HOME = os.environ.get("ASTROLABE_HOME") or os.path.join(os.path.expanduser("~"), ".cache", "astrolabe")

SYM_LABELS = ("Function", "Method", "Class", "Struct", "Enum", "Interface", "Type")
# Only resolver-backed strategies carry exact (landmines #13 and #18); the heuristic
# strategies (suffix_match, unique_name, qualified_suffix, same_module, field_type_hint)
# are form, not fact, and stay out of the token set.
FACT_STRATEGIES = ("lsp_direct", "lsp_short_name_unique", "lsp_method_dispatch",
                   "lsp_constructor", "lsp_ufcs", "lsp_deref_dispatch",
                   "lsp_cross_crate", "lsp_trait_dispatch", "import_map")

REPOS = ("corpus-serde", "corpus-hyper", "corpus-clap", "corpus-gin", "corpus-django")


def hash_token(kind, value):
    return int.from_bytes(hashlib.blake2b((kind + "/" + value).encode("utf-8"), digest_size=8).digest(), "big") % BUCKETS


def symbol_tokens(file_path, label, classes, neighbour_qnames):
    """The who-and-how token set of one symbol. Deterministic; the same function runs
    at training and at admission, and admission digests what it packs."""
    folder = file_path.rsplit("/", 1)[0] if "/" in file_path else "."
    pairs = [("f", folder), ("k", label), ]
    pairs += [("c", c) for c in sorted(classes)]
    pairs += [("x", q) for q in sorted(neighbour_qnames)[:NEIGHBOR_CAP]]
    return [hash_token(k, v) for k, v in pairs]


def open_ro(path):
    return sqlite3.connect("file:" + path.replace("\\", "/") + "?mode=ro", uri=True)


def load_repo(project):
    """Symbols {nid: (file_path, label, qname)}, resolver-backed neighbour sets, file classes."""
    base = open_ro(os.path.join(HOME, "base", project + ".db"))
    side = open_ro(os.path.join(HOME, "side", project + ".astro.db"))
    ph = ",".join("?" * len(SYM_LABELS))
    syms = {}
    for nid, fp, label, qn in base.execute(
            f"select id, file_path, label, qualified_name from nodes where project=? and label in ({ph})",
            (project, *SYM_LABELS)):
        syms[nid] = (fp, label, qn or "")
    neighbours = {nid: set() for nid in syms}
    for src, dst, props in base.execute(
            "select source_id, target_id, properties from edges where project=? and type='CALLS'", (project,)):
        try:
            st = json.loads(props or "{}").get("strategy", "")
        except Exception:
            st = ""
        if st in FACT_STRATEGIES:
            neighbours.setdefault(src, set()).add(dst)
            neighbours.setdefault(dst, set()).add(src)
    fclasses = {}
    for path, cls in side.execute(
            "select h.path, c.class from touches t join hfiles h on h.id=t.file_id join commits c on c.id=t.commit_id"):
        fclasses.setdefault(path, set()).add(cls)
    n_commits = side.execute("select count(*) from commits").fetchone()[0]
    base.close()
    side.close()
    return syms, neighbours, fclasses, n_commits


def neighbour_qnames(syms, neighbours, nid):
    out = []
    for m in neighbours.get(nid, ()):
        if m in syms:
            out.append(syms[m][2] or syms[m][0])
    return out


def eligible_commits(project, syms, side_times):
    """Commits touching 2..MAX_FILES files that carry symbols, chronologically."""
    side = open_ro(os.path.join(HOME, "side", project + ".astro.db"))
    fid2path = {i: p for i, p in side.execute("select id, path from hfiles")}
    byfile = {}
    for nid, (fp, label, qn) in syms.items():
        byfile.setdefault(fp, []).append(nid)
    out = []
    for cid, fids in side.execute("select commit_id, group_concat(file_id) from touches group by commit_id"):
        paths = sorted({fid2path.get(int(f)) for f in str(fids).split(",") if fid2path.get(int(f))})
        files = [p for p in paths if p in byfile]
        if 2 <= len(files) <= MAX_FILES and side_times.get(int(cid)) is not None:
            out.append((side_times[int(cid)], int(cid), files))
    side.close()
    out.sort()
    return out, byfile


def build_pairs(project, rng):
    """(train pairs, val pairs, token table, symbols, file map). Pairs are (query, doc) symbol ids."""
    syms, neighbours, fclasses, _ = load_repo(project)
    side = open_ro(os.path.join(HOME, "side", project + ".astro.db"))
    side_times = {cid: t for cid, t in side.execute("select id, commit_time from commits")}
    side.close()
    commits, byfile = eligible_commits(project, syms, side_times)
    cut = commits[int(len(commits) * VAL_FRAC)][0] if commits else 0
    train, val = [], []
    for t, cid, files in commits:
        cand = []
        for i in range(len(files)):
            for j in range(i + 1, len(files)):
                for a in byfile[files[i]]:
                    for b in byfile[files[j]]:
                        cand.append((a, b))
                        if len(cand) >= 2 * PAIR_CAP:
                            break
                    if len(cand) >= 2 * PAIR_CAP:
                        break
                if len(cand) >= 2 * PAIR_CAP:
                    break
            if len(cand) >= 2 * PAIR_CAP:
                break
        if len(cand) > PAIR_CAP:
            pick = rng.choice(len(cand), PAIR_CAP, replace=False)
            cand = [cand[int(i)] for i in pick]
        (val if t >= cut else train).extend(cand)
    ids = {}
    file_of = {}
    for nid, (fp, label, qn) in syms.items():
        ids[nid] = symbol_tokens(fp, label, fclasses.get(fp, set()), neighbour_qnames(syms, neighbours, nid))
        file_of[nid] = fp
    return train, val, ids, file_of, list(syms)


def pad(lists):
    m = np.zeros((len(lists), MAX_IDS), dtype=np.int64)
    mask = np.zeros((len(lists), MAX_IDS), dtype=np.float32)
    for i, l in enumerate(lists):
        m[i, :min(len(l), MAX_IDS)] = l[:MAX_IDS]
        mask[i, :min(len(l), MAX_IDS)] = 1.0
    return m, mask


def embed(table, idx, mask):
    summed = (table[idx] * mask[:, :, None]).sum(1)
    n = np.maximum(mask.sum(1, keepdims=True), 1.0)
    mean = summed / n
    norm = np.maximum(np.linalg.norm(mean, axis=1, keepdims=True), 1e-6)
    return mean / norm, norm, n


def docs_of(table, ids, names):
    d_idx, d_mask = pad([ids[n] for n in names])
    return np.concatenate([embed(table, d_idx[i:i + 2048], d_mask[i:i + 2048])[0]
                           for i in range(0, len(names), 2048)])


def queries_of(table, ids, qs):
    q_idx, q_mask = pad([ids[a] for a in qs])
    return embed(table, q_idx, q_mask)[0]


def back(table, acc, idx, mask, grad_unit, unit, norm, n):
    g = (grad_unit - unit * (grad_unit * unit).sum(1, keepdims=True)) / norm / n
    rows = (g[:, None, :] * mask[:, :, None]).reshape(-1, DIM)
    flat = idx.reshape(-1)
    touched, inverse = np.unique(flat, return_inverse=True)
    total = np.zeros((len(touched), DIM), dtype=np.float32)
    np.add.at(total, inverse, rows)
    acc[touched] += (total ** 2).sum(1)
    table[touched] -= LR * total / np.sqrt(acc[touched] + 1e-8)[:, None]


def train(ids, file_of, pairs, rng, shuffle=False):
    table = (rng.standard_normal((BUCKETS, DIM)) * 0.1).astype(np.float32)
    acc = np.zeros(BUCKETS, dtype=np.float32)
    losses = []
    for epoch in range(EPOCHS):
        order = list(range(0, len(pairs), BATCH))
        rng.shuffle(order)
        for start in order:
            chunk = pairs[start:start + BATCH]
            if len(chunk) < 8:
                continue
            qs = [a for a, _ in chunk]
            ds = [b for _, b in chunk]
            if shuffle:
                ds = [ds[i] for i in rng.permutation(len(ds))]
            q_idx, q_mask = pad([ids[a] for a in qs])
            d_idx, d_mask = pad([ids[b] for b in ds])
            q, qn, qc = embed(table, q_idx, q_mask)
            v, vn, vc = embed(table, d_idx, d_mask)
            logits = q @ v.T / TAU
            same_doc = np.array([[di == dj for dj in ds] for di in ds])
            same_file = np.array([[file_of[a] == file_of[b] for b in ds] for a in qs])
            logits = np.where((same_doc | same_file) & ~np.eye(len(chunk), dtype=bool), -1e9, logits)
            target = np.eye(len(chunk), dtype=np.float32)
            p_row = np.exp(logits - logits.max(1, keepdims=True))
            p_row /= p_row.sum(1, keepdims=True)
            p_col = np.exp(logits - logits.max(0, keepdims=True))
            p_col /= p_col.sum(0, keepdims=True)
            losses.append(float(-np.log(np.maximum(np.diag(p_row), 1e-9)).mean()))
            g = ((p_row - target) + (p_col - target)) / (2 * len(chunk) * TAU)
            back(table, acc, q_idx, q_mask, g @ v, q, qn, qc)
            back(table, acc, d_idx, d_mask, g.T @ q, v, vn, vc)
        print(f"epoch {epoch + 1} loss {np.mean(losses[-200:]):.3f}", flush=True)
    return table


def rank_eval(table, ids, pairs, names):
    """Hit@10 and MRR of the true partner among every symbol of the repository."""
    docs = docs_of(table, ids, names)
    where = {n: i for i, n in enumerate(names)}
    hit = rr = n = 0
    for start in range(0, len(pairs), 512):
        chunk = pairs[start:start + 512]
        scores = queries_of(table, ids, [a for a, _ in chunk]) @ docs.T
        for row, (a, b) in zip(scores, chunk):
            if b not in where:
                continue
            rank = int((row > row[where[b]]).sum()) + 1
            hit += rank <= 10
            rr += 1.0 / rank
            n += 1
    return {"pairs": n, "hit_at_10": round(hit / max(n, 1), 4), "mrr": round(rr / max(n, 1), 4)}


def fit_cutoff(true_cos, false_cos, target=0.90):
    """The most permissive cosine threshold at which pair precision is still >= target.
    Returns (cutoff, recall_at_cutoff, calibratable). calibratable is False when the
    target is never reached, or only at a degenerate recall (< 0.05). The earlier
    break-at-first-dip version collapsed to 1.0 whenever the single highest-cosine
    pair was false; this scans every threshold instead."""
    all_cos = np.concatenate([true_cos, false_cos])
    all_lab = np.concatenate([np.ones(len(true_cos)), np.zeros(len(false_cos))])
    order = np.argsort(-all_cos)
    cos_s, lab_s = all_cos[order], all_lab[order]
    prec = np.cumsum(lab_s) / np.arange(1, len(lab_s) + 1)
    recall = np.cumsum(lab_s) / max(len(true_cos), 1)
    hits = np.where(prec >= target)[0]
    if len(hits) == 0:
        return 1.0, 0.0, False
    i = int(hits.max())
    r = float(recall[i])
    return float(cos_s[i]), r, r >= 0.05


def calibration(table, ids, val_pairs, names, rng):
    """Pair-cosine of true and random pairs on validation. Returns (info, true, false)
    so the caller can also fit a pooled cutoff across repositories."""
    docs = docs_of(table, ids, names)
    where = {n: i for i, n in enumerate(names)}
    true_cos, false_cos = [], []
    cap = min(len(val_pairs), 20000)
    for start in range(0, cap, 512):
        chunk = val_pairs[start:start + 512]
        scores = queries_of(table, ids, [a for a, _ in chunk]) @ docs.T
        picks = [names[int(i)] for i in rng.integers(0, len(names), len(chunk))]
        for row, (a, b), rand in zip(scores, chunk, picks):
            true_cos.append(float(row[where[b]]))
            false_cos.append(float(row[where[rand]]))
    true_cos = np.array(true_cos)
    false_cos = np.array(false_cos)
    cutoff, recall, calibratable = fit_cutoff(true_cos, false_cos)
    info = {"cutoff": round(cutoff, 4), "recall_at_cutoff": round(recall, 4),
            "calibratable": calibratable,
            "true_cos_mean": round(float(true_cos.mean()), 4),
            "false_cos_mean": round(float(false_cos.mean()), 4),
            "n_true": int(len(true_cos)), "n_false": int(len(false_cos))}
    return info, true_cos, false_cos


def git_head(path):
    try:
        r = _run(["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=20)
        return r.stdout.strip() if r.returncode == 0 else "no-git"
    except Exception:
        return "no-git"


def save(out_dir, name, table):
    scale = float(np.abs(table).max()) / 127.0
    q = np.clip(np.round(table / scale), -127, 127).astype(np.int8)
    blob = q.tobytes()
    open(os.path.join(out_dir, name + ".i8"), "wb").write(blob)
    return {"sha256": hashlib.sha256(blob).hexdigest(), "bytes": len(blob)}


def main(out_dir):
    rng = np.random.default_rng(SEED)
    t0 = time.time()
    manifest = []
    data = {}
    for project in REPOS:
        train_pairs, val_pairs, ids, file_of, syms = build_pairs(project, rng)
        if len(train_pairs) < 50:
            print("skipped", project, "too few pairs", len(train_pairs))
            continue
        data[project] = {"train": train_pairs, "val": val_pairs, "ids": ids,
                         "file_of": file_of, "syms": syms}
        _, _, _, n_commits = load_repo(project)
        manifest.append({"project": project,
                         "git_head": git_head(os.path.join(HOME, "corpus", project.split("-", 1)[1])),
                         "base_db_bytes": os.path.getsize(os.path.join(HOME, "base", project + ".db")),
                         "sidecar_commits": n_commits,
                         "symbols": len(syms), "train_pairs": len(train_pairs), "val_pairs": len(val_pairs)})
        print(project, "symbols", len(syms), "train", len(train_pairs), "val", len(val_pairs), flush=True)
    os.makedirs(out_dir, exist_ok=True)
    report = {"lens": "changes-with", "seed": SEED, "buckets": BUCKETS, "dim": DIM,
              "epochs": EPOCHS, "pair_cap": PAIR_CAP, "max_files": MAX_FILES,
              "fact_strategies": list(FACT_STRATEGIES), "manifest": manifest,
              "train_pairs": sum(len(d["train"]) for d in data.values())}

    # joint training over all repositories, ids offset per repo so they never collide
    joint_ids, joint_file_of, joint_pairs, offset = {}, {}, [], 0
    for project, d in data.items():
        for n in d["syms"]:
            joint_ids[offset + n] = d["ids"][n]
            joint_file_of[offset + n] = d["file_of"][n]
        joint_pairs += [(offset + a, offset + b) for a, b in d["train"]]
        offset += 10_000_000

    untrained = (np.random.default_rng(SEED).standard_normal((BUCKETS, DIM)) * 0.1).astype(np.float32)
    report["weights_untrained"] = save(out_dir, "changes_with_untrained", untrained)
    report["control_untrained"] = {p: rank_eval(untrained, data[p]["ids"], data[p]["val"], data[p]["syms"])
                                   for p in data}

    per_seed = []
    for s in range(SEEDS):
        table = train(joint_ids, joint_file_of, joint_pairs, np.random.default_rng(SEED + s))
        w = save(out_dir, f"changes_with_s{s}", table)
        metrics = {p: rank_eval(table, data[p]["ids"], data[p]["val"], data[p]["syms"]) for p in data}
        per_seed.append({"seed": SEED + s, "weights": w, "validation": metrics})
        print("seed", SEED + s, {p: metrics[p]["hit_at_10"] for p in data}, flush=True)
    report["seeds"] = per_seed

    shuffled = train(joint_ids, joint_file_of, joint_pairs, np.random.default_rng(SEED + 100), shuffle=True)
    report["weights_shuffled"] = save(out_dir, "changes_with_shuffled", shuffled)
    report["control_shuffled"] = {p: rank_eval(shuffled, data[p]["ids"], data[p]["val"], data[p]["syms"])
                                  for p in data}

    table0 = np.frombuffer(open(os.path.join(out_dir, "changes_with_s0.i8"), "rb").read(),
                           dtype=np.int8).reshape(BUCKETS, DIM).astype(np.float32)
    per_repo, all_true, all_false = {}, [], []
    for p in data:
        info, tc, fc = calibration(table0, data[p]["ids"], data[p]["val"], data[p]["syms"],
                                   np.random.default_rng(SEED + 7))
        per_repo[p] = info
        all_true.append(tc)
        all_false.append(fc)
    # the lens is one jointly-trained table, so its calibration is one pooled curve
    pooled_cut, pooled_rec, pooled_cal = fit_cutoff(np.concatenate(all_true), np.concatenate(all_false))
    report["calibration"] = {"per_repo": per_repo,
                             "pooled": {"cutoff": round(pooled_cut, 4),
                                        "recall_at_cutoff": round(pooled_rec, 4),
                                        "calibratable": pooled_cal,
                                        "n_true": int(sum(len(t) for t in all_true)),
                                        "n_false": int(sum(len(f) for f in all_false))}}

    report["seconds"] = round(time.time() - t0, 1)
    json.dump(report, open(os.path.join(out_dir, "changes_with.json"), "w"), indent=1)
    print(json.dumps({"train_pairs": report["train_pairs"], "seconds": report["seconds"],
                      "seeds_hit": [{p: m["hit_at_10"] for p, m in s["validation"].items()} for s in per_seed]}))


if __name__ == "__main__":
    main(sys.argv[1])
