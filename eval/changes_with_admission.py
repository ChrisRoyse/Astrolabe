"""changes-with lens admission on held-out qual-tokio (issue #1179).

The lens is trained on corpus repositories only (train/changes_with.py); qual-tokio is
never read during training. This script scores the frozen weights on tokio's recent
commits, split into a **scarce** stratum (the query file has no recorded co-change with
any file the commit touches — the exact view is empty by construction) and a recorded
stratum. Systems: the five-seed lens ensemble, untrained, shuffled, recorded co-change
streamed so it only sees commits strictly before each query, same-folder ranking, and
trigram Jaccard. Every weight hash is verified against the training report before use.

The verdict follows eval/changes_with/FORECASTS.md exactly; the forecast file's sha256
is recorded in the evidence. Nothing here may move a threshold.

Usage: python eval/changes_with_admission.py <out.json>
"""
import hashlib
import json
import os
import sys
import time
from collections import defaultdict

import numpy as np

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "train"))
import changes_with as cw  # noqa: E402  (one tokenizer, one set of constants)

HOME = cw.HOME
LENS_DIR = os.path.join(HOME, "lenses", "run1")
FORECASTS = os.path.join(REPO, "eval", "changes_with", "FORECASTS.md")
N_RECENT = 600
BOOT = 10000
BOOT_SEED = 20261209
RRF_K = 60
SYSTEMS = ("lens", "untrained", "shuffled", "exact", "folder", "trigram")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_tables(report):
    """Every table verified against the sha256 pinned in the training report."""
    tables = {}
    for s in range(cw.SEEDS):
        blob = open(os.path.join(LENS_DIR, f"changes_with_s{s}.i8"), "rb").read()
        if hashlib.sha256(blob).hexdigest() != report["seeds"][s]["weights"]["sha256"]:
            raise SystemExit(f"LENS_ENCODE_DRIFT: seed {s} hash mismatch")
        tables[f"s{s}"] = np.frombuffer(blob, dtype=np.int8).reshape(cw.BUCKETS, cw.DIM).astype(np.float32)
    for name, key in (("untrained", "weights_untrained"), ("shuffled", "weights_shuffled")):
        blob = open(os.path.join(LENS_DIR, f"changes_with_{name}.i8"), "rb").read()
        if hashlib.sha256(blob).hexdigest() != report[key]["sha256"]:
            raise SystemExit(f"LENS_ENCODE_DRIFT: {name} hash mismatch")
        tables[name] = np.frombuffer(blob, dtype=np.int8).reshape(cw.BUCKETS, cw.DIM).astype(np.float32)
    return tables


def tokio_data():
    """Symbols, tokens, files, resolver neighbours, commit classes, chronological commits."""
    base = cw.open_ro(os.path.join(HOME, "base", "qual-tokio.db"))
    side = cw.open_ro(os.path.join(HOME, "side", "qual-tokio.astro.db"))
    ph = ",".join("?" * len(cw.SYM_LABELS))
    syms = {}
    for nid, fp, label, qn in base.execute(
            f"select id, file_path, label, qualified_name from nodes where project=? and label in ({ph})",
            ("qual-tokio", *cw.SYM_LABELS)):
        syms[nid] = (fp, label, qn or "")
    neighbours = {nid: set() for nid in syms}
    for src, dst, props in base.execute(
            "select source_id, target_id, properties from edges where project=? and type='CALLS'", ("qual-tokio",)):
        try:
            st = json.loads(props or "{}").get("strategy", "")
        except Exception:
            st = ""
        if st in cw.FACT_STRATEGIES:
            neighbours.setdefault(src, set()).add(dst)
            neighbours.setdefault(dst, set()).add(src)
    fclasses = {}
    for path, cls in side.execute(
            "select h.path, c.class from touches t join hfiles h on h.id=t.file_id join commits c on c.id=t.commit_id"):
        fclasses.setdefault(path, set()).add(cls)
    times = {cid: t for cid, t in side.execute("select id, commit_time from commits")}
    fid2path = {i: p for i, p in side.execute("select id, path from hfiles")}
    base.close()
    ids, file_of = {}, {}
    for nid, (fp, label, qn) in syms.items():
        qnames = [syms[m][2] or syms[m][0] for m in neighbours.get(nid, ()) if m in syms]
        ids[nid] = cw.symbol_tokens(fp, label, fclasses.get(fp, set()), qnames)
        file_of[nid] = fp
    byfile = {}
    for nid, fp in file_of.items():
        byfile.setdefault(fp, []).append(nid)
    commits = []
    for cid, fids in side.execute("select commit_id, group_concat(file_id) from touches group by commit_id"):
        paths = sorted({fid2path.get(int(f)) for f in str(fids).split(",") if fid2path.get(int(f))})
        files = [p for p in paths if p in byfile]
        if 2 <= len(files) <= cw.MAX_FILES and cid in times:
            commits.append((times[cid], int(cid), files))
    commits.sort()
    side.close()
    return syms, ids, file_of, byfile, commits


def token_digest(ids, syms):
    """blake2b over the sorted packed token table — re-derived from base and sidecar
    through the same tokenizer the trainer used."""
    h = hashlib.blake2b(digest_size=32)
    for nid in sorted(syms):
        h.update(str(nid).encode())
        h.update(np.array(ids[nid], dtype=np.int64).tobytes())
    return h.hexdigest()


def build_queries(byfile, commits, n_recent):
    """One chronological pass. Returns queries with stratum labels and the exact-view
    ranking computed from co-change recorded strictly before each query commit."""
    recent_ids = {c[1] for c in commits[-n_recent:]}
    pair_count = defaultdict(int)
    queries = []
    for t, cid, files in commits:
        if cid in recent_ids:
            qfile = files[0]
            partner_files = files[1:]
            recorded = any(pair_count.get((qfile, f), 0) or pair_count.get((f, qfile), 0)
                           for f in partner_files)
            counts = {}
            for f in partner_files:
                c = pair_count.get((qfile, f), 0) or pair_count.get((f, qfile), 0)
                if c:
                    counts[f] = c
            qsymbols = sorted(byfile[qfile])
            queries.append({"cid": cid, "qfile": qfile, "qsym": qsymbols[0],
                            "partners": {n for f in partner_files for n in byfile[f]},
                            "recorded": recorded, "counts": dict(counts)})
        for i in range(len(files)):
            for j in range(i + 1, len(files)):
                key = (files[i], files[j]) if files[i] < files[j] else (files[j], files[i])
                pair_count[key] += 1
    return queries


def trigrams(text):
    t = "  " + text.lower() + "  "
    return {t[i:i + 3] for i in range(len(t) - 2)}


def order_by(vec, names, qnames):
    """Deterministic ranking: score desc, then qname asc. `vec` is indexed by position."""
    idx = sorted(range(len(names)), key=lambda i: (-float(vec[i]), qnames[names[i]]))
    return [names[i] for i in idx]


def metrics_for(rankings, queries, stratum):
    hit = prec = mrr = 0.0
    n = 0
    per_query_hit = []
    for qi, q in enumerate(queries):
        if q["recorded"] != (stratum == "recorded"):
            continue
        rank = rankings[qi]
        partners = q["partners"]
        hits = sum(1 for s in rank[:10] if s in partners)
        per_query_hit.append(1.0 if hits else 0.0)
        hit += 1.0 if hits else 0.0
        prec += hits / 10.0
        best = next((pos + 1 for pos, s in enumerate(rank) if s in partners), None)
        mrr += 1.0 / best if best else 0.0
        n += 1
    return {"n": n, "hit_at_10": round(hit / max(n, 1), 4),
            "precision_at_10": round(prec / max(n, 1), 4), "mrr": round(mrr / max(n, 1), 4)}, per_query_hit


def bootstrap_ci(diffs, rng):
    arr = np.array(diffs)
    n = len(arr)
    means = arr[rng.integers(0, n, (BOOT, n))].mean(1)
    return [round(float(np.percentile(means, 2.5)), 4), round(float(np.percentile(means, 97.5)), 4)]


def main(out_path):
    t0 = time.time()
    report = json.load(open(os.path.join(LENS_DIR, "changes_with.json")))
    tables = load_tables(report)
    syms, ids, file_of, byfile, commits = tokio_data()
    names = sorted(syms)
    pos = {n: i for i, n in enumerate(names)}
    qnames = {n: syms[n][2] for n in names}
    digest = token_digest(ids, syms)

    # document embeddings; the ensemble is the mean of the five seeds' normalised rows
    docs = {k: cw.docs_of(t, ids, names) for k, t in tables.items()}
    for k in docs:
        docs[k] /= np.maximum(np.linalg.norm(docs[k], axis=1, keepdims=True), 1e-9)
    ens = sum(docs[f"s{s}"] for s in range(cw.SEEDS)) / cw.SEEDS
    ens /= np.maximum(np.linalg.norm(ens, axis=1, keepdims=True), 1e-9)
    docs["lens"] = ens

    queries = build_queries(byfile, commits, N_RECENT)
    n_scarce = sum(1 for q in queries if not q["recorded"])
    print(f"queries: {len(queries)} scarce {n_scarce} recorded {len(queries) - n_scarce}", flush=True)

    # per-query mask of the query file's symbols (excluded from every candidate set)
    file_pos = defaultdict(list)
    for n in names:
        file_pos[file_of[n]].append(pos[n])
    tri_cache = {n: trigrams(qnames[n] + " " + file_of[n]) for n in names}

    rankings = {k: [None] * len(queries) for k in SYSTEMS}
    lens_scores = {f"s{s}": None for s in range(cw.SEEDS)}
    for qi, q in enumerate(queries):
        qsym, qfile = q["qsym"], q["qfile"]
        mask_idx = file_pos[qfile]
        # lens systems: one matmul over all names, query-file symbols masked out
        for k in ("lens", "untrained", "shuffled"):
            if k == "lens":
                qv = sum(cw.queries_of(tables[f"s{s}"], ids, [qsym])[0] for s in range(cw.SEEDS)) / cw.SEEDS
                qv /= max(np.linalg.norm(qv), 1e-9)
                vec = ens @ qv
            else:
                qv = cw.queries_of(tables[k], ids, [qsym])[0]
                vec = docs[k] @ qv
            vec[mask_idx] = -np.inf
            rankings[k][qi] = order_by(vec, names, qnames)
        # exact: symbols in files with a prior co-record, by count desc then name
        counts = q["counts"]
        cand = [n for n in names if file_of[n] in counts]
        rankings["exact"][qi] = sorted(cand, key=lambda n: (-counts[file_of[n]], qnames[n]))
        # folder and trigram rank the same candidate set: every symbol outside the query file
        cand = [n for n in names if file_of[n] != qfile]
        qsegs = qfile.split("/")
        def folder_key(n, qsegs=qsegs):
            segs = file_of[n].split("/")
            p = 0
            for a, b in zip(qsegs, segs):
                if a != b:
                    break
                p += 1
            return (-p, qnames[n])
        rankings["folder"][qi] = sorted(cand, key=folder_key)
        # trigram: Jaccard desc, then name
        qt = tri_cache[qsym]
        def tri_key(n, qt=qt):
            inter = len(qt & tri_cache[n])
            return (-inter / max(len(qt | tri_cache[n]), 1), qnames[n])
        rankings["trigram"][qi] = sorted(cand, key=tri_key)

    out = {"lens": "changes-with", "issue": 1179, "repo": "qual-tokio",
           "forecast_sha256": sha256_file(FORECASTS),
           "token_digest": digest, "n_queries": len(queries),
           "n_scarce": n_scarce, "n_recorded": len(queries) - n_scarce,
           "weights": {f"s{s}": report["seeds"][s]["weights"]["sha256"] for s in range(cw.SEEDS)},
           "systems": {}}
    rng = np.random.default_rng(BOOT_SEED)
    hit_vecs = {}
    for k in SYSTEMS:
        for stratum in ("scarce", "recorded"):
            m, hv = metrics_for(rankings[k], queries, stratum)
            out["systems"][k + "/" + stratum] = m
            if stratum == "scarce":
                hit_vecs[k] = hv
    out["bootstrap_scarce_hit"] = {}
    for base in ("folder", "trigram", "untrained", "shuffled", "exact"):
        diffs = [a - b for a, b in zip(hit_vecs["lens"], hit_vecs[base])]
        out["bootstrap_scarce_hit"]["lens_minus_" + base] = bootstrap_ci(diffs, rng)

    # per-seed variance on the scarce stratum (vectorised)
    per_seed_hit = {}
    for s in range(cw.SEEDS):
        rk = [None] * len(queries)
        for qi, q in enumerate(queries):
            qv = cw.queries_of(tables[f"s{s}"], ids, [q["qsym"]])[0]
            vec = docs[f"s{s}"] @ qv
            vec[file_pos[q["qfile"]]] = -np.inf
            rk[qi] = order_by(vec, names, qnames)
        m, _ = metrics_for(rk, queries, "scarce")
        per_seed_hit[str(report["seeds"][s]["seed"])] = m["hit_at_10"]
    out["per_seed_scarce_hit"] = per_seed_hit
    out["seed_dispersion"] = round(max(per_seed_hit.values()) - min(per_seed_hit.values()), 4)

    # calibration on the scarce stratum: the pooled cutoff — one jointly-trained table,
    # so one calibration curve. Per-repo calibratability is reported as a finding.
    cal = report["calibration"]
    cut = cal["pooled"]["cutoff"]
    ans_hits = ans_tot = silent = 0
    for q in queries:
        if q["recorded"]:
            continue
        qv = sum(cw.queries_of(tables[f"s{s}"], ids, [q["qsym"]])[0] for s in range(cw.SEEDS)) / cw.SEEDS
        qv /= max(np.linalg.norm(qv), 1e-9)
        scores = ens @ qv
        above = [names[i] for i in range(len(names))
                 if scores[i] >= cut and file_of[names[i]] != q["qfile"]]
        if not above:
            silent += 1
            continue
        ans_tot += len(above)
        ans_hits += sum(1 for n in above if n in q["partners"])
    out["calibration"] = {"cutoff_used": cut, "pooled_training": cal["pooled"],
                          "per_repo_calibratable": {p: c["calibratable"] for p, c in cal["per_repo"].items()},
                          "answered_precision": round(ans_hits / max(ans_tot, 1), 4),
                          "answered_total": ans_tot, "silent_queries": silent,
                          "scarce_queries": n_scarce}

    # fusion on the recorded stratum: RRF(exact, lens) vs exact alone
    ex_hit = fu_hit = 0.0
    n_rec = 0
    n_all = len(names)
    for qi, q in enumerate(queries):
        if not q["recorded"]:
            continue
        n_rec += 1
        ex_rank, le_rank = rankings["exact"][qi], rankings["lens"][qi]
        ex_pos = {n: i for i, n in enumerate(ex_rank)}
        le_pos = {n: i for i, n in enumerate(le_rank)}
        partners = q["partners"]
        ex_top = {n for n in ex_rank[:10] if n in partners}
        rrf = sorted(names, key=lambda n: (-(1.0 / (RRF_K + ex_pos.get(n, n_all + 1))
                                            + 1.0 / (RRF_K + le_pos.get(n, n_all + 1))), qnames[n]))
        fu_top = {n for n in rrf[:10] if n in partners}
        ex_hit += 1.0 if ex_top else 0.0
        fu_hit += 1.0 if fu_top else 0.0
    out["fusion_recorded"] = {"n": n_rec, "exact_hit": round(ex_hit / max(n_rec, 1), 4),
                              "rrf_hit": round(fu_hit / max(n_rec, 1), 4)}

    # verdict per FORECASTS.md — thresholds live there, not here
    ci = out["bootstrap_scarce_hit"]
    cal_p = out["calibration"]["answered_precision"]
    reasons = []
    if ci["lens_minus_folder"][0] <= 0:
        reasons.append("lens does not beat folder with CI lower > 0")
    if ci["lens_minus_trigram"][0] <= 0:
        reasons.append("lens does not beat trigram with CI lower > 0")
    if ci["lens_minus_untrained"][0] <= 0:
        reasons.append("lens does not beat untrained with CI lower > 0")
    if ci["lens_minus_shuffled"][0] <= 0:
        reasons.append("lens does not beat shuffled with CI lower > 0")
    if cal_p < 0.85:
        reasons.append(f"calibration precision {cal_p} < 0.85")
    if out["seed_dispersion"] >= 0.10:
        reasons.append(f"seed dispersion {out['seed_dispersion']} >= 0.10 margin")
    refused = False
    if ci["lens_minus_folder"][1] < 0:
        refused = True
        reasons.append("lens significantly worse than folder (CI upper < 0)")
    for base in ("untrained", "shuffled", "trigram", "exact"):
        if ci.get("lens_minus_" + base) and ci["lens_minus_" + base][1] < 0 and \
                out["systems"][base + "/scarce"]["hit_at_10"] > out["systems"]["lens/scarce"]["hit_at_10"]:
            refused = True
            reasons.append(f"control {base} beats lens on scarce hit@10")
    if cal_p < 0.70:
        refused = True
        reasons.append(f"calibration precision {cal_p} < 0.70")
    out["verdict"] = "refused" if refused else ("admitted" if not reasons else "underpowered")
    out["verdict_reasons"] = reasons
    out["seconds"] = round(time.time() - t0, 1)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    json.dump(out, open(out_path, "w"), indent=1)
    print(json.dumps({"verdict": out["verdict"], "reasons": reasons,
                      "scarce": {k: out["systems"][k + "/scarce"] for k in SYSTEMS},
                      "bootstrap": ci, "calibration": out["calibration"],
                      "fusion": out["fusion_recorded"], "seed_dispersion": out["seed_dispersion"],
                      "seconds": out["seconds"]}, indent=1))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "evidence", "m5-changes-with-pilot.json"))
