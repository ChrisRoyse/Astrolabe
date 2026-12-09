"""Scores the provenance lens (impersonation guard) against its controls and the pre-registered gate.

Port of the CalyxCash/Poly impersonation guard (paper, the 0.9982 result): a symbol's vector is
scored against the centroid of each module it could belong to; a genuine claim is the symbol's own
module, an impostor claim is a wrong module. The question is whether the who-field tokens let the
lens attribute a held-out symbol to its module better than chance and better than each control.

Systems: the provenance lens (5 seeds), untrained (random weights), shuffled (token bags permuted
across the training records, so the token->label association is broken) and kind-only (the who-field
ablated to direction + kind, the resolver/degree content removed). Every system runs through one
guard code path on one frozen split. The verdict is the one pre-registered in
eval/lens_estate/FORECASTS.md; nothing here moves a threshold.

Deterministic: the split, the impostor draws and the bootstrap all use fixed seeds. The trained
weights and the split are written to the run directory so the measurement can be re-run and
byte-reproduced; a BLAKE2b digest of every weight blob is recorded for the drift gate.
"""
import argparse
import hashlib
import json
import os
import sys
import time

import numpy as np

HOME = os.path.expanduser("~/.cache/astrolabe")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN = os.environ.get("ASTROLABE_LENS_RUN", HOME + "/lenses/run1")
EVID = os.environ.get("ASTROLABE_EVIDENCE", os.path.join(REPO, "evidence"))
SEED = 20261209
SEEDS = 5
BOOT = 10000
EPOCHS = 40
IMPOSTORS = 10
MIN_TRAIN = 2
VAL_FRAC = 0.15
FORECAST = os.path.join(REPO, "eval", "lens_estate", "FORECASTS.md")

sys.path.insert(0, os.path.join(REPO, "train"))
import lens_estate as le


def auc(scores, labels):
    """Mann-Whitney AUC via average ranks (tie-safe). P(score of a genuine claim > an impostor)."""
    scores = np.asarray(scores, dtype=np.float64)
    labels = np.asarray(labels)
    pos = labels == 1
    n_pos = int(pos.sum())
    n_neg = len(labels) - n_pos
    if n_pos == 0 or n_neg == 0:
        return float("nan")
    _uniq, inv, cnt = np.unique(scores, return_inverse=True, return_counts=True)
    csum = np.cumsum(cnt)
    avg_rank = csum - (cnt - 1) / 2.0          # 1-indexed average rank per tied value
    ranks = avg_rank[inv]
    u = ranks[pos].sum() - n_pos * (n_pos + 1) / 2.0
    return float(u / (n_pos * n_neg))


def auc_selftest():
    assert abs(auc([1, 2, 3, 4], [0, 0, 1, 1]) - 1.0) < 1e-12
    assert abs(auc([4, 3, 2, 1], [1, 1, 0, 0]) - 1.0) < 1e-12
    assert abs(auc([1, 2, 3, 4], [1, 0, 0, 1]) - 0.5) < 1e-12
    assert abs(auc([0.5, 0.5, 0.5, 0.5], [1, 0, 1, 0]) - 0.5) < 1e-12   # all ties -> 0.5
    print("auc selftest: ok")


def folder_centroids(v_tr, y_tr, valid):
    """Mean vector per valid folder over the training records. Returns (matrix, position-of-folder)."""
    cents, folders = [], []
    for f in valid:
        cents.append(v_tr[y_tr == f].mean(0))
        folders.append(int(f))
    C = np.stack(cents)
    return C / (np.linalg.norm(C, axis=1, keepdims=True) + 1e-9), folders


def guard_scores(v_held, y_held, C, pos_of, rng_imp):
    """One genuine claim (true-folder centroid) + IMPOSTORS wrong-folder claims per held-out symbol."""
    n, nv = len(y_held), len(pos_of)
    cos = v_held @ C.T                                        # [n, nv]
    col = np.array([pos_of[int(f)] for f in y_held])
    g = cos[np.arange(n), col]
    imp = np.full((n, IMPOSTORS), np.nan)
    allpos = np.arange(nv)
    for i in range(n):
        cand = allpos[allpos != col[i]]
        pick = rng_imp.choice(cand, size=min(IMPOSTORS, len(cand)), replace=False)
        imp[i, :len(pick)] = cos[i, pick]
    return g, imp


def claims_to_auc(g, imp):
    scores = np.concatenate([g, imp[~np.isnan(imp)].ravel()])
    labels = np.concatenate([np.ones(len(g)), np.zeros(len(scores) - len(g))])
    return auc(scores, labels)


def centre(v):
    """Remove the common component (mean direction) and re-normalise. Diagnostic only."""
    z = v - v.mean(0, keepdims=True)
    return z / (np.linalg.norm(z, axis=1, keepdims=True) + 1e-9)


def guard_auc(v, tr_idx, y_tr, ho_idx, y_ho, valid, pos_of):
    """One guard AUC for an embedding matrix v [n, dim]."""
    C, _ = folder_centroids(v[tr_idx], y_tr, valid)
    g, imp = guard_scores(v[ho_idx], y_ho, C, pos_of, np.random.default_rng(SEED + 11))
    return claims_to_auc(g, imp)


def train_variant(X_tr, M_tr, y_tr, X_all, M_all, seed, epochs, do_train):
    """Train (or not) one encoder on the training split; embed every record. Returns v [n, dim]."""
    r = np.random.default_rng(seed)
    enc = le.Encoder(le.n_fields(), r)
    if do_train:
        enc, _ = le.train_lens(enc, X_tr, M_tr, y_tr, r, epochs=epochs)
    v, _, _ = enc.forward(X_all, M_all)
    blob = b"".join(enc.state()[k].astype(np.float16).tobytes()
                    for k in ("W_in", "b_in", "W_out", "b_out"))
    return v, hashlib.blake2b(blob, digest_size=16).hexdigest(), blob


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=EPOCHS)
    ap.add_argument("--seeds", type=int, default=SEEDS)
    ap.add_argument("--boot", type=int, default=BOOT)
    ap.add_argument("--quick", action="store_true", help="tiny settings to smoke-test the path")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        auc_selftest()
        return
    if args.quick:
        args.epochs, args.seeds, args.boot = 6, 2, 200
    t0 = time.time()
    seed_list = [SEED + s for s in range(args.seeds)]

    sym, calls, indeg, outdeg, has_tests, seen = le.load_graph()
    le.index_edges(calls)
    recs, labels, ids = le.build_tokens("provenance", sym, indeg, outdeg, has_tests, seen)
    X, M, y, uniq = le.pack(recs, labels)
    recs_k, _lab_k, _ids_k = le.build_tokens("provenance", sym, indeg, outdeg, has_tests, seen,
                                             kind_only=True)
    X_k, M_k, _yk, _uk = le.pack(recs_k, labels)
    n_folders = len(uniq)
    print(f"records {len(recs)}, folders {n_folders}, train/hold split {1-VAL_FRAC:.2f}/{VAL_FRAC:.2f}",
          flush=True)

    # ---- frozen split (by record), before any score is read ----
    rng_split = np.random.default_rng(SEED)
    perm = rng_split.permutation(len(recs))
    n_tr = int(round((1.0 - VAL_FRAC) * len(recs)))
    tr_idx, ho_idx = perm[:n_tr], perm[n_tr:]
    y_tr = y[tr_idx]
    counts = np.bincount(y_tr, minlength=n_folders)
    valid = np.nonzero(counts >= MIN_TRAIN)[0]
    valid_set = set(int(v) for v in valid)
    ho_valid_mask = np.array([int(f) in valid_set for f in y[ho_idx]])
    ho_idx = ho_idx[ho_valid_mask]
    pos_of = {int(f): j for j, f in enumerate(valid)}
    print(f"train {len(tr_idx)}, held-out valid {len(ho_idx)} over {len(valid)} folders "
          f"({time.time()-t0:.0f}s)", flush=True)

    # ---- token sets for the training variants ----
    X_tr, M_tr = X[tr_idx], M[tr_idx]
    X_tr_k, M_tr_k = X_k[tr_idx], M_k[tr_idx]
    # shuffled: permute token bags within the training records; labels stay put
    rng_sh = np.random.default_rng(SEED + 7)
    p = rng_sh.permutation(len(tr_idx))
    X_tr_sh, M_tr_sh = X_tr[p], M_tr[p]

    variants = {}   # name -> list of (seed -> (v_all, digest, blob))
    for name, (XX, MM, do_train, shuf) in {
            "lens": (X, M, True, False),
            "untrained": (X, M, False, False),
            "shuffled": (X, M, True, True),
            "kind_only": (X_k, M_k, True, False)}.items():
        runs = []
        for sd in seed_list:
            if name == "shuffled":
                v, dg, blob = train_variant(X_tr_sh, M_tr_sh, y_tr, XX, MM, sd, args.epochs, do_train)
            elif name == "kind_only":
                v, dg, blob = train_variant(X_tr_k, M_tr_k, y_tr, XX, MM, sd, args.epochs, do_train)
            else:
                v, dg, blob = train_variant(X_tr, M_tr, y_tr, XX, MM, sd, args.epochs, do_train)
            runs.append((sd, v, dg, blob))
        variants[name] = runs
        print(f"  {name}: {len(runs)} seeds done ({time.time()-t0:.0f}s)", flush=True)

    # ---- guard AUC per seed per variant ----
    results = {}
    per_seed = {}     # name -> {seed: auc}
    claim_cache = {}  # name -> {seed: (g, imp)} for the bootstrap
    for name, runs in variants.items():
        aucs, cache = {}, {}
        for sd, v, dg, blob in runs:
            C, _folders = folder_centroids(v[tr_idx], y_tr, valid)
            g, imp = guard_scores(v[ho_idx], y[ho_idx], C, pos_of,
                                  np.random.default_rng(SEED + 11))
            a = claims_to_auc(g, imp)
            aucs[sd] = a
            cache[sd] = (g, imp)
        per_seed[name] = aucs
        claim_cache[name] = cache
        arr = np.array(list(aucs.values()))
        results[name] = {"seed_aucs": {str(k): round(v, 4) for k, v in aucs.items()},
                         "mean": round(float(arr.mean()), 4),
                         "dispersion": round(float(arr.std()), 4)}
        print(f"  {name}: mean AUC {arr.mean():.4f} (dispersion {arr.std():.4f}) "
              f"seeds {[round(a,3) for a in arr]}", flush=True)

    # ---- additional (NOT pre-registered) reference baselines: where does the signal live? ----
    # The raw who-field bags carry folder signal on their own; a distance-preserving projection
    # inherits it, and centring removes the anisotropy that masks it. Recorded for honesty.
    hm = (X * M[:, :, None]).sum(1) / np.maximum(M.sum(1)[:, None], 1.0)
    auc_bags = guard_auc(hm, tr_idx, y_tr, ho_idx, y[ho_idx], valid, pos_of)
    auc_bags_c = guard_auc(centre(hm), tr_idx, y_tr, ho_idx, y[ho_idx], valid, pos_of)
    lens_c = [guard_auc(centre(v), tr_idx, y_tr, ho_idx, y[ho_idx], valid, pos_of)
              for _sd, v, _dg, _blob in variants["lens"]]
    additional = {"bags_raw": round(auc_bags, 4), "bags_centred": round(auc_bags_c, 4),
                  "lens_centred_mean": round(float(np.mean(lens_c)), 4),
                  "lens_centred_seeds": [round(a, 4) for a in lens_c]}
    print(f"  [additional] bags raw {auc_bags:.4f}, bags centred {auc_bags_c:.4f}, "
          f"lens centred {np.mean(lens_c):.4f}", flush=True)

    # ---- paired bootstrap: lens - control, and CI of the lens mean AUC ----
    rng_b = np.random.default_rng(SEED)
    n_ho = len(ho_idx)
    boot_lens, diffs = [], {c: [] for c in ("untrained", "shuffled", "kind_only")}
    for _ in range(args.boot):
        idx = rng_b.integers(0, n_ho, n_ho)
        lab_g = np.ones(len(idx))
        mean_lens = np.mean([claims_to_auc(claim_cache["lens"][sd][0][idx],
                                           claim_cache["lens"][sd][1][idx]) for sd in seed_list])
        boot_lens.append(mean_lens)
        for c in diffs:
            mean_c = np.mean([claims_to_auc(claim_cache[c][sd][0][idx],
                                            claim_cache[c][sd][1][idx]) for sd in seed_list])
            diffs[c].append(mean_lens - mean_c)
    bl = np.array(boot_lens)
    ci_lens = [float(np.percentile(bl, 2.5)), float(np.percentile(bl, 97.5))]
    ci_diff = {c: [float(np.percentile(np.array(diffs[c]), 2.5)),
                   float(np.percentile(np.array(diffs[c]), 97.5))] for c in diffs}
    print(f"  lens mean-AUC 95% CI [{ci_lens[0]:.4f}, {ci_lens[1]:.4f}]", flush=True)
    for c in diffs:
        print(f"  lens-{c} 95% CI [{ci_diff[c][0]:+.4f}, {ci_diff[c][1]:+.4f}]", flush=True)

    # ---- the pre-registered gate ----
    mean_lens = results["lens"]["mean"]
    disp = results["lens"]["dispersion"]
    best_ctrl = max(("untrained", "shuffled", "kind_only"),
                    key=lambda c: results[c]["mean"])
    beat_best = ci_diff[best_ctrl][0] > 0.0
    if ci_lens[0] > 0.65 and beat_best and disp < 0.05:
        verdict = "met"
    elif ci_lens[1] < 0.60:
        verdict = "missed"
    else:
        verdict = "underpowered"
    print(f"  GATE: lens mean {mean_lens:.4f}, CI [{ci_lens[0]:.4f}, {ci_lens[1]:.4f}], "
          f"dispersion {disp:.4f}, best control {best_ctrl} beat={beat_best} -> {verdict}", flush=True)

    # ---- persist weights + split + evidence ----
    out = os.path.join(RUN, "provenance_guard")
    os.makedirs(out, exist_ok=True)
    weight_digests = {}
    for name, runs in variants.items():
        for sd, _v, dg, blob in runs:
            with open(os.path.join(out, f"{name}_s{sd}.bin"), "wb") as f:
                f.write(blob)
            weight_digests[f"{name}_s{sd}"] = dg
    split_digest = le.digest(*[int(i) for i in ho_idx[:200]], len(ho_idx))
    evidence = {
        "forecast": os.path.relpath(FORECAST, REPO).replace("\\", "/"),
        "lens": "provenance", "project": le.PROJECT, "config": {
            "epochs": args.epochs, "seeds": args.seeds, "boot": args.boot, "tau": le.TAU,
            "lr": le.LR, "dim": le.DIM, "impostors": IMPOSTORS, "min_train": MIN_TRAIN,
            "val_frac": VAL_FRAC},
        "split": {"n_train": int(len(tr_idx)), "n_held_valid": int(len(ho_idx)),
                  "n_folders_valid": int(len(valid)), "held_digest": split_digest},
        "guard": {name: results[name] for name in results},
        "ci_lens_mean_auc": [round(ci_lens[0], 4), round(ci_lens[1], 4)],
        "ci_lens_minus_control": {c: [round(ci_diff[c][0], 4), round(ci_diff[c][1], 4)]
                                  for c in ci_diff},
        "best_control": best_ctrl,
        "additional_baselines_not_preregistered": additional,
        "gate": {"verdict": verdict, "thresholds": {"admit_ci_lower": 0.65, "refuse_ci_upper": 0.60,
                                                    "dispersion": 0.05}},
        "weight_blake2b": weight_digests,
        "seconds": round(time.time() - t0, 1),
    }
    os.makedirs(EVID, exist_ok=True)
    epath = os.path.join(EVID, "m5-lens-estate-provenance.json")
    with open(epath, "w") as f:
        json.dump(evidence, f, indent=1)
    print(f"evidence -> {epath} ({time.time()-t0:.0f}s)", flush=True)


if __name__ == "__main__":
    main()