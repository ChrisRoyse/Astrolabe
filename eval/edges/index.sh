#!/usr/bin/env bash
# Make a SCIP index for each named project with its language's indexer (#1185 W5.1), then measure
# its call edges with precision.py. Indexes go to ~/.cache/astrolabe/scip/<project>.scip; results
# are appended to ~/.cache/astrolabe/scip/precision.jsonl.
#   bash eval/edges/index.sh <project>:<go|ts|py|rs> ...
set -u
T=~/.cache/astrolabe/tools; O=~/.cache/astrolabe/scip; mkdir -p "$O"
HERE=$(cd "$(dirname "$0")" && pwd)
for spec in "$@"; do
  p=${spec%%:*}; lang=${spec##*:}
  root=$(python -c "import sqlite3,os,sys; c=sqlite3.connect(os.path.expanduser('~/.cache/astrolabe/base/'+sys.argv[1]+'.db')); print(c.execute(\"select root_path from projects where root_path<>'' limit 1\").fetchone()[0])" "$p")
  out=$(cygpath -w "$O/$p.scip")
  if [ ! -s "$O/$p.scip" ]; then
    start=$(date +%s)
    case $lang in
      go) (cd "$root" && "$T/bin/scip-go.exe" --output "$out" >/dev/null 2>&1) ;;
      ts) (cd "$root" && "$T/npm/node_modules/.bin/scip-typescript.cmd" index --infer-tsconfig --output "$out" >/dev/null 2>&1) ;;
      py) (cd "$root" && "$T/npm/node_modules/.bin/scip-python.cmd" index . --project-name "$p" --output "$out" >/dev/null 2>&1) ;;
      rs) (cd "$root" && "$T/bin/rust-analyzer.exe" scip . --output "$out" >/dev/null 2>&1) ;;
    esac
    echo "$p $lang indexed in $(( $(date +%s) - start ))s size $(stat -c %s "$O/$p.scip" 2>/dev/null || echo 0)"
  fi
  if [ -s "$O/$p.scip" ]; then
    python "$HERE/precision.py" "$p" "$out" --sample 3000 | python -c "import json,sys; r=json.load(sys.stdin); r['lang']=sys.argv[1]; print(json.dumps(r))" "$lang" | tee -a "$O/precision.jsonl"
  else
    echo "$p $lang: no index made"
  fi
done
