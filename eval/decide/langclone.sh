#!/bin/bash
# #1185 layer-2 data: clone the language corpus (eval/decide/langcorpus.json) shallow to D:,
# record each commit, and index it with the given Astrolabe build as lang-<split>-<name>.
# Usage: bash eval/decide/langclone.sh <astrolabe.exe>
set -u
EXE=$1
ROOT=/d/astrolabe-corpus
mkdir -p $ROOT
LOG=$ROOT/index.log
python - <<'EOF' > $ROOT/list.txt
import json
for r in json.load(open("C:/code/Astrolabe/eval/decide/langcorpus.json"))["repos"]:
    print(r["lang"], "train", r["train"])
    print(r["lang"], "test", r["test"])
EOF
while read -r lang split slug; do
  slug=${slug%$'\r'}
  name=$(echo "$slug" | tr '/' '-' | tr 'A-Z' 'a-z')
  dir=$ROOT/$name
  if [ ! -d "$dir/.git" ]; then
    git clone -q --depth 1 "https://github.com/$slug.git" "$dir" || { echo "$lang $split $slug clone-failed" >> $LOG; continue; }
  fi
  sha=$(git -C "$dir" rev-parse HEAD)
  proj="lang-$split-$name"
  if [ -f "$HOME/.cache/astrolabe/base/$proj.db" ]; then
    echo "$lang $split $slug $sha $proj already" >> $LOG; continue
  fi
  start=$(date +%s)
  out=$("$EXE" index "$(cygpath -w "$dir")" --name "$proj" 2>&1 | tail -1)
  echo "$lang $split $slug $sha $proj $(( $(date +%s) - start ))s $out" >> $LOG
done < $ROOT/list.txt
echo done >> $LOG
