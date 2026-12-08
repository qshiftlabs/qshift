#!/usr/bin/env bash
# Scores qshift against the weak cipher (CWE-327) and weak hash (CWE-328) test cases of the
# OWASP Benchmark for Java v1.2, using its published answer key (expectedresults-1.2.csv).
# Usage: scripts/owasp-benchmark.sh [path to qshift]   (default: go run ./cmd/qshift)
set -euo pipefail
qs="${1:-}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git clone -q --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava "$work/bench"
if [ -z "$qs" ]; then
  go build -o "$work/qshift" ./cmd/qshift
  qs="$work/qshift"
fi
"$qs" scan "$work/bench" --no-default-ignores --no-dependencies --no-config --json "$work/result.json" >/dev/null || true
python3 - "$work/result.json" "$work/bench/expectedresults-1.2.csv" <<'PY'
import collections, csv, json, os, sys
res = json.load(open(sys.argv[1]))
cats = {"java-weak-cipher": "crypto", "java-config-weak-cipher": "crypto", "java-weak-hash": "hash", "java-config-weak-hash": "hash"}
hits = collections.defaultdict(set)
for f in res["findings"]:
    if f["ruleId"] in cats:
        hits[os.path.basename(f["location"]["path"])[:-5]].add(cats[f["ruleId"]])
print(f"qshift {res['version']}, OWASP Benchmark for Java 1.2")
for cat, name in (("crypto", "weak cipher (CWE-327)"), ("hash", "weak hash (CWE-328)")):
    tp = fp = fn = tn = 0
    for row in csv.reader(open(sys.argv[2])):
        if row[0].startswith("#") or row[1] != cat:
            continue
        found, real = cat in hits[row[0]], row[2] == "true"
        tp += found and real; fn += real and not found; fp += found and not real; tn += not found and not real
    print(f"{name}: {tp + fn} vulnerable, {fp + tn} safe test cases; found {tp}, missed {fn}, false alarms {fp}; "
          f"precision {100 * tp / max(1, tp + fp):.0f}%, recall {100 * tp / max(1, tp + fn):.0f}%")
PY
