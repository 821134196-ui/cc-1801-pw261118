#!/usr/bin/env bash
# run_all.sh -- one-command reproduction of the whole lab-03 deliverable.
#
#   ./run_all.sh          # default 8 reps/mode
#   ./run_all.sh 16       # more reps (bigger evidence; must stay <= 48 KiB)
#
# Stages: acquire (sealed bundle) -> analyze -> render report -> independent verify.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
N=${1:-8}
echo "== [1/4] acquire =="
"$ROOT/collect/run_campaign.sh" "$N"
echo "== [2/4] analyze =="
python3 -I "$ROOT/analyze/analyze.py" "$ROOT/evidence/sealed_evidence.txt" "$ROOT/report/adjudication.json"
echo "== [3/4] report =="
python3 -I "$ROOT/analyze/make_report.py" "$ROOT"
echo "== [4/4] verify (independent) =="
python3 -I "$ROOT/verify/verify.py" "$ROOT"
