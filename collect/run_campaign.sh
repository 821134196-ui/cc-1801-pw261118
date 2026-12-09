#!/usr/bin/env bash
# run_campaign.sh -- reproducible acquisition entry point for the lab-03 fixture.
#
# Usage: run_campaign.sh [N]        (N = repetitions per mode, default 8)
# Env:   ELF=<path to lab-03.elf>   (default: <repo>/.task-inputs/lab-03.elf)
#
# Why repetitions: every run draws fresh samples from getrandom(), so the VALUES
# differ run to run; the CONFIRM/READ/END structure is fixed per mode.  Reps let
# the analyst separate structural facts from coincidences.
#
# Output (under <repo>/evidence/):
#   sealed_evidence.txt   one self-contained bundle: manifest header + every run
#                         (raw event records + the fixture's own terminal text).
#                         This is the evidence of record, <= 48 KiB.
#   seal.sha256           sha256 of sealed_evidence.txt (integrity seal).
#   manifest.tsv          provenance summary.
#
# Per-run working files are written to a private temp dir and removed; the
# evidence directory holds only the sealed bundle, its seal and the manifest.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
ELF=${ELF:-$ROOT/.task-inputs/lab-03.elf}
N=${1:-8}
MODES="normal edge early default"

[[ -f "$ELF" ]] || { echo "missing fixture: $ELF" >&2; exit 1; }
if [[ ! -x "$HERE/lab_collect" ]]; then
  echo "building collector..." >&2
  gcc -O2 -Wall -Wextra "$HERE/lab_collect.c" -o "$HERE/lab_collect"
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
OUT="$ROOT/evidence"
mkdir -p "$OUT"

run_one(){ # mode rep -> WORK/<mode>_<rep>.ev and .term
  local m="$1" rep="$2" arg
  [[ "$m" == default ]] && arg='-' || arg="$m"
  timeout 20 "$HERE/lab_collect" "$ELF" "$arg" "$WORK/${m}_${rep}.ev" \
    || { echo "collector failed: $m rep $rep" >&2; exit 1; }
}
for m in $MODES; do for rep in $(seq 1 "$N"); do run_one "$m" "$rep"; done; done

ELF_SHA=$(sha256sum "$ELF" | awk '{print $1}')
CSRC_SHA=$(sha256sum "$HERE/lab_collect.c" | awk '{print $1}')
CBIN_SHA=$(sha256sum "$HERE/lab_collect" | awk '{print $1}')
UTCNOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)

BUNDLE="$OUT/sealed_evidence.txt"
{
  echo "# lab-03 SEALED EVIDENCE BUNDLE"
  echo "# seal_version=1"
  echo "# elf_sha256=$ELF_SHA"
  echo "# collector_src_sha256=$CSRC_SHA"
  echo "# collector_bin_sha256=$CBIN_SHA"
  echo "# reps_per_mode=$N"
  echo "# modes=$(echo $MODES | tr ' ' ',')"
  echo "# generated_utc=$UTCNOW"
  echo "# format: RUN <name> then raw event records, then TERM <name>|<terminal text>"
  for m in $MODES; do
    for rep in $(seq 1 "$N"); do
      name="${m}_${rep}"
      echo "RUN $name"
      cat "$WORK/${name}.ev"
      printf 'TERM %s|%s\n' "$name" "$(cat "$WORK/${name}.ev.term" 2>/dev/null | tr -d '\n')"
    done
  done
} > "$BUNDLE"

# --- optional natural-collision appendix -------------------------------------
# 'normal' mode draws independent a,b in [100,999]; a==b happens ~0.1% of runs.
# When COLLISION_N>0 we keep searching until we have that many REAL normal runs
# whose two channels coincidentally carry the SAME value.  These are the
# "readings that may happen to coincide" -- they must NOT be called duplicate
# confirmations.  Sealed alongside the main corpus.
COLLISION_N=${COLLISION_N:-0}
COLL_FOUND=0
if (( COLLISION_N > 0 )); then
  got=0; tries=0
  echo "searching for $COLLISION_N natural collisions in normal mode..." >&2
  while (( got < COLLISION_N && tries < 4000 )); do
    tries=$((tries+1))
    cf="$WORK/coll_$tries.ev"
    timeout 20 "$HERE/lab_collect" "$ELF" normal "$cf" >/dev/null 2>&1 || continue
    a=$(sed -n 's/.*V|P|[0-9]*|TAP|s=1 ph=0 id=1 ep=0 act=READ smp=\([0-9]*\).*/\1/p' "$cf" | head -1)
    c=$(sed -n 's/.*V|C|[0-9]*|TAP|s=2 ph=0 id=1 ep=0 act=READ smp=\([0-9]*\).*/\1/p' "$cf" | head -1)
    if [[ -n "$a" && "$a" == "$c" ]]; then
      got=$((got+1))
      cp "$cf" "$WORK/collision_${got}.ev"
      cp "$cf.term" "$WORK/collision_${got}.ev.term" 2>/dev/null || true
    fi
    rm -f "$cf" "$cf.term"
  done
  COLL_FOUND=$got
  if (( got < COLLISION_N )); then
    echo "only found $got/$COLLISION_N collisions in $tries tries" >&2
  fi
  {
    echo "# collision_runs=$got"
    echo "# APPENDIX: NATURAL COLLISIONS (normal mode, a==b by chance)"
    echo "# count=$got searches=$tries"
    for c in $(seq 1 "$got"); do
      echo "RUN collision_$c"
      cat "$WORK/collision_${c}.ev"
      printf 'TERM collision_%s|%s\n' "$c" "$(cat "$WORK/collision_${c}.ev.term" 2>/dev/null | tr -d '\n')"
    done
  } >> "$BUNDLE"
fi

# declare the actual appendix size even when none was requested
if (( COLL_FOUND == 0 )) && (( COLLISION_N == 0 )); then
  echo "# collision_runs=0" >> "$BUNDLE"
fi

# close the bundle, then seal it ONCE (main corpus + appendix together)
echo "# END BUNDLE" >> "$BUNDLE"
BSIZE=$(wc -c < "$BUNDLE")
LIMIT=49152
if (( BSIZE > LIMIT )); then
  echo "sealed evidence is $BSIZE bytes, exceeds the $LIMIT-byte (48 KiB) cap; reduce N or COLLISION_N" >&2
  exit 1
fi
sha256sum "$BUNDLE" | awk '{print $1}' > "$OUT/seal.sha256"
{
  printf 'key\tvalue\n'
  printf 'elf_sha256\t%s\n' "$ELF_SHA"
  printf 'collector_src_sha256\t%s\n' "$CSRC_SHA"
  printf 'collector_bin_sha256\t%s\n' "$CBIN_SHA"
  printf 'reps_per_mode\t%s\n' "$N"
  printf 'modes\t%s\n' "$(echo $MODES | tr ' ' ',')"
  printf 'collision_runs\t%s\n' "$COLL_FOUND"
  printf 'generated_utc\t%s\n' "$UTCNOW"
  printf 'sealed_evidence_sha256\t%s\n' "$(cat "$OUT/seal.sha256")"
  printf 'sealed_evidence_bytes\t%s\n' "$(wc -c < "$BUNDLE")"
} > "$OUT/manifest.tsv"

