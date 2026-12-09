#!/usr/bin/env python3
"""analyze.py -- reconstruct reads/confirmations from the SEALED lab-03 bundle
and adjudicate the three distinct failure signatures.

Input  : evidence/sealed_evidence.txt  (self-contained; no live process needed)
Output : report/adjudication.json      (deterministic; depends only on the bundle)

Bundle format (written by collect/run_campaign.sh):
  #  header comments (seal_version, elf_sha256, ...)
  RUN <name>
  <raw event records from collect/lab_collect>
  TERM <name>|<fixture terminal text>

Raw record grammar:
  M|mode=..|orig=..|pub=..|cur=..
  D|role|chk=..|rfd=..|wfd=..
  F|role|child=..
  V|role|lseq|TAP|s=.. ph=.. id=.. ep=.. act=NAME smp=..
  V|role|lseq|SYS|ch=.. dir=.. op=R|W val=..
  X|role|lseq|code=..|sig=..
Role P = fixture parent (station 1), C = forked child (station 2).  lseq is a
per-process monotonic counter, so each process's reads/confirms/wire traffic
are recovered in true program order.

Signatures (kept strictly separate):
  duplicate_confirmation  a CONFIRM tick with the same (station, local_id)
                          appears more than once in one process -- the SAME
                          logical confirmation re-emitted.  Keyed on the
                          repeated (station,id) CONFIRM tick, not on value.
  equal_readings          two distinct READs carry the same `sample`.
                          cross_channel: P's own first READ and C's own first
                          READ coincide (two stations, one number).
                          intra_process: one process reads a second local_id
                          whose value equals the first (edge's late READ id=2).
                          Distinct readings that coincide; NOT duplicate confirms.
  early_end               a process exits non-zero without ever emitting END --
                          the terminal still prints "trial ended" because the
                          parent's clean-exit check passes, but the END
                          observation is missing.
"""
import sys, json, os
from collections import defaultdict

def parse_bundle(path):
    meta = {}
    runs = []            # list of dicts: {name, recs, term}
    cur = None
    for ln in open(path):
        ln = ln.rstrip("\n")
        if not ln:
            continue
        if ln.startswith("#"):
            body = ln[1:].strip()
            if "=" in body and not body.startswith(("END BUNDLE",)):
                k, _, v = body.partition("=")
                if k in ("seal_version", "elf_sha256", "collector_src_sha256",
                         "collector_bin_sha256", "reps_per_mode", "modes",
                         "generated_utc"):
                    meta[k] = v
            continue
        f = ln.split("|")
        if ln.startswith("RUN "):
            cur = {"name": ln[4:].strip(), "recs": [], "term": None}
            runs.append(cur)
        elif ln.startswith("TERM "):
            if cur is not None:
                _, _, txt = ln[5:].partition("|")
                cur["term"] = txt
        elif cur is not None and f[0] in ("M", "D", "F", "V", "X"):
            cur["recs"].append(ln)
    return meta, runs

def split_records(recs):
    procs = defaultdict(list)
    meta = {}
    for ln in recs:
        f = ln.split("|")
        if f[0] == "M":
            for kv in f[1:]:
                k, _, v = kv.partition("="); meta[k] = v
        elif f[0] == "V":
            role, lseq, kind, rest = f[1], int(f[2]), f[3], f[4]
            d = {"lseq": lseq, "kind": kind}
            for kv in rest.split(" "):
                k, _, v = kv.partition("="); d[k] = v
            if kind == "TAP":
                for k in ("s", "ph", "id", "ep", "smp"):
                    if k in d: d[k] = int(d[k])
            elif kind == "SYS" and "val" in d:
                d["val"] = int(d["val"])
            procs[role].append(d)
        elif f[0] == "X":
            d = {"lseq": int(f[2]), "kind": "EXIT"}
            for kv in "|".join(f[3:]).split("|"):
                k, _, v = kv.partition("="); d[k] = int(v)
            procs[f[1]].append(d)
    for r in procs:
        procs[r].sort(key=lambda d: d["lseq"])
    return meta, procs

def classify(procs):
    confirms = defaultdict(list)
    reads = []
    end_roles = set()
    exits = {}
    for role, recs in procs.items():
        for d in recs:
            if d["kind"] == "TAP":
                if d["act"] == "CONFIRM":
                    confirms[(d["s"], d["id"])].append((role, d["smp"], d["ph"]))
                elif d["act"] == "READ":
                    reads.append((role, d["s"], d["id"], d["smp"]))
                elif d["act"] == "END":
                    end_roles.add(role)
            elif d["kind"] == "EXIT":
                exits[role] = d.get("code", -1)

    dup = []
    for (st, lid), occ in confirms.items():
        if len(occ) > 1:
            dup.append({"station": st, "local_id": lid, "count": len(occ),
                        "roles": sorted({r for r, _, _ in occ}),
                        "phases": sorted({p for _, _, p in occ}),
                        "samples": [s for _, s, _ in occ],
                        "same_sample": len({s for _, s, _ in occ}) == 1})

    equal = []
    p0 = next((v for r, s, i, v in reads if r == "P" and s == 1 and i == 1), None)
    c0 = next((v for r, s, i, v in reads if r == "C" and s == 2 and i == 1), None)
    if p0 is not None and c0 is not None and p0 == c0:
        equal.append({"kind": "cross_channel", "P_sample": p0, "C_sample": c0})
    byproc = defaultdict(list)
    for r, s, i, v in reads:
        byproc[r].append((i, v))
    for role, rr in byproc.items():
        ids = {i for i, v in rr}
        vals = {v for i, v in rr}
        if len(ids) >= 2 and len(vals) == 1:
            equal.append({"kind": "intra_process", "role": role,
                          "local_ids": sorted(ids), "sample": next(iter(vals))})

    early = [{"role": r, "missing": "END", "exit_code": c}
             for r, c in exits.items() if r not in end_roles and c != 0]

    return {
        "duplicate_confirmation": bool(dup), "duplicate_detail": dup,
        "equal_readings": bool(equal), "equal_readings_detail": equal,
        "early_end": bool(early), "early_end_detail": early,
        "end_roles": sorted(end_roles), "exit_codes": exits,
    }

def tick_lines(recs, role):
    out = []
    for ln in recs:
        f = ln.split("|")
        if f[0] == "V" and f[1] == role and f[3] == "TAP":
            out.append(f[4])
    return out

def summarize(runs):
    per = []
    for rn in runs:
        _, procs = split_records(rn["recs"])
        c = classify(procs)
        c["term"] = rn["term"]
        c["_name"] = rn["name"]
        c["P_ticks"] = tick_lines(rn["recs"], "P")
        c["C_ticks"] = tick_lines(rn["recs"], "C")
        per.append(c)
    n = len(per)
    agg = {k: sum(p[k] for p in per)
           for k in ("duplicate_confirmation", "equal_readings", "early_end")}
    DK = {"duplicate_confirmation": "duplicate_detail",
          "equal_readings": "equal_readings_detail",
          "early_end": "early_end_detail"}
    detail = {f: next((p[DK[f]] for p in per if p[f]), []) for f in DK}
    terms = sorted({p["term"] for p in per})
    exits = defaultdict(set)
    for p in per:
        for r, c in p["exit_codes"].items():
            exits[r].add(c)
    rep = per[0]
    verdict = []
    if agg["duplicate_confirmation"] == n:
        verdict.append("duplicate-confirmation (same logical CONFIRM re-sent)")
    if agg["equal_readings"] == n:
        kinds = sorted({d["kind"] for d in detail["equal_readings"]})
        verdict.append("equal-readings (%s)" % "/".join(kinds))
    if agg["early_end"] == n:
        verdict.append("missing END (process exits early)")
    if not verdict:
        verdict.append("clean (no duplicate, no equal-read, no early end)")
    return {"runs": n, "aggregate": agg, "detail": detail,
            "terminal_texts": terms,
            "exit_codes": {r: sorted(v) for r, v in exits.items()},
            "flags": verdict,
            "representative": {"run": rep["_name"],
                               "P_ticks": rep["P_ticks"],
                               "C_ticks": rep["C_ticks"]}}

def main():
    bundle = sys.argv[1] if len(sys.argv) > 1 else "evidence/sealed_evidence.txt"
    outpath = sys.argv[2] if len(sys.argv) > 2 else "report/adjudication.json"
    meta, runs = parse_bundle(bundle)
    if not runs:
        print("no runs in bundle", file=sys.stderr); sys.exit(2)
    modes = defaultdict(list)
    appendix = defaultdict(list)
    for rn in runs:
        base = rn["name"].rsplit("_", 1)[0]
        (appendix if base.startswith("collision") else modes)[base].append(rn)
    result = {"bundle_meta": meta, "modes": {}}
    for m in sorted(modes):
        result["modes"][m] = summarize(modes[m])
    all_terms = sorted({t for m in result["modes"]
                        for t in result["modes"][m]["terminal_texts"]})
    result["terminal_summary"] = all_terms[0] if len(all_terms) == 1 else "(varied)"
    result["findings"] = {
        m: {"duplicate_confirmation": "%d/%d" % (
                result["modes"][m]["aggregate"]["duplicate_confirmation"],
                result["modes"][m]["runs"]),
            "equal_readings": "%d/%d" % (
                result["modes"][m]["aggregate"]["equal_readings"],
                result["modes"][m]["runs"]),
            "early_end": "%d/%d" % (
                result["modes"][m]["aggregate"]["early_end"],
                result["modes"][m]["runs"]),
            "verdict": result["modes"][m]["flags"]}
        for m in result["modes"]}

    # optional natural-collision appendix: real normal runs where a==b by chance.
    # These must be equal_readings=True but duplicate_confirmation=False (and
    # early_end False) -- the crux distinction.  Summarize claims for verify.
    if appendix:
        coll = [rn for rs in appendix.values() for rn in rs]
        cs = summarize(coll)
        result["collision_appendix"] = {
            "runs": cs["runs"],
            "equal_readings": cs["aggregate"]["equal_readings"],
            "duplicate_confirmation": cs["aggregate"]["duplicate_confirmation"],
            "early_end": cs["aggregate"]["early_end"],
            "expected": {
                "equal_readings_all": cs["aggregate"]["equal_readings"] == cs["runs"],
                "duplicate_confirmation_none": cs["aggregate"]["duplicate_confirmation"] == 0,
                "early_end_none": cs["aggregate"]["early_end"] == 0,
            },
        }
    os.makedirs(os.path.dirname(outpath) or ".", exist_ok=True)
    json.dump(result, open(outpath, "w"), indent=2, sort_keys=True)
    for m in sorted(result["modes"]):
        s = result["modes"][m]; a = s["aggregate"]
        fl = [k for k in ("duplicate_confirmation", "equal_readings", "early_end") if a[k]]
        print("%-8s runs=%2d dup=%d eq=%d early=%d exits=%s term=%s -> %s" %
              (m, s["runs"], a["duplicate_confirmation"], a["equal_readings"],
               a["early_end"], s["exit_codes"], s["terminal_texts"], ",".join(fl) or "clean"))

if __name__ == "__main__":
    main()
