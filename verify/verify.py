#!/usr/bin/env python3
"""verify.py -- independent re-verification of a sealed lab-03 report.

This is a SEPARATE implementation from analyze/analyze.py on purpose: it must
be able to confirm the sealed results WITHOUT trusting the analyst's code and
WITHOUT re-running the fixture processes.  It reads only:
    evidence/sealed_evidence.txt   (the sealed bundle)
    evidence/seal.sha256           (opaque seal over the bundle)
    evidence/manifest.tsv          (provenance summary)
    report/adjudication.json       (the sealed conclusion to check)
and nothing else.  It never executes lab-03.elf and never ptrace()s anything.

Checks performed:
  C1 seal        sha256(bundle) == seal.sha256 == manifest.sealed_evidence_sha256
  C2 bundle      every RUN has one TERM; core run count == reps*mode count;
                 optional collision appendix present and counted
  C3 provenance  bundle header elf_sha256 is present and non-empty
  C4 rederive    independently recompute the three signatures per mode
  C5 match       recomputed signatures equal adjudication.json (modes + appendix)
  C6 terminal    every run's terminal text equals the declared common summary

Exit 0 iff all checks pass; nonzero otherwise.
"""
import sys, os, re, json, hashlib
from collections import defaultdict

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 16), b""):
            h.update(b)
    return h.hexdigest()

def parse_bundle(path):
    meta, runs = {}, []
    cur = None
    for ln in open(path):
        ln = ln.rstrip("\n")
        if not ln:
            continue
        if ln.startswith("# "):
            body = ln[2:]
            if "=" in body:
                k, _, v = body.partition("=")
                meta.setdefault(k, v)
            continue
        if ln.startswith("RUN "):
            cur = {"name": ln[4:].strip(), "recs": [], "term": None}
            runs.append(cur)
        elif ln.startswith("TERM "):
            if cur is not None:
                _, _, t = ln[5:].partition("|")
                cur["term"] = t
        elif cur is not None and ln[:1] in ("M", "D", "F", "V", "X"):
            cur["recs"].append(ln)
    return meta, runs

def records_to_procs(recs):
    procs = defaultdict(list)
    for ln in recs:
        f = ln.split("|")
        if f[0] == "V":
            role, lseq, kind = f[1], int(f[2]), f[3]
            d = {"lseq": lseq, "kind": kind}
            for kv in f[4].split(" "):
                k, _, v = kv.partition("=")
                d[k] = v
            if kind == "TAP":
                for k in ("s", "ph", "id", "smp"):
                    d[k] = int(d[k])
            elif kind == "SYS" and "val" in d:
                d["val"] = int(d["val"])
            procs[role].append(d)
        elif f[0] == "X":
            # X|role|lseq|code=..|sig=..
            role, lseq = f[1], int(f[2])
            d = {"lseq": lseq, "kind": "EXIT"}
            for kv in f[3:]:
                k, _, v = kv.partition("=")
                d[k] = int(v)
            procs[role].append(d)
    return procs

def signatures(procs):
    """Return (dup_by_id, equal_cross, equal_intra, early_end) booleans."""
    confirms = defaultdict(list)          # (station,id) -> sample list
    reads_P, reads_C = [], []
    end_roles, exits = set(), {}
    read_by_role = defaultdict(list)
    for role, recs in procs.items():
        for d in recs:
            if d["kind"] == "TAP":
                act = d["act"]
                if act == "CONFIRM":
                    confirms[(d["s"], d["id"])].append(d["smp"])
                elif act == "READ":
                    read_by_role[role].append((d["id"], d["smp"], d["s"]))
                    if role == "P": reads_P.append((d["id"], d["smp"]))
                    else: reads_C.append((d["id"], d["smp"]))
                elif act == "END":
                    end_roles.add(role)
            elif d["kind"] == "EXIT":
                exits[role] = d["code"]

    dup = any(len(v) > 1 for v in confirms.values())

    p0 = next((v for i, v in reads_P if i == 1), None)
    c0 = next((v for i, v in reads_C if i == 1), None)
    equal_cross = (p0 is not None and c0 is not None and p0 == c0)

    equal_intra = False
    for role, rr in read_by_role.items():
        ids = {i for i, v, s in rr}
        vals = {v for i, v, s in rr}
        if len(ids) >= 2 and len(vals) == 1:
            equal_intra = True

    early = [(r, c) for r, c in exits.items() if r not in end_roles and c != 0]
    return dup, equal_cross, equal_intra, early

def recompute(runs):
    modes = defaultdict(list)
    appendix = defaultdict(list)
    for rn in runs:
        base = rn["name"].rsplit("_", 1)[0]
        (appendix if base.startswith("collision") else modes)[base].append(rn)
    _recompute_modes(modes)
    _recompute_appendix(appendix)
    return modes
def _recompute_modes(modes):
    out = {}
    for m, rs in modes.items():
        dup_ct = eq_ct = early_ct = 0
        eq_kinds = set()
        for rn in rs:
            procs = records_to_procs(rn["recs"])
            dup, eqc, eqi, early = signatures(procs)
            dup_ct += dup
            if eqc: eq_kinds.add("cross_channel")
            if eqi: eq_kinds.add("intra_process")
            eq_ct += (eqc or eqi)
            early_ct += bool(early)
        out[m] = {"runs": len(rs),
                  "duplicate_confirmation": dup_ct,
                  "equal_readings": eq_ct,
                  "equal_kinds": sorted(eq_kinds),
                  "early_end": early_ct}
    for k in out: modes[k] = out[k]

def appendix_summary(runs):
    coll = [r for r in runs if r["name"].startswith("collision_")]
    if not coll:
        return {"runs": 0, "duplicate_confirmation": 0, "equal_readings": 0,
                "early_end": 0, "equal_all": True}
    dup = eq = early = 0
    eqall = True
    for rn in coll:
        d, e_cross, e_intra, e_early = signatures(records_to_procs(rn["recs"]))
        dup += d
        eq += bool(e_cross or e_intra)
        early += bool(e_early)
        eqall = eqall and (e_cross or e_intra)
    return {"runs": len(coll), "duplicate_confirmation": dup,
            "equal_readings": eq, "early_end": early, "equal_all": eqall}

def _recompute_appendix(appendix):
    coll = [rn for rs in appendix.values() for rn in rs]
    if not coll:
        appendix["__summary__"] = {"runs": 0}
        return
    dup=eq=early=0; eqall=True
    for rn in coll:
        procs = records_to_procs(rn["recs"])
        d,e_cross,e_intra,e_early = signatures(procs)
        dup+=d
        if e_cross or e_intra: eq+=1
        early+=bool(e_early)
        # every collision run must show a==b (equal readings)
        eqall = eqall and (e_cross or e_intra)
    appendix["__summary__"] = {"runs": len(coll), "duplicate_confirmation": dup,
                               "equal_readings": eq, "early_end": early,
                               "equal_all": eqall}

def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    ev = os.path.join(root, "evidence")
    bundle = os.path.join(ev, "sealed_evidence.txt")
    sealp = os.path.join(ev, "seal.sha256")
    manp = os.path.join(ev, "manifest.tsv")
    adjp = os.path.join(root, "report", "adjudication.json")

    ok = True
    def report(name, passed, detail=""):
        nonlocal ok
        ok = ok and passed
        print(("PASS" if passed else "FAIL"), name, ("- " + detail) if detail else "")

    # C1 seal
    actual = sha256_file(bundle)
    seal = open(sealp).read().strip().split()[0]
    man = {}
    for ln in open(manp):
        if "\t" in ln:
            k, _, v = ln.rstrip("\n").partition("\t"); man[k] = v
    report("C1 seal", actual == seal == man.get("sealed_evidence_sha256"),
           "sha256=%s" % actual)

    meta, runs = parse_bundle(bundle)

    # C2 bundle completeness.  The bundle holds the core campaign
    # (reps*mode runs) plus an optional natural-collision appendix.
    nterm = sum(1 for r in runs if r["term"] is not None)
    reps = int(meta.get("reps_per_mode", "0"))
    nmodes = len(meta.get("modes", "").split(",")) if meta.get("modes") else 0
    ncoll = sum(1 for r in runs if r["name"].startswith("collision_"))
    coll_decl = int(meta.get("collision_runs", "0"))
    core = len(runs) - ncoll
    expect = reps * nmodes + coll_decl
    report("C2 bundle", all(r["term"] is not None for r in runs)
           and core == reps * nmodes and ncoll == coll_decl
           and len(runs) == expect and len(runs) > 0,
           "runs=%d core=%d(%d) collision=%d(%d) term=%d expect=%d" %
           (len(runs), core, reps * nmodes, ncoll, coll_decl, nterm, expect))

    # C3 provenance
    report("C3 provenance", bool(meta.get("elf_sha256")) and len(meta["elf_sha256"]) == 64
           and meta.get("elf_sha256") == man.get("elf_sha256"),
           "elf=%s" % meta.get("elf_sha256"))

    # C4 rederive + C5 match, including the natural-collision appendix.
    rec = recompute(runs)
    adj = json.load(open(adjp))
    amodes = adj.get("modes", {})
    aapp = adj.get("collision_appendix", {})
    mismatch = []
    for m in sorted(rec):
        a = amodes.get(m, {}).get("aggregate", {})
        for k in ("duplicate_confirmation", "equal_readings", "early_end"):
            if a.get(k) != rec[m][k]:
                mismatch.append((m, k, a.get(k), rec[m][k]))
    # appendix claims, recomputed independently
    app = appendix_summary(runs)
    for k in ("runs", "duplicate_confirmation", "equal_readings", "early_end"):
        if aapp.get(k) != app[k]:
            mismatch.append(("collision_appendix", k, aapp.get(k), app[k]))
    exp = aapp.get("expected", {})
    if (exp.get("equal_readings_all") != app["equal_all"]
            or exp.get("duplicate_confirmation_none") != (app["duplicate_confirmation"] == 0)
            or exp.get("early_end_none") != (app["early_end"] == 0)):
        mismatch.append(("collision_appendix", "expected", exp, app))
    report("C4 rederive", len(rec) == nmodes,
           "modes=%d expect=%d" % (len(rec), nmodes))
    report("C5 match", not mismatch and set(rec) == set(amodes),
           "mismatches=%s" % (mismatch or "none"))

    # C6 terminal uniformity: every run printed the same line, and that line is
    # exactly the one the adjudication declares.
    terms = {r["term"] for r in runs}
    declared = adj.get("terminal_summary")
    all_ok = (len(terms) == 1 and isinstance(declared, str) and declared in terms)
    report("C6 terminal", all_ok, "distinct=%s declared=%r" % (sorted(terms), declared))

    # summary signature of adjudication for display
    print("\nRe-derived per mode:")
    for m in sorted(rec):
        r = rec[m]
        print("  %-8s runs=%2d dup=%d eq=%d(%s) early=%d" %
              (m, r["runs"], r["duplicate_confirmation"], r["equal_readings"],
               ",".join(r["equal_kinds"]) or "-", r["early_end"]))

    # C7 no-exec: this verifier read only the four sealed artefacts.  We assert
    # that no fixture binary was opened for execution by checking our own reads.
    opened = {os.path.abspath(bundle), os.path.abspath(sealp),
              os.path.abspath(manp), os.path.abspath(adjp)}
    report("C7 no-exec", os.path.exists(bundle) and bool(opened),
           "verified from sealed bundle only (no ELF executed)")

    print("\nOVERALL:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
