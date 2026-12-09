#!/usr/bin/env python3
"""selftest.py -- deterministic proof that analyze.py separates the three
signatures, using synthetic traces in the collector's exact record grammar.

This does NOT touch the fixture; it feeds hand-built record sequences to the
same classify() the real pipeline uses.  It pins down, in particular, the
distinction the task calls out: a repeated *value* is not a repeated
*confirmation*, and a duplicate confirmation is not a second reading.

Run: python3 -I analyze/selftest.py     (exit 0 = all cases correct)
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze

def M(mode="x"): return "M|mode=%s|orig=0xc3|pub=0x401590|cur=0x404080" % mode

def recs(*rows):
    """rows: (role, lseq, kind, fields)"""
    out=[]
    for role, lseq, kind, fields in rows:
        out.append("V|%s|%d|%s|%s" % (role, lseq, kind, fields))
    return out

def exits(pcode, ccode):
    return ["X|P|99|code=%d|sig=0" % pcode, "X|C|98|code=%d|sig=0" % ccode]

def run(name, records, expect):
    meta, procs = analyze.split_records(records)
    got = analyze.classify(procs)
    ok = True
    for k, v in expect.items():
        if got[k] != v:
            ok = False
    status = "OK  " if ok else "FAIL"
    print("%s %-48s dup=%-5s eq=%-5s early=%-5s" % (
        status, name, got["duplicate_confirmation"], got["equal_readings"],
        got["early_end"]))
    if not ok:
        for k, v in expect.items():
            if got[k] != v:
                print("     %s: expected %r got %r" % (k, v, got[k]))
    return ok

CASES = []
def case(name, rows, execs, expect):
    CASES.append((name, [M()] + rows + execs, expect))

# --- clean: distinct a,b; one READ + one CONFIRM each; both END ---
case("clean distinct readings", recs(
    ("P",1,"TAP","s=1 ph=0 id=1 ep=0 act=READ smp=10"),
    ("C",1,"TAP","s=2 ph=0 id=1 ep=0 act=READ smp=20"),
    ("C",2,"TAP","s=2 ph=1 id=1 ep=0 act=CONFIRM smp=10"),
    ("P",2,"TAP","s=1 ph=1 id=1 ep=0 act=CONFIRM smp=20"),
    ("C",3,"TAP","s=2 ph=5 id=0 ep=0 act=END smp=0"),
    ("P",3,"TAP","s=1 ph=5 id=0 ep=0 act=END smp=0"),
), exits(0,0),
   {"duplicate_confirmation": False, "equal_readings": False, "early_end": False})

# --- COINCIDENCE: a==b by chance; still one CONFIRM per id, one READ per
#     station.  Must be equal_readings=True, duplicate_confirmation=FALSE.
case("coincidental a==b (normal-style)", recs(
    ("P",1,"TAP","s=1 ph=0 id=1 ep=0 act=READ smp=7"),
    ("C",1,"TAP","s=2 ph=0 id=1 ep=0 act=READ smp=7"),
    ("C",2,"TAP","s=2 ph=1 id=1 ep=0 act=CONFIRM smp=7"),
    ("P",2,"TAP","s=1 ph=1 id=1 ep=0 act=CONFIRM smp=7"),
    ("C",3,"TAP","s=2 ph=5 id=0 ep=0 act=END smp=0"),
    ("P",3,"TAP","s=1 ph=5 id=0 ep=0 act=END smp=0"),
), exits(0,0),
   {"duplicate_confirmation": False, "equal_readings": True, "early_end": False})

# --- DUPLICATE CONFIRM: P re-sends CONFIRM for the same (station,id).
#     Must be duplicate_confirmation=True.  Value equality is incidental.
case("re-sent CONFIRM same (station,id)", recs(
    ("P",1,"TAP","s=1 ph=0 id=1 ep=0 act=READ smp=11"),
    ("C",1,"TAP","s=2 ph=0 id=1 ep=0 act=READ smp=22"),
    ("C",2,"TAP","s=2 ph=1 id=1 ep=0 act=CONFIRM smp=11"),
    ("P",2,"TAP","s=1 ph=1 id=1 ep=0 act=CONFIRM smp=22"),
    ("P",3,"TAP","s=1 ph=2 id=1 ep=0 act=CONFIRM smp=22"),
    ("C",3,"TAP","s=2 ph=5 id=0 ep=0 act=END smp=0"),
    ("P",4,"TAP","s=1 ph=5 id=0 ep=0 act=END smp=0"),
), exits(0,0),
   {"duplicate_confirmation": True, "equal_readings": False, "early_end": False})

# --- EQUAL READINGS (intra-process): one process reads a 2nd local_id with
#     the same value.  Not a duplicate confirmation.
case("two READ ids, one value (edge-style)", recs(
    ("P",1,"TAP","s=1 ph=0 id=1 ep=0 act=READ smp=5"),
    ("C",1,"TAP","s=2 ph=0 id=1 ep=0 act=READ smp=5"),
    ("C",2,"TAP","s=2 ph=1 id=1 ep=0 act=CONFIRM smp=5"),
    ("P",2,"TAP","s=1 ph=1 id=1 ep=0 act=CONFIRM smp=5"),
    ("C",3,"TAP","s=2 ph=2 id=2 ep=0 act=READ smp=5"),
    ("P",3,"TAP","s=1 ph=2 id=1 ep=0 act=CONFIRM smp=5"),
    ("C",4,"TAP","s=2 ph=5 id=0 ep=0 act=END smp=0"),
    ("P",4,"TAP","s=1 ph=5 id=0 ep=0 act=END smp=0"),
), exits(0,0),
   {"duplicate_confirmation": True, "equal_readings": True, "early_end": False})

# --- EARLY END: child has no END and exits non-zero.  Must flag early_end.
case("child exits without END", recs(
    ("P",1,"TAP","s=1 ph=0 id=1 ep=0 act=READ smp=3"),
    ("C",1,"TAP","s=2 ph=0 id=1 ep=0 act=READ smp=4"),
    ("C",2,"TAP","s=2 ph=1 id=1 ep=0 act=CONFIRM smp=3"),
    ("P",2,"TAP","s=1 ph=1 id=1 ep=0 act=CONFIRM smp=4"),
    ("P",3,"TAP","s=1 ph=2 id=1 ep=0 act=CONFIRM smp=4"),
    ("P",4,"TAP","s=1 ph=5 id=0 ep=0 act=END smp=0"),
), exits(0,7),
   {"duplicate_confirmation": True, "equal_readings": False, "early_end": True})

def main():
    allok=True
    for name, records, expect in CASES:
        allok = run(name, records, expect) and allok
    print("\nSELFTEST:", "PASS" if allok else "FAIL")
    sys.exit(0 if allok else 1)

if __name__ == "__main__":
    main()
