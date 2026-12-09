# lab-03 — per-process reads, confirmations, and the three distinct defects

This report is derived **only** from the sealed evidence bundle. It does not
re-run the fixture and does not depend on the acquisition process. Every fact
below is reproducible from `evidence/sealed_evidence.txt` via
`analyze/analyze.py` and can be independently re-checked by `verify/verify.py`.

## Sealed evidence

| key | value |
|---|---|
| elf_sha256 | `0c911d6cac5ce4ac0dc4d20ffc65ab4bf0af6bf38c1dd915bb1730c043268f6f` |
| collector_src_sha256 | `811931ea2d2f2f4e2d484596a8f6a1a440b2a613be50db6815d8baef6951c37d` |
| reps_per_mode | `8` |
| modes | `normal,edge,early,default` |
| collision_runs | `3` |
| generated_utc | `2026-12-09T04:16:40Z` |
| sealed_evidence_sha256 | `b3d2d856443ffbe612b0c17d885f3e478f61aca586f343a1bb75ba08110b81e6` |
| sealed_evidence_bytes | `25192` |

Seal: `sha256(evidence/sealed_evidence.txt)` = `b3d2d856443ffbe612b0c17d885f3e478f61aca586f343a1bb75ba08110b81e6`.

## What the fixture actually does (recovered from process reads)

The fixture forks once. The root process (call it **P**, station 1) and the
child (**C**, station 2) exchange two 32-bit values over two pipes. Just before
every hidden `publish_tick()` call, a process fills a 24-byte observation:
`station, phase, local_id, epoch, action, sample`. The collector breaks on
`publish_tick`'s single `ret`, reads that struct, and also traces the real
`read`/`write`/`pipe2` syscalls — so both the *observations* and the *wire
values* are captured, in per-process program order. All modes print the same
terminal line: **'trial ended'**.

Observations per mode (representative run; `8` reps each). Tick shorthand

is `phase ACTION(id)@sample`:

| mode | P (station 1) ticks | C (station 2) ticks | child exit | verdict |
|---|---|---|---|---|
| default | 0READ(id=1)=462 1CONFIRM(id=1)=520 5END(id=0)=0 | 0READ(id=1)=520 1CONFIRM(id=1)=462 5END(id=0)=0 | 0 | clean (no duplicate, no equal-read, no early end) |
| early | 0READ(id=1)=920 1CONFIRM(id=1)=580 2CONFIRM(id=1)=580 5END(id=0)=0 | 0READ(id=1)=580 1CONFIRM(id=1)=920 | 7 | duplicate-confirmation (same logical CONFIRM re-sent); missing END (process exits early) |
| edge | 0READ(id=1)=191 1CONFIRM(id=1)=191 2CONFIRM(id=1)=191 5END(id=0)=0 | 0READ(id=1)=191 1CONFIRM(id=1)=191 2READ(id=2)=191 5END(id=0)=0 | 0 | duplicate-confirmation (same logical CONFIRM re-sent); equal-readings (cross_channel/intra_process) |
| normal | 0READ(id=1)=361 1CONFIRM(id=1)=570 5END(id=0)=0 | 0READ(id=1)=570 1CONFIRM(id=1)=361 5END(id=0)=0 | 0 | clean (no duplicate, no equal-read, no early end) |

## The three defects, kept separate

### 1. Duplicate confirmation ≠ duplicate reading

In **edge** and **early**, P emits the *same* logical confirmation twice: two
`CONFIRM` ticks with the same `(station=1, local_id=1)`. The `sample` they carry
is identical because it is the same value being re-confirmed — this is a
**repeated confirmation**, not a second reading. Detection keys on the repeated
`(station, local_id)` CONFIRM tick, never on value equality.

### 2. Equal readings that are NOT duplicate confirmations

In **edge**, C performs a second read with a *different* `local_id` (id=2) in
phase 2, but its value is forced equal to the first read. Additionally P's own
first read (station 1) and C's own first read (station 2) coincide. These are
genuinely distinct readings that merely carry the same number; they are not
duplicate confirmations. The analyzer reports them as `equal_readings` with
sub-kinds `cross_channel` and/or `intra_process`.

### 3. Early end / missing END

In **early**, C `_exit`s with status 7 *before* emitting its `END` tick. Because
that is a clean `exit`, P's `WIFEXITED`/`WEXITSTATUS&0x7f` check passes and the
terminal line still prints — yet C's END observation is absent. Detection is:
child has no END tick AND child exit code ≠ 0.

## Appendix: natural value collisions (equal readings, no duplicate confirm)

The bundle also seals **3** extra `normal`-mode runs, found by searching until
both channels happened to draw the *same* value (`a == b` by chance, ~0.1% per
run). These are real, ordinary runs — no injected fault. In all 3 of them the
two distinct first reads coincide (`equal_readings`), while
`duplicate_confirmation` = **0** and `early_end` = **0**. This is the direct
demonstration that *coincidentally equal readings are not duplicate
confirmations*: detection keys on a repeated `(station, local_id)` CONFIRM
tick, which never occurs here.

## Per-mode adjudication

| mode | runs | duplicate-confirm | equal-readings | early-end | verdict |
|---|---|---|---|---|---|
| default | 8 | 0/8 | 0/8 | 0/8 | clean (no duplicate, no equal-read, no early end) |
| early | 8 | 8/8 | 0/8 | 8/8 | duplicate-confirmation (same logical CONFIRM re-sent); missing END (process exits early) |
| edge | 8 | 8/8 | 8/8 | 0/8 | duplicate-confirmation (same logical CONFIRM re-sent); equal-readings (cross_channel/intra_process) |
| normal | 8 | 0/8 | 0/8 | 0/8 | clean (no duplicate, no equal-read, no early end) |

## How to re-check after sealing

```
python3 -I analyze/analyze.py evidence/sealed_evidence.txt report/adjudication.json
python3 -I verify/verify.py .
```
`verify/verify.py` is an independent implementation: it checks the seal, the
bundle completeness, the provenance hash, re-derives the three signatures with
separate code, confirms they match `report/adjudication.json`, and confirms every
run printed the same terminal line. It never executes the fixture.

