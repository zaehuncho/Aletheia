# hv/reviews: second-agent reviews

Source: `design/08-build-plan.md` section 1.3 (gate SG8) and `design/00-README.md` conditions C2 and C6.

A review is one new file, `P<nn>-review.md`, created by the reviewer and edited by nobody else. The author of the package answers in the package report, not in the review file.

## Which packages need one

- Every package marked "R" in the build plan (ROOT code or assembly).
- HV-P1b, before the interface freeze (condition C2): the review compares `include/hv/backend.h` and the other shared headers with `design/03-architecture.md` section 4 and with decisions M0-1 to M0-25, using `requests/P1-decisions.md` as the index.

## What a review of ROOT code or assembly records

The checklist is `design/07-test-and-bringup.md` section 8 item 13. At least:

- stack alignment at every call;
- XMM0-5 and MXCSR saved and restored, the default MXCSR loaded before C code runs;
- flags: DF cleared, no `popfq` on a hypervisor stack;
- interrupt state at each instruction: every `cli`, `sti`, `clgi`, `stgi`;
- every MSR write has a restore;
- unwind data present, or the exception recorded;
- and, for every assembly routine, the table of condition C6: per instruction group, which CR3, GDT, IDT, TR, GS base, RSP, IF and GIF are live.

A review states what was read, what was not read, and each finding with the file and line it refers to.
