# hv/requests: how one role asks another for a change

Source: `design/08-build-plan.md` section 1.2 rule 1.

Every file under `hv/` has exactly one owner (the `owner=` of its entry in `hv.manifest.d/`). A package that needs a change in a file it does not own does not make the change. It files a request here.

## The procedure

1. The requester creates one new file: `R<nnn>-<from>-to-<owner>.md`.
   - `<nnn>` is the next free three-digit number in this directory.
   - `<from>` and `<owner>` are role letters: C (core), I (Intel), A (AMD), L (analysis), T (tests, build, tools), D (documents). A question for the project owner uses `owner`.
   - Nobody else ever edits that file. The requester may add to it.
2. The owner of the file to change answers with one new file: `R<nnn>.reply.md`. Only the owner edits the reply.
3. A reply to a request against a frozen header (`include/abi`, `include/hv`, `include/x86`) also says:
   - whether the layout golden file `tests/data/layout.golden` changes (T then regenerates it in the same merge);
   - that roles I, A, L and T have been told.
4. A package is not done while a request it filed against a frozen interface is open.

## What a request contains

- What is needed, in one sentence.
- The file and the declaration or line concerned.
- Why: the design section or the failing case.
- The proposed text, exactly, when the request is for an interface change.
- What the requester does in the meantime.

## Files that are not requests

- `P1-decisions.md`: how HV-P1b landed each decision M0-1 to M0-25, and every further decision it had to take to make the interface complete. Read it before building against the headers.
