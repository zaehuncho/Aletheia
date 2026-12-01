// Crash-triage fixture (suite plan T20-P6, accepted against by T20-M21).
// tests/surface_research_msvc.rs builds it as an x64 DLL with no entry
// point and no CRT (`cl /c /GS- /Zl /Z7` at /Od and /O2, then
// `link /DLL /NOENTRY /NODEFAULTLIB`) and only reads it: nothing built from
// this file is ever loaded or run. expected/crash.json is the manifest.
//
// Each store function holds exactly one byte store, the instruction a crash
// dump would point at:
// - crash_store_through_field: holder->target[0] = value. At /O2 MSVC emits
//   `mov rax, [rcx+8]; mov byte ptr [rax], dl; ret`, the shape T20-M21's
//   synthetic test hand-assembles. A NULL or small `target` (0, 0x10)
//   faults with a write to the null page, and the bad address comes from a
//   load through argument 0 at offset 8.
// - crash_store_indexed: holder->target[index] = value, with no bound
//   check. The address is indexed, which is where T09's backward slice stops
//   (SliceBarrier); an index past the buffer is the out-of-bounds write this
//   file is named for.
// - crash_dispatch: calls one of the two, then updates the holder, so a
//   dump of either fault has a caller frame inside the module for M21's
//   bucket. It stores eight bytes, never one.
//
// The functions only store through pointers they are given. Every name is
// fictitious.

typedef unsigned char uint8_t;
typedef unsigned __int64 uint64_t;
typedef unsigned __int64 size_t;

typedef struct {
    uint64_t tag;    // offset 0
    uint8_t *target; // offset 8
} crash_holder;

__declspec(dllexport) __declspec(noinline) void crash_store_through_field(crash_holder *holder,
                                                                         uint8_t value) {
    holder->target[0] = value;
}

__declspec(dllexport) __declspec(noinline) void crash_store_indexed(crash_holder *holder,
                                                                   size_t index, uint8_t value) {
    holder->target[index] = value;
}

__declspec(dllexport) void crash_dispatch(crash_holder *holder, size_t index, uint8_t value) {
    if (index != 0) {
        crash_store_indexed(holder, index, value);
    } else {
        crash_store_through_field(holder, value);
    }
    // Work after the calls keeps them calls, not tail jumps, at /O2.
    holder->tag += 1;
}
