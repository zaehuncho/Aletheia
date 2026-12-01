//! Register-only loops that require distinct incoming variables at their header.

pub struct SwapLoop {
    pub name: &'static str,
    pub code: Vec<u8>,
    pub predecessors: &'static [u64],
    pub allows_zero: bool,
}

pub fn swap_loops() -> [SwapLoop; 3] {
    let prologue = [0x89, 0xc8, 0x89, 0xd1]; // mov eax,ecx; mov ecx,edx
    let body = [
        0x41, 0x89, 0xc1, // loop: mov r9d,eax
        0x89, 0xc8, // mov eax,ecx
        0x44, 0x89, 0xc9, // mov ecx,r9d
        0x41, 0xff, 0xc8, // dec r8d
        0x45, 0x85, 0xc0, // test r8d,r8d
    ];
    let conditional_latch = [0x75, 0xf0, 0xc3]; // jne loop; ret
    let unconditional_latch = [0x74, 0x02, 0xeb, 0xee, 0xc3]; // je exit; jmp loop; exit: ret
    let guard = [0x45, 0x85, 0xc0, 0x74, 0x10]; // test r8d,r8d; je return
    [
        SwapLoop {
            name: "taken back edge",
            code: [prologue.as_slice(), &body, &conditional_latch].concat(),
            predecessors: &[2, 18],
            allows_zero: false,
        },
        SwapLoop {
            name: "unconditional back edge",
            code: [prologue.as_slice(), &body, &unconditional_latch].concat(),
            predecessors: &[2, 20],
            allows_zero: false,
        },
        SwapLoop {
            name: "fallthrough entry edge",
            code: [prologue.as_slice(), &guard, &body, &conditional_latch].concat(),
            predecessors: &[7, 23],
            allows_zero: true,
        },
    ]
}
