/*
 * Rung 1a of the T12 devirtualization ladder (suite plan T12-P3): a benign
 * central-switch register VM and a plain twin of the same function, exported
 * from one DLL.
 *
 * Toolchain: MSVC x64 (cl.exe), C, /O2. Tier A build rules (master plan S1):
 *
 *   python -I gen_avm.py assemble --out-dir <scratch>
 *   cl /nologo /c /O2 /GS- /Zl /I<scratch> /Foavm_r.obj avm_r.c
 *   link /NOLOGO /DLL /NOENTRY /NODEFAULTLIB /MACHINE:X64 /INCREMENTAL:NO
 *        /NOIMPLIB /MAP:avm_r.map /OUT:avm_r.dll avm_r.obj
 *   python -I gen_avm.py truth --map avm_r.map --source avm_r.c --out avm_r.truth.json
 *
 * The DLL has no entry point, no imports, and no TLS. `tests/devirt_msvc.rs`
 * runs all of this and calls both exports through ctypes.
 *
 * The VM: eight 32-bit registers in a local array (the VM context), a VIP
 * that counts 4-byte records [opcode, a, b, c] in `avm_r_bytecode`, and a
 * `switch` on the opcode byte. Each opcode has its own non-inlined handler
 * function `avm_r_h_<mnemonic>`, so every handler has a /MAP symbol; a handler
 * returns the next VIP (or, for `halt`, the result). The opcode values, the
 * limits, and the program bytes come from the generated includes, so
 * gen_avm.py's table is the only definition of the opcode map.
 *
 * Every register index is masked to 0..7 and the VIP is bounds-checked before
 * each fetch, so no bytecode can read or write outside the context or the
 * program; AVM_R_MAX_STEPS bounds the run, and a bad opcode, a bad VIP, or an
 * exhausted step budget returns AVM_R_FAULT.
 *
 * Lifter subset (T12 section 2): handlers use only fixed shift amounts (no
 * shift by cl), no negation, and no rotates, and the switch value is unsigned
 * (a signed one compiles to cdqe at /O2 with MSVC 14.44; the generated
 * listing and its golden evidence assume the unsigned form).
 */

typedef unsigned char uint8_t;
typedef unsigned int uint32_t;

#include "avm_r_isa.inc"

#if AVM_R_REGISTERS != 8 || AVM_R_RECORD_BYTES != 4
#error "avm_r.c expects 8 registers and 4-byte records"
#endif

#define AVM_R_EXPORT __declspec(dllexport)
#define AVM_R_HANDLER __declspec(noinline)
#define REG(index) reg[(index) & AVM_R_REGISTER_MASK]
#define IMM16(insn) ((uint32_t)(insn)[2] | ((uint32_t)(insn)[3] << 8))

const uint8_t avm_r_bytecode[AVM_R_CODE_BYTES] = {
#include "avm_r_code.inc"
};

AVM_R_HANDLER uint32_t avm_r_h_halt(const uint32_t *reg, const uint8_t *insn)
{
    return REG(insn[1]);
}

AVM_R_HANDLER uint32_t avm_r_h_ldi(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = IMM16(insn);
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_mov(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]);
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_add(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]) + REG(insn[3]);
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_addi(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]) + (uint32_t)insn[3];
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_sub(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]) - REG(insn[3]);
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_xor(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]) ^ REG(insn[3]);
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_and(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]) & REG(insn[3]);
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_or(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]) | REG(insn[3]);
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_mul(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]) * REG(insn[3]);
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_shr(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    REG(insn[1]) = REG(insn[2]) >> AVM_R_SHR_AMOUNT;
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_jnz(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    if (REG(insn[1]) != 0) {
        return IMM16(insn);
    }
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_jltu(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    if (REG(insn[1]) < REG(insn[2])) {
        return insn[3];
    }
    return vip + 1;
}

AVM_R_HANDLER uint32_t avm_r_h_jmp(uint32_t *reg, const uint8_t *insn, uint32_t vip)
{
    (void)reg;
    (void)vip;
    return IMM16(insn);
}

AVM_R_EXPORT uint32_t avm_r_run(uint32_t x, uint32_t y)
{
    uint32_t reg[AVM_R_REGISTERS];
    uint32_t vip = 0;
    uint32_t steps;

    /* Explicit stores: an initializer or a loop could become a memset call,
       and the DLL links no runtime. */
    reg[0] = x;
    reg[1] = y;
    reg[2] = 0;
    reg[3] = 0;
    reg[4] = 0;
    reg[5] = 0;
    reg[6] = 0;
    reg[7] = 0;
    for (steps = 0; steps < AVM_R_MAX_STEPS; ++steps) {
        const uint8_t *insn;
        if (vip >= AVM_R_RECORDS) {
            return AVM_R_FAULT;
        }
        insn = &avm_r_bytecode[vip * AVM_R_RECORD_BYTES];
        /* An unsigned switch value: an int one makes MSVC sign-extend the
           case index with cdqe, which would change the generated listing. */
        switch ((uint32_t)insn[0]) {
        case AVM_R_OP_HALT:
            return avm_r_h_halt(reg, insn);
        case AVM_R_OP_LDI:
            vip = avm_r_h_ldi(reg, insn, vip);
            break;
        case AVM_R_OP_MOV:
            vip = avm_r_h_mov(reg, insn, vip);
            break;
        case AVM_R_OP_ADD:
            vip = avm_r_h_add(reg, insn, vip);
            break;
        case AVM_R_OP_ADDI:
            vip = avm_r_h_addi(reg, insn, vip);
            break;
        case AVM_R_OP_SUB:
            vip = avm_r_h_sub(reg, insn, vip);
            break;
        case AVM_R_OP_XOR:
            vip = avm_r_h_xor(reg, insn, vip);
            break;
        case AVM_R_OP_AND:
            vip = avm_r_h_and(reg, insn, vip);
            break;
        case AVM_R_OP_OR:
            vip = avm_r_h_or(reg, insn, vip);
            break;
        case AVM_R_OP_MUL:
            vip = avm_r_h_mul(reg, insn, vip);
            break;
        case AVM_R_OP_SHR:
            vip = avm_r_h_shr(reg, insn, vip);
            break;
        case AVM_R_OP_JNZ:
            vip = avm_r_h_jnz(reg, insn, vip);
            break;
        case AVM_R_OP_JLTU:
            vip = avm_r_h_jltu(reg, insn, vip);
            break;
        case AVM_R_OP_JMP:
            vip = avm_r_h_jmp(reg, insn, vip);
            break;
        default:
            return AVM_R_FAULT;
        }
    }
    return AVM_R_FAULT;
}

/* The plain twin: the program in gen_avm.py, written directly in C. */
AVM_R_EXPORT uint32_t avm_r_plain(uint32_t x, uint32_t y)
{
    uint32_t acc = 5381;
    uint32_t round;

    for (round = 0; round < 8; ++round) {
        acc = acc * 33;
        acc = acc + (x ^ y);
        acc = acc ^ (acc >> 5);
        x = x + 59;
        if (y & 1) {
            y = y + acc;
        } else {
            y = (y | acc) - x;
        }
    }
    if (!(acc < y)) {
        acc = acc ^ y;
    }
    return acc;
}
