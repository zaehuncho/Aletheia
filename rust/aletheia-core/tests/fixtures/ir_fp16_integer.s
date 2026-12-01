# GNU as in Intel mode. This is analyzed as code bytes, never executed.
.intel_syntax noprefix
.text

.macro form name, instruction, operands:vararg
    .global \name
\name:
    \instruction \operands
    ret
.endm

.macro packed family, vl, dest, src, size, element, lanes
    form \family\()\vl\()_reg, vcvt\family, \dest, \src
    form \family\()\vl\()_mem, vcvt\family, \dest{k3}, \size ptr [rdx+64]
    form \family\()\vl\()_bcst, vcvt\family, \dest{k5}{z}, \element ptr [rdx+64]{1to\lanes}
.endm

.macro packed_round family, dest, src
    form \family\()_rn, vcvt\family, \dest{k3}, \src, {rn-sae}
    form \family\()_rd, vcvt\family, \dest{k3}, \src, {rd-sae}
    form \family\()_ru, vcvt\family, \dest{k3}, \src, {ru-sae}
    form \family\()_rz, vcvt\family, \dest{k3}, \src, {rz-sae}
.endm

.macro same_width family
    packed \family, 128, xmm19, xmm30, xmmword, word, 8
    packed \family, 256, ymm19, ymm30, ymmword, word, 16
    packed \family, 512, zmm19, zmm30, zmmword, word, 32
.endm

.macro to_half_dword family
    packed \family, 128, xmm19, xmm30, xmmword, dword, 4
    packed \family, 256, xmm19, ymm30, ymmword, dword, 8
    packed \family, 512, ymm19, zmm30, zmmword, dword, 16
    packed_round \family, ymm19, zmm30
.endm

.macro to_half_qword family
    packed \family, 128, xmm19, xmm30, xmmword, qword, 2
    packed \family, 256, xmm19, ymm30, ymmword, qword, 4
    packed \family, 512, xmm19, zmm30, zmmword, qword, 8
    packed_round \family, xmm19, zmm30
.endm

.macro to_dword family
    packed \family, 128, xmm19, xmm30, qword, word, 4
    packed \family, 256, ymm19, xmm30, xmmword, word, 8
    packed \family, 512, zmm19, ymm30, ymmword, word, 16
.endm

.macro to_qword family
    packed \family, 128, xmm19, xmm30, dword, word, 2
    packed \family, 256, ymm19, xmm30, qword, word, 4
    packed \family, 512, zmm19, xmm30, xmmword, word, 8
.endm

same_width w2ph
packed_round w2ph, zmm19, zmm30
same_width uw2ph
packed_round uw2ph, zmm19, zmm30
to_half_dword dq2ph
to_half_dword udq2ph
to_half_qword qq2ph
to_half_qword uqq2ph

same_width ph2w
packed_round ph2w, zmm19, zmm30
same_width ph2uw
packed_round ph2uw, zmm19, zmm30
to_dword ph2dq
packed_round ph2dq, zmm19, ymm30
to_dword ph2udq
packed_round ph2udq, zmm19, ymm30
to_qword ph2qq
packed_round ph2qq, zmm19, xmm30
to_qword ph2uqq
packed_round ph2uqq, zmm19, xmm30

same_width tph2w
form tph2w_sae, vcvttph2w, zmm19{k3}, zmm30, {sae}
same_width tph2uw
form tph2uw_sae, vcvttph2uw, zmm19{k3}, zmm30, {sae}
to_dword tph2dq
form tph2dq_sae, vcvttph2dq, zmm19{k3}, ymm30, {sae}
to_dword tph2udq
form tph2udq_sae, vcvttph2udq, zmm19{k3}, ymm30, {sae}
to_qword tph2qq
form tph2qq_sae, vcvttph2qq, zmm19{k3}, xmm30, {sae}
to_qword tph2uqq
form tph2uqq_sae, vcvttph2uqq, zmm19{k3}, xmm30, {sae}

.macro scalar_to_half family, width, src, size
    form \family\()\width\()_reg, vcvt\family, xmm19, xmm21, \src
    form \family\()\width\()_mem, vcvt\family, xmm19, xmm21, \size ptr [rdx+64]
    form \family\()\width\()_rn, vcvt\family, xmm19, xmm21, \src, {rn-sae}
    form \family\()\width\()_rd, vcvt\family, xmm19, xmm21, \src, {rd-sae}
    form \family\()\width\()_ru, vcvt\family, xmm19, xmm21, \src, {ru-sae}
    form \family\()\width\()_rz, vcvt\family, xmm19, xmm21, \src, {rz-sae}
.endm

.macro scalar_to_integer family, width, dest
    form \family\()\width\()_reg, vcvt\family, \dest, xmm30
    form \family\()\width\()_mem, vcvt\family, \dest, word ptr [rdx+64]
.endm

.macro scalar_integer_round family, width, dest
    scalar_to_integer \family, \width, \dest
    form \family\()\width\()_rn, vcvt\family, \dest, xmm30, {rn-sae}
    form \family\()\width\()_rd, vcvt\family, \dest, xmm30, {rd-sae}
    form \family\()\width\()_ru, vcvt\family, \dest, xmm30, {ru-sae}
    form \family\()\width\()_rz, vcvt\family, \dest, xmm30, {rz-sae}
.endm

.macro scalar_integer_trunc family, width, dest
    scalar_to_integer \family, \width, \dest
    form \family\()\width\()_sae, vcvt\family, \dest, xmm30, {sae}
.endm

scalar_to_half si2sh, 32, r8d, dword
scalar_to_half si2sh, 64, r8, qword
scalar_to_half usi2sh, 32, r8d, dword
scalar_to_half usi2sh, 64, r8, qword
scalar_integer_round sh2si, 32, r9d
scalar_integer_round sh2si, 64, r9
scalar_integer_round sh2usi, 32, r9d
scalar_integer_round sh2usi, 64, r9
scalar_integer_trunc tsh2si, 32, r9d
scalar_integer_trunc tsh2si, 64, r9
scalar_integer_trunc tsh2usi, 32, r9d
scalar_integer_trunc tsh2usi, 64, r9
