# Third-party notices

Aletheia includes open-source components maintained by their respective authors. The exact resolved versions are recorded in `rust/Cargo.lock`, `rust/aletheia-app/package-lock.json`, `uv.lock`, and `bindings/python/Cargo.lock`.

Primary components include:

| Component | License |
|---|---|
| Tauri and Tauri plugins | Apache-2.0 OR MIT |
| React and React DOM | MIT |
| iced-x86 | MIT |
| exarmo-aarch64 and exarmo-core | Apache-2.0 |
| object | Apache-2.0 OR MIT |
| wasmparser | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| serde, serde_json, thiserror | Apache-2.0 OR MIT |
| demangler and rustc-demangle | Apache-2.0 OR MIT |
| Microsoft Win32 metadata | MIT |
| [Generated CPython 3.12.10 opcode table](rust/aletheia-core/data/pyc/provenance.json) | [PSF-2.0](https://github.com/python/cpython/blob/v3.12.10/LICENSE) |
| YARA-X (optional `yara-rules` feature) | BSD-3-Clause |
| Wasmtime (via YARA-X) | Apache-2.0 WITH LLVM-exception |
| capa (optional Python `capabilities` extra) | Apache-2.0 |
| Capstone Python bindings | BSD-3-Clause |
| PyO3 (optional native Python wheel) | MIT OR Apache-2.0 |
| pytest | MIT |

The resolved dependency graphs also contain permissively licensed packages under Apache-2.0, BSD-2-Clause, BSD-3-Clause, CC0-1.0, ISC, MIT, MIT-0, MPL-2.0, Unicode-3.0, Unlicense, and Zlib terms, including compatible dual-license expressions. Copyright and license details remain available in each upstream package's source distribution and registry metadata.

Aletheia itself is distributed under the MIT license in `LICENSE`. Nothing in that license changes the terms of third-party components.

## exarmo-aarch64

Copyright 2026 Vector 35 Inc. The decoder's intrinsic table draws from the
Arm C Language Extensions Advanced SIMD intrinsic database.

- Copyright 2014–2026 Arm Limited <open-source-office@arm.com>
- Copyright 2021 Matt P. Dziubinski <matdzb@gmail.com>

The database and the decoder are licensed under the Apache License, Version
2.0. The upstream archive contains its `LICENSE` and `NOTICE`.
[exarmo-aarch64 0.4.0](https://crates.io/crates/exarmo-aarch64/0.4.0)

## Microsoft Win32 metadata

The generated Win32 prototype and enum tables are derived from the
`Microsoft.Windows.SDK.Win32Metadata` package. The SDK headers have their
own licenses. [Win32 metadata project](https://github.com/microsoft/win32metadata)

MIT License

Copyright (c) Microsoft Corporation.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
IN THE SOFTWARE.

## YARA-X

Copyright (c) 2024. The YARA-X Authors. All Rights Reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software without
   specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS “AS IS” AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (
INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE,
EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
