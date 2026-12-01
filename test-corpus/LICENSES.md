# Corpus licences

The repository is MIT-licensed. Corpus programs whose sources were written for
this repository inherit that licence. Third-party sources are vendored byte for
byte under `vendor/<id>/upstream/`. Each such program records its origin in
`vendor/<id>/UPSTREAM.json`: the upstream URL, pinned revision, SPDX licence
expression, and the SHA-256 of every vendored file and licence text.
`tools/release_check.py` fails when a vendored file differs from that record or
when `upstream/` holds a file the record does not list.

The upstream licence text sits beside each `UPSTREAM.json`, unmodified. Only
licences on the corpus allowlist are vendored. The fetched set is MIT,
BSD-2-Clause, BSD-3-Clause, Zlib, and CC0-1.0.

## Vendored third-party programs

These are the known-source programs of the ordinary-code corpus, fetched
2026-11-28.

| Program | Upstream | Revision | Licence (SPDX) | Licence text | Vendored |
|---|---|---|---|---|---|
| [`ord_musl_string`](vendor/ord_musl_string/UPSTREAM.json) | musl 1.2.5, release tarball (SHA-256 `a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`) | tag v1.2.5, `0784374d561435f7c787a555aeab8ede699ed298` | MIT | [COPYRIGHT](vendor/ord_musl_string/COPYRIGHT) | the 46 non-wide files of `src/string` |
| [`ord_musl_ctype`](vendor/ord_musl_ctype/UPSTREAM.json) | musl 1.2.5, same tarball | same | MIT | [COPYRIGHT](vendor/ord_musl_ctype/COPYRIGHT) | the 16 non-wide files of `src/ctype` |
| [`ord_musl_stdlib`](vendor/ord_musl_stdlib/UPSTREAM.json) | musl 1.2.5, same tarball | same | MIT | [COPYRIGHT](vendor/ord_musl_stdlib/COPYRIGHT) | 14 files of `src/stdlib` (`abs` to `qsort_nr`) |
| [`ord_musl_search`](vendor/ord_musl_search/UPSTREAM.json) | musl 1.2.5, same tarball | same | MIT | [COPYRIGHT](vendor/ord_musl_search/COPYRIGHT) | `src/search` |
| [`ord_musl_prng`](vendor/ord_musl_prng/UPSTREAM.json) | musl 1.2.5, same tarball | same | MIT | [COPYRIGHT](vendor/ord_musl_prng/COPYRIGHT) | `src/prng` |
| [`ord_zlib_inflate`](vendor/ord_zlib_inflate/UPSTREAM.json) | [madler/zlib](https://github.com/madler/zlib) 1.3.1 | tag v1.3.1, `51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf` | Zlib | [LICENSE](vendor/ord_zlib_inflate/LICENSE) | inflate, checksums, `zutil`, and their headers |
| [`ord_xxhash`](vendor/ord_xxhash/UPSTREAM.json) | [Cyan4973/xxHash](https://github.com/Cyan4973/xxHash) 0.8.3 | tag v0.8.3, `e626a72bc2321cd320e953a0ccf1584cad60f363` | BSD-2-Clause | [LICENSE](vendor/ord_xxhash/LICENSE) | `xxhash.h` only |
| [`ord_siphash`](vendor/ord_siphash/UPSTREAM.json) | [veorq/SipHash](https://github.com/veorq/SipHash) | `32d067603b93b47828700880649198e0bfbbcffa` | CC0-1.0 OR MIT | [LICENSE_CC0](vendor/ord_siphash/LICENSE_CC0), [LICENSE_MIT](vendor/ord_siphash/LICENSE_MIT) | `siphash`, `halfsiphash` |
| [`ord_jsmn`](vendor/ord_jsmn/UPSTREAM.json) | [zserge/jsmn](https://github.com/zserge/jsmn) | `25647e692c7906b96ffd2b05ca54c097948e879c` | MIT | [LICENSE](vendor/ord_jsmn/LICENSE) | `jsmn.h` |
| [`ord_inih`](vendor/ord_inih/UPSTREAM.json) | [benhoyt/inih](https://github.com/benhoyt/inih) r63 | tag r63, `611ab51f8dd7ec583543815b0de693495045fbf8` | BSD-3-Clause | [LICENSE.txt](vendor/ord_inih/LICENSE.txt) | `ini.c`, `ini.h` |
| [`ord_rxi_map`](vendor/ord_rxi_map/UPSTREAM.json) | [rxi/map](https://github.com/rxi/map) | `d6c355fcfb35e5bf71905c0c28ccee34694b4a95` | MIT | [LICENSE](vendor/ord_rxi_map/LICENSE) | `src/map.c`, `src/map.h` |
| [`ord_rxi_vec`](vendor/ord_rxi_vec/UPSTREAM.json) | [rxi/vec](https://github.com/rxi/vec) | `20e84224ceb29a8f76d2b9d0ccfc547258a14ec5` | MIT | [LICENSE](vendor/ord_rxi_vec/LICENSE) | `src/vec.c`, `src/vec.h` |

Notes:

- musl's `COPYRIGHT` lists third-party exceptions for `src/regex`, `src/math`,
  `src/complex`, `src/crypt`, and the arm and aarch64 `memcpy`/`memset`
  assembly. None of those files is vendored. `src/stdlib/qsort.c` is Valentin
  Ochs' smoothsort and carries its own MIT notice in the file.
- SipHash is also offered under Apache-2.0 WITH LLVM-exception. That
  alternative is not declared, and its licence text is not vendored.
- xxHash's repository also holds GPL-2.0 command-line sources. Only the
  BSD-2-Clause library header is vendored.
