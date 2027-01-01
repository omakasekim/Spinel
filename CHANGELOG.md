# Changelog

All notable changes to this project will be documented in this file.

## [0.4.1] - 2027-01-02

### Fixed
- A universal Mach-O whose segment claims a file offset near the 64-bit limit ended `sections` and `diff` in an integer overflow panic (Debug and ReleaseSafe builds) or showed a small wrapped offset (ReleaseFast). The offset now saturates and the entry is flagged as truncated.

## [0.4.0] - 2026-12-24

### Fixed
- `diff` compared every matched pair of sections without a limit, so two small files whose section tables all claim the whole file kept it busy for minutes. The comparison now has a work cap; pairs past it are reported as `not_compared` (new JSON count and status).
- `diff` called a section unchanged when only its executable or writable flag changed. It is now modified, and the text output shows the flag change.
- Sections of a dSYM file that carry no data (file offset 0) were measured from the Mach-O header and got an invented entropy. They are now marked as having no file data.
- `spinel_block_diff` overflowed for block sizes near the 32-bit limit.
- `diff` reported an out-of-memory condition as "sections unavailable"; it now fails with exit status 1.
- A failed write to standard output says so, with exit status 1.

### Added
- PE section names in the base64 form `//AAAAAA`, which LLVM writes for string table offsets past 9,999,999, are resolved.
- Tests for each point above, and an allocation-failure test over `scan`, `sections` and `diff`. Tests grow from 45 to 51.

## [0.3.0] - 2026-12-22

### Performance
- `spinel scan` computed every window entropy three times (once for the profile, twice for region detection). Regions now come from the profile values already computed (`findHighEntropyRegionsFromValues`).
- Window entropy can use a table of the per-bin terms `p * log2(p)` (`fillTermTable`, `WindowIterator.initTable`), which replaces 256 divisions and logarithms per window with lookups. The terms are computed with the same operations, so results are bit-identical. `scan` uses it for windows up to 1 MiB.
- On a 22 MB Mach-O (aarch64 macOS, ReleaseFast): default scan 0.26 s to 0.09 s; `--step 1` 23.6 s to 2.5 s. Peak memory unchanged.

### Added
- Differential test: table-based and plain window entropy agree bit for bit, and value-based and data-based region detection return identical regions (400 random cases). Tests grow from 44 to 45.

### Changed
- `spinel_version` returns `0x000300`.

## [0.2.0] - 2026-11-20

### Added
- Section table parsers for ELF (32/64-bit, little and big endian, extended section numbering, PT_LOAD fallback for files without section headers), PE32/PE32+ (long `/N` names through the COFF string table, image base) and Mach-O (32/64-bit, both byte orders, universal slices, zerofill sections, section-less segments), with per-section entropy, executable/writable/packed flags and a packer verdict (UPX, ASPack, MPRESS, Petite, Themida, VMProtect, Enigma, NsPack, or high-entropy executable code).
- Structural diff engine: section matching by segment, name and occurrence with size, entropy, differing-byte and byte-distribution distance per section; block-level comparison that separates in-place changes from relocated blocks (hash lookup confirmed byte for byte).
- High-entropy region detection that merges overlapping qualifying windows into byte ranges with mean and peak entropy.
- CLI subcommands `scan`, `sections`, `diff` and `version`, each with `--json` output. Running `spinel` without arguments still prints the sample analysis.
- WebAssembly exports `spinel_version`, `spinel_window_count`, `spinel_buffer`, `spinel_inspect`, `spinel_sections`, `spinel_high_entropy_regions`, `spinel_block_diff` and `spinel_histogram_distance`, and a `zig build wasm` step.
- Tests: differential test of the incremental sliding window against the reference implementation, property tests for region merging and block diff, parser fixtures for every format and byte order, a 20,000-case header mutation fuzz test, JSON validity tests for every subcommand, and ABI tests for the exports.

### Changed
- Sliding-window entropy updates one histogram incrementally instead of recounting every window; results are bit-identical.
- `spinel_detect_format` now recognizes universal (fat) Mach-O binaries (returns 2), which 0.1.0 reported as raw; Java class files, which share the magic, still return raw.
- In the WebAssembly build, all exports check pointer ranges against memory size and return an empty result instead of trapping; output pointers may be unaligned.
- A zero window or zero step passed to `spinel_sliding_window` returns 0 instead of filling the output with repeated values.
- The WebAssembly module is now about 16 KB.
- CI: fixed the `mlugg/setup-zig` pin and added a CLI smoke test.

## 0.1.0 - 2026-11-08

### Added
- Initial release of Spinel high-entropy binary section map and structural diff engine.
- Shannon entropy calculator with sliding-window analysis and Braille sparkline generation.
- Format detection for ELF, Mach-O, and PE binary headers.
- Freestanding WebAssembly compilation target yielding a 1.3 KB artifact for client-side forensics.
