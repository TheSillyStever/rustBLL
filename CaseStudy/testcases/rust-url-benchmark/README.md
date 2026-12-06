# Rust URL recovery benchmark

The archive contains 32 stripped Windows x86-64 MSVC PE executables. Each split
has eight cases built at optimization levels 3 and z. The executables use
case-neutral filenames. The manifest maps each filename to its split, case,
and profile. For a blind run, pass only the selected executables to the
extractor and keep the manifest, sources, and oracle on the scoring side.

Every hostname ends in .invalid. The splits have disjoint hostnames, UTF-8
byte lengths of URL paths (including the known dynamic prefixes), and query
strings. The fixtures perform no networking. The HTTP mock builds a request
view and consumes its URL into a volatile process-local digest. The parts,
wide, and logging sinks also consume their inputs into that digest.

| Case | What the executable exercises |
| --- | --- |
| Direct | A UTF-8 URL literal at the HTTP sink. Exactly one executable, the development level-3 variant, also sends that exact literal to the log sink at a separate callsite. |
| Adjacent | Two byte slices into one contiguous backing string. The URL and log text meet at the split offset with no intervening NUL. |
| Owned | A URL copied with Rust's String::from and passed to the HTTP sink from a live process-heap allocation. |
| Fragmented | Two distinct calls, each with three UTF-8 slices. The host and path pairings are defined per callsite. |
| Dynamic | Static scheme and host, followed by a path assembled from a static prefix and the value of FIXTURE_ROUTE. The known prefix is part of the path argument. |
| Obfuscated | The pinned obfstr macro decodes the URL into stack storage. The full URL has no contiguous UTF-8 or UTF-16LE plaintext occurrence in the file. |
| Unicode | A raw UTF-8 URL with non-ASCII characters and a different NUL-terminated UTF-16LE URL with a surrogate pair. |
| Logging | Two URLs, a drive-letter path, and a UNC path. All four uses go to the log sink. |

## Sink ABI

Each executable exports the following functions under the Win64 C ABI. Sizes
are 64-bit, and the first four arguments use RCX, RDX, R8, and R9. For
fixture_parts, the path pointer and length are at RSP+0x28 and RSP+0x30 on
entry to the sink.

```c
void fixture_http(const uint8_t *url, size_t bytes);
void fixture_parts(const uint8_t *scheme, size_t scheme_bytes,
                   const uint8_t *host, size_t host_bytes,
                   const uint8_t *path, size_t path_bytes);
void fixture_wide(const uint16_t *url, size_t code_units);
void fixture_log(const uint8_t *text, size_t bytes);
```

The scheme is the text before ://. The path slice starts with / and includes a
query when one is present. The wide length excludes the terminating NUL.
UTF-8 slices carry byte counts. The entry point is custom, with no CRT. The
allocator uses the Windows process heap. The four exports remain present even
in executables whose entry path never invokes them.

The dynamic fixtures accept 1–47 ASCII URL-unreserved characters in
FIXTURE_ROUTE. Valid values run the sink and exit with code 0. Missing,
oversize, or invalid values exit with code 2. The sinks do not print. The
verification report records the two observed paths for each dynamic fixture.

## Ground truth

Both expected.json and verification.json are keyed by exact executable
filename. Use the former for scoring and the latter to audit the result.
The two builds of a case use the same fixture values. The direct fixture's
extra logging use is specific to the development level-3 executable.

- **raw_strings** lists distinct logical strings or fragments and their
  encodings. Contiguous file occurrences have file offsets and RVAs. A
  runtime-decoded string has no such location. The adjacent case separately
  records the unsplit physical string in **backing_storage**. Its two slices
  are the logical recovery targets.
- **uses** gives each value's role, sink, argument, and callsite RVA. The
  callsite is the RVA of the transfer instruction in the executable. A shared
  literal has one raw-string entry and separate use entries. A dynamic
  path-prefix use has **match** set to **prefix**, with an unknown remainder.
- **relevant** is the deduplicated projection onto value and role for
  network-role sink uses. A logging-only executable has an empty list.
- **expected_urls** contains the complete raw URL and its corresponding URI
  for each complete network sink invocation. Percent encoding uses the
  UTF-8 representation of the non-ASCII characters, including for the wide
  source. Pair fragments only within one callsite. When **partial** is true,
  **partial_url** gives the known components, and **expected_urls** is empty.
  The sampled runtime paths are verification evidence, outside the scoring
  oracle.
- For the obfuscated case, **representation** is **runtime_decoded**.
  Record pure static decoding and emulation-assisted decoding separately
  when comparing extractor results. The verifier used x86-64 emulation
  to validate the value. An extractor can still recover it via static analysis
  of the decode logic.

## Build and verify

The reference build used the official Linux x86-64 Rust 1.85.1 toolchain and
its bundled LLD 19.1.7. The Windows MSVC target's Rust libraries are required.
No Windows SDK or MSVC installation is needed on the reference host. The
obfstr 0.4.4 source is vendored. Build steps after toolchain installation use
only local inputs.

```sh
rustup toolchain install 1.85.1 --profile minimal --target x86_64-pc-windows-msvc
python3 build.py --output ../rebuild
python3 -m pip install -r requirements-verify.txt
python3 verify.py --check
python3 verify.py --directory ../rebuild
cmp manifest.json ../rebuild/manifest.json
cmp expected.json ../rebuild/expected.json
cmp verification.json ../rebuild/verification.json
```

Run these commands from the extracted directory. Python 3.9 or later is
required. To select a standalone Rust distribution, pass its compiler with
build.py --rustc. The build uses a fixed macro seed, a fixed filename-order
seed, relative source names, path remapping, and reproducible linking.
Both profiles use fat LTO, one codegen unit, symbol stripping, no linker debug
information, panic abort, and /OPT:NOICF. The manifest includes expanded
compiler arguments with three location placeholders, environment overrides,
toolchain fingerprints, and source and binary SHA-256 hashes.

The verifier parses the final PE headers, exports and imports, then recursively
disassembles from the PE entry RVA. It follows both sides of conditional
branches and resolves the small import address table. It fails on unresolved
indirect control flow. It requires an exact match between the reachable sink
transfers and the case specification. It then maps the same PE in Unicorn,
models the imported Kernel32 calls, executes from entry, and captures the
arguments at the actual sink entry addresses. The emulator runs the sink bodies.
Verification includes the heap allocation and free, raw byte layout, Unicode
length and terminator, runtime path variability, and absence of network sink
calls in logging-only executables. This run used emulation for the runtime
checks. See verification.json for the disassembled callsite RVAs, machine
bytes, import lists, and per-run argument observations.
