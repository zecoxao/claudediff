# claudediff

A small, dependency-free **BinDiff-style function matcher** for two versions of
the same binary. It builds a verified `old address -> new address` map using
version-stable semantic anchors (imported-API calls, referenced strings, named
globals) and then **call-graph propagation**, instead of fragile raw byte
signatures.

It was written to solve a real problem: re-basing a large injected payload whose
hundreds of hardcoded call targets had moved between two releases of the same
program, where a single wrong address crashes the target. Byte-signature
matching alone was unreliable because the code had been *reorganized*, not just
shifted — so functions needed to be matched by *meaning*, the way
[BinDiff](https://github.com/google/bindiff) does.

## Why not just use BinDiff?

BinDiff is excellent, but its released builds lag new IDA versions and its
database format can break across upgrades (e.g. IDA 9.5). `claudediff` needs
nothing but IDA's headless exporter and Python's standard library, and the
matching algorithm is small enough to read in one sitting and tune for your
target.

## How it works

1. **Export** (`claudediff export`): a headless IDA pass (`ida_export.py`,
   run via `idat`) dumps, per function: size, instruction count, callees,
   referenced **strings**, referenced **named symbols** (imports/globals), and
   the prologue bytes.
2. **Match** (`claudediff match`): 
   - *anchor pass* — functions with a unique, identical `(strings | named refs)`
     fingerprint in both binaries are matched with high confidence; exact
     non-auto symbol names match too;
   - *propagation* — from each matched pair, unmatched neighbors in **both**
     directions (callees *and* callers) are matched to each other by a secondary
     score (size / instruction-count closeness, prologue similarity, shared
     anchors), accepting a pair only when it is an unambiguous **mutual** best
     (A's best is A', and A''s best is A, each clear of the runner-up). Localized
     candidate sets only; iterates to convergence.
3. **Lookup** (`claudediff lookup`): map any old address through the result.

The matcher is tuned for **precision over recall**: it would rather leave a
function unmatched than emit a wrong pair.

## Install

```sh
pip install -e .
# optional: the local masked-signature verifier uses capstone
pip install -e ".[sig]"
```

## Usage

```sh
# 1) export anchors from each IDA database (needs IDA / idat on PATH or --idat)
claudediff export old.i64 -o export_old.json
claudediff export new.i64 -o export_new.json

# 2) build the address map
claudediff match export_old.json export_new.json -o map.json

# 3) look up a specific address
claudediff lookup map.json 0x91df110
# 0x91df110 -> 0x91424a0  (conf 0.98, via anchor)
```

`export` autodetects `idat` at `C:/idapro/idat.exe`, `/opt/idapro/idat`, etc.;
override with `--idat` or the `IDAT` environment variable.

## Output format

`map.json` maps each matched old address to:

```json
{ "0x91df110": { "new": "0x91424a0", "conf": 0.98, "via": "anchor" } }
```

`via` is `name` (exact symbol), `anchor` (unique string/import fingerprint), or
`prop` (call-graph propagation).

## License

MIT © zecoxao
