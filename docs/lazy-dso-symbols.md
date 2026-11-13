# Lazy shared-library symbols

Status: approved 2026-11-13, in progress. Numbers are for a small C++ PIE linked against
libstdc++, libm, libc and libgcc_s (gcc's captured command, BALD_CACHE=0, 7950X3D), 4.6 ms.

## Why

Every shared library's whole `.dynsym` becomes an eager `SharedObject::defs` map: a `DsoSym`
record per symbol, a base-name key per visible definition and a `name@version` key per versioned
one. libstdc++ alone is 6,288 symbols and ~12,500 keys. Building it is the longest job of
expand (0.74 ms on the main thread, which the four workers then wait for), and two later passes
walk every key again:

| Library-name work on the critical path | ms |
|---|---|
| expand: `SharedObject::parse_with_policy` (libstdc++) | 0.74 |
| extract: inserting every library name into the lazy table | 0.10-0.15 |
| layout: `export_candidate_names` (22k names), then a lookup of each | 0.15 |

A small program uses a few hundred of those names. The runtime loader never builds such a map:
it answers each lookup from the library's `.gnu.hash`.

## Design

`SharedObject` keeps the parsed headers and gains a `Symbols` view over `.dynsym`, `.dynstr`,
`.gnu.version` and `.gnu.hash`:

- **Lookup** (`definition(name)`): hash, Bloom filter, bucket and chain, then the same rules the
  eager map encodes: a base name resolves to the first non-hidden strong definition, else the first
  non-hidden weak one; `base@version` resolves to the first definition of `base` with that version,
  hidden or not; an exact name match wins over the `@` reading, as the eager map's insertion order
  does.
- **Records**: a `DsoSym` is computed from its `Sym` when looked up. Callers that turn a record back
  into its symbol index get the index with it, not by pointer arithmetic on an arena slice.
- **Enumeration**: passes that need every name walk `.dynsym` in symbol order (definitions, then
  `name@version` keys, matching what the map holds), not hash-map order.
- **Fallback**: a library without `.gnu.hash`, with defined globals below `symoffset`, or with an
  `@` in a dynamic symbol name keeps the eager map. Behaviour is the same either way.

## Stages

Each stage lands separately, gated by the full suite against a control at the same base, README
byte identity in both personalities where order does not change, and the scorecard harness.

1. **Lookup over `.gnu.hash`**, with a test that checks it against the eager map for every name
   (base and versioned) of every system library on the host. No caller changes.
2. **Point lookups move to `definition()`**: `defs.get`/`contains_key` callers. Output unchanged.
3. **Enumeration moves to symbol order**: `defs.keys()/iter()` callers, including the positional
   ones (`dso_name_globals`, aliases, start/stop counts, demand candidates) that rely on two walks
   giving the same order. Output may change where order leaks (.dynsym export order); allowed by
   docs/output-order-policy.md, checked for determinism and runtime behaviour.
4. **Extraction stops inserting library names into the lazy table**; an unresolved name probes the
   libraries in command-line order and competes with archive providers by position.
5. **The eager map goes** (kept only for the fallback and the LTO paths that edit it); the parse
   reads headers only.

The parse gain arrives only at stage 5; stages 1-4 must not regress.
