# Lazy shared-library symbols

Status: approved 2026-11-13; stages 1-4 landed (see Outcome), stage 5 not needed. Numbers are for a small C++ PIE linked against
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

1. **Lookup over `.gnu.hash`** (done, 53d26c74c0), with a test that checks it against the eager map
   for every key of every system library on the host. No caller changes.
2. **(done with 3) `defs` becomes `bald_dso_definitions::Definitions`**: point lookups answer from the table and
   fill only the records they reach; the map is built on the first walk or edit, by the inserts the
   parse used to make, so its order is unchanged. `BALD_DEFS_TRACE=1` prints every walk's call site.
3. **(done with 2) Exact libraries walk in symbol order.** A library is exact when its table covers every
   definition and no two definitions claim one key (checked within each hash bucket, comparing
   names only on equal hashes). Its `keys()`/`iter()`/`len()` then come from a key list in symbol
   order, never from the map, even after an edit builds one (edits filter the list), so passes that
   pair positions across walks (`dso_name_globals` with aliases, start/stop counts) stay aligned.
   Order leaks into .dynsym export order; allowed by docs/output-order-policy.md, checked for
   determinism and runtime behaviour.
4. **(done for the default path, badb319963) Walk-heavy passes stop walking**: archive seeding, the export-candidate scan and as-needed
   selection probe by name where the other side is smaller.
5. **(not needed: the lazy table holds archive members' definitions only) Extraction stops inserting library names into the lazy table**; an unresolved name probes the
   libraries in command-line order and competes with archive providers by position.

Stages 2-3 landed together: no pass builds a map in a small link in either personality; the
parse builds the key list in its one pass. Small C++ link 4.7 -> 4.5 ms (expand 1.06 -> 0.86,
resolve 0.29 -> 0.22, but the post-layout shared-library check 0.05 -> 0.13, now on lookups);
README links byte-identical except ClickHouse (libc imports in symbol order; deterministic).

In a default (LLD) small link, the passes that walk are: `export_candidate_names`, layout aliases
(`bald-layout-dyn-info/src/aliases.rs`), as-needed selection (`bald-layout-dyn-select`), and archive
seeding (`bald-resolve-extract-seed-inputs`). GNU mode walks in about fifteen more places.

## Outcome

Small C++ link (prog.rsp above), medians: 4.7 ms before stage 2, 4.5 after it, 4.2 after stage 4.
libstdc++'s parse on the main thread went 0.74 -> ~0.28 ms (light pass plus key list); layout
0.64 -> 0.51 ms; the post-layout shared-library check is back at its old 0.06 ms. Library-name work
left: the key list's ~550 KB per libstdc++ (page faults in the parse), archive seeding's probe of
every key (~0.15 ms CPU, across workers), the one-time duplicate-key check (~0.07 ms CPU), and
`export_candidate_names`' copy plus a lookup of every key in layout. GNU mode still walks in the
places listed above, now in symbol order without a map.
