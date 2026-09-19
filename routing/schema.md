# `bald.workload-shape` record contract

Each successful full ELF link writes one newline-terminated UTF-8 JSON object
when `BALD_ROUTE_DIR` is set. Bald writes a new dot-prefixed temporary file and
atomically renames it to `route-*.json`, so collectors can ignore temporary
files without observing a partial record. Recording failures are reported but
do not invalidate an otherwise successful link.

Consumers require the current schema and measurement contract:

```json
{
  "schema": "bald.workload-shape"
}
```

Validate records with `scripts/route_contract.py`. Counts and sizes are unsigned integers; an unavailable
estimate is JSON `null`, not zero.

## Privacy and identity

Records contain no command line, input path, output path, symbol name, section
name, host name, repository identity, or file contents. `workload_id` is
nullable and copies the explicitly supplied `BALD_ROUTE_WORKLOAD_ID` value.
Collectors should use an opaque identifier.

`recorded_unix_ns` and `pid` distinguish invocations but are not stable
workload identity.

## Top-level groups

- `platform`: operating system, architecture, available CPUs, SMT width, and
  an optional performance-core count on a proven hybrid machine.
- `measurement`: exact wall, CPU, minor-fault, and exclusion scopes.
- `route`: requested-thread source and the pool lifecycle actually used.
- `semantics`: flags that materially change link work.
- `command`: cheap pre-expansion command shape and byte estimate.
- `expanded`: units found after opening archives and compound inputs.
- `post_lto`: units remaining after linker-plugin processing.
- `extraction`: archive members selected by the reachability fixpoint.
- `live`: counts and byte volumes from parsed live objects.
- `result`: final output byte size.
- `phases`: ordered phase deltas and cumulative wall time.

## Route

A refined automatic record can contain:

```json
{
  "thread_source": "automatic",
  "requested_threads": null,
  "pool_lifecycle": "fresh",
  "bootstrap_workers": 4,
  "intermediate_workers": 8,
  "workers": 16,
  "refinement_phase": "extraction"
}
```

Fields have these meanings:

- `thread_source` is `argument`, `rayon_env`, or `automatic`.
- `requested_threads` is the explicit count, or `null` for automatic policy.
- `bootstrap_workers` is the pool used for input expansion.
- `intermediate_workers` names a distinct discarded pool when refinement
  occurred; otherwise it is `null`.
- `workers` is the final pool used for the remaining link phases.
- `refinement_phase` is `"extraction"` when the production post-extraction
  policy changed pools; otherwise it is `null`.
- `pool_lifecycle` is `single`, `fresh`, or `precreated`.

`intermediate_workers` and `refinement_phase` must either both be null or both
be present.

## Workload shape

`semantics` contains:

```text
gc_sections, icf, static, pie, shared, relocatable, incremental,
strip_all, strip_debug, compress_debug, build_id
```

`command` contains:

```text
inputs, direct_files, libraries, frameworks, whole_archive_inputs,
estimated_input_bytes
```

Both `expanded` and `post_lto` contain:

```text
units, bytes, objects, object_bytes, archive_members,
archive_member_bytes, lto, lto_bytes, dsos
```

`bytes` is the sum of object, archive-member, and LTO bytes. DSO file bytes are
not included.

`extraction` contains `archive_members_selected` and
`archive_member_bytes_selected`.

`live` contains:

```text
objects, object_bytes, dsos, sections, alloc_sections,
alloc_section_bytes, executable_section_bytes, merge_section_bytes,
debug_section_bytes, unwind_section_bytes, symbols, global_symbols,
relocations, alloc_relocations, comdat_groups
```

`result.output_bytes` is read from the completed output file.

## Measurement and phases

`measurement` contains the following fixed scopes:

- wall: main entry through output completion and plugin cleanup;
- CPU and minor faults: the link process, reaped descendants, and the pre-fork
  coordinator through its pre-fork snapshot;
- excluded work: route-observation probes, record serialization, success
  notification, and teardown after notification; and
- excluded resources: coordinator work after its pre-fork snapshot and
  descendants that were not reaped.

Each phase object contains:

```text
name, wall_ns, cpu_ns, child_cpu_ns, minor_faults,
child_minor_faults, arena_bytes, total_wall_ns
```

`cpu_ns` and `minor_faults` include the corresponding child values.
`total_wall_ns` is cumulative from the measurement start. A complete non-LTO
record normally ends at `write`; an LTO record may end at `lto-cleanup`.

The analysis tools define objectives as follows:

- `total`: the terminal phase's `total_wall_ns`;
- `post-expand`: terminal cumulative wall minus the `expand` boundary; and
- `post-pool`: terminal cumulative wall minus the `route-pool` boundary.
