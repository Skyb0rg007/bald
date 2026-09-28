# `bald.workload-shape` record contract

With `BALD_ROUTE_DIR` set, each successful full ELF link writes one
newline-terminated UTF-8 JSON object with `"schema": "bald.workload-shape"`.
Bald writes a dot-prefixed temporary file and atomically renames it to
`route-<unix-ns>-<pid>-<sequence>.json`, so collectors never see a partial
record. A recording failure is reported but does not fail the link.

[`scripts/route_contract.py`](../scripts/route_contract.py) validates records;
the routing scripts reject anything else. The writer is
[`crates/bald-route/src/lib.rs`](../crates/bald-route/src/lib.rs). Counts and
sizes are unsigned integers; an unavailable value is JSON `null`, not zero.

## Privacy and identity

Records contain no command line, input or output path, symbol or section name,
host name, repository identity, or file contents. `workload_id` is `null` or
the value of `BALD_ROUTE_WORKLOAD_ID`; use an opaque label. `recorded_unix_ns`
and `pid` distinguish invocations but do not identify a workload.

## Top-level groups

- `platform`: `os`, `arch`, `available_cpus`, `logical_per_core`, and
  `performance_cores` (non-null only on a proven hybrid host).
- `measurement`: fixed wall, CPU, minor-fault, and exclusion scopes.
- `route`: requested-thread source and the pool lifecycle actually used.
- `semantics`: flags that materially change link work.
- `command`: cheap pre-expansion command shape and byte estimate.
- `expanded`: units found after opening archives and compound inputs.
- `post_lto`: units remaining after linker-plugin processing.
- `extraction`: archive members selected by the reachability fixpoint.
- `live`: counts and byte volumes from parsed live objects.
- `result`: final output byte size.
- `phases`: ordered phase samples with cumulative wall time.

## Route

A refined automatic record looks like:

```json
{
  "thread_source": "automatic",
  "requested_threads": null,
  "pool_lifecycle": "fresh",
  "bootstrap_workers": 8,
  "intermediate_workers": 8,
  "workers": 16,
  "refinement_phase": "expanded"
}
```

- `thread_source`: `argument`, `rayon_env`, or `automatic`.
- `requested_threads`: the explicit count, or `null` for automatic policy.
- `pool_lifecycle`: `single`, `fresh`, or `precreated`.
- `bootstrap_workers`: the pool used for input expansion.
- `intermediate_workers`: the discarded pool when a refinement replaced it,
  otherwise `null`.
- `workers`: the pool used for the remaining link phases.
- `refinement_phase`: `"expanded"` when a post-expansion refinement changed
  pools, otherwise `null`. It is null exactly when `intermediate_workers` is.

## Workload shape

`semantics` (`icf` and `compress_debug` are strings, the rest booleans):

```text
gc_sections, icf, static, pie, shared, relocatable, incremental,
strip_all, strip_debug, compress_debug, build_id
```

`command`:

```text
inputs, direct_files, libraries, frameworks, whole_archive_inputs,
estimated_input_bytes
```

`expanded` and `post_lto`:

```text
units, bytes, objects, object_bytes, archive_members,
archive_member_bytes, lto, lto_bytes, dsos
```

`bytes` is object plus archive-member plus LTO bytes; DSO file bytes are
excluded.

`extraction`: `archive_members_selected`, `archive_member_bytes_selected`.

`live`:

```text
objects, object_bytes, dsos, sections, alloc_sections,
alloc_section_bytes, executable_section_bytes, merge_section_bytes,
debug_section_bytes, unwind_section_bytes, symbols, global_symbols,
relocations, alloc_relocations, comdat_groups
```

`result.output_bytes` is read from the completed output file.

## Measurement and phases

`measurement` holds fixed scope strings that validators compare exactly:

- wall: main entry through output completion and plugin cleanup;
- CPU and minor faults: the link process, reaped descendants, and the pre-fork
  coordinator up to its pre-fork snapshot;
- excluded work: route-observation probes, record serialization, success
  notification, and teardown after notification;
- excluded resources: coordinator work after its pre-fork snapshot and
  unreaped descendants.

Each phase object contains:

```text
name, wall_ns, cpu_ns, child_cpu_ns, minor_faults,
child_minor_faults, arena_bytes, total_wall_ns
```

`cpu_ns` and `minor_faults` include the child values. `total_wall_ns` is
cumulative from the measurement start. A non-LTO record normally ends at
`write`; an LTO record may end at `lto-cleanup`.

The analysis objectives are:

- `total`: the terminal phase's `total_wall_ns`;
- `post-expand`: terminal cumulative wall minus the `expand` boundary;
- `post-pool`: terminal cumulative wall minus the `route-pool` boundary.
