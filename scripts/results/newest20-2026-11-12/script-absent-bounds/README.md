> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# GNU absent-marker pipeline diagnosis

The canonical `-T` INSERT script is parsed with `default_precedes=false`,
`has_output_addresses=true`, `owns_addresses=false`, and one INSERT group.
`parsed-script.txt` records a probe linked directly to the already compiled
argument-parser library used by the candidate. The Rust probe is retained
alongside it; its input script is the original aligned-marker fragment.

The description contains an aligned header and one named assignment, with
no input and no dot assignment in its body. GNU binning therefore creates
no OutputSection record. The evaluated address lives in
`PassResult.replayed.empty.listed`, as recorded by the absent-command walk.
Earlier fixes that only inspected output records could not see this marker.
Furthermore, refreshing only positional-script defaults could not affect
this explicit `-T` path because its `default_precedes` value is false.

The repair uses the measured absent-header address and the existing INSERT
statement-bound replay before that positional-only guard. It supplies the
following automatic image-end bindings while respecting explicit user
assignments. It leaves the inputless description unmaterialized.
