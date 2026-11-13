> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../../docs/audit34/ARTIFACTS.md).

# GNU alignment oracle control

The original `gnu_static_empty_aligned_insert_after_rodata_keeps_rodata_read_only`
method assumes an inputless `. = ALIGN(64)` body always allocates no storage.
That assumption depends on the incoming address. GNU ld 2.44 retains NOBITS
padding when the alignment actually advances dot, and that writable padding
can merge the surrounding read-only sections into a writable LOAD and remove
GNU_RELRO. These are the same flags the original method calls a bald failure.

`main.c` and `table.ld` reproduce the original compiler-generated program and
script. Build with `gcc -static main.c -Wl,-T,table.ld -o a.out`. Append
`const char alignment_control[N] __attribute__((used)) = {1};` for each
nonzero N in `reference-controls.json`, then repeat the same build. The added
constant is not read by the program. Every executable still prints `ro 0`.
GNU's table has no allocated bytes for the original, N=1, and N=32, but has
32 bytes of writable NOBITS padding for N=16 and N=48; the latter two lose
RELRO. Source/binary hashes, tool versions, all LOAD headers and the table
section headers are retained in the JSON.

The original failing method remains unchanged. A proposed workaround that
promoted every inputless ALIGN into output alignment was discarded: it would
change GNU-compatible behavior for dynamic links and writable/RELRO INSERT
positions. No production change is credited to this oracle control.
