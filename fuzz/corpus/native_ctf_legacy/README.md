Independently encoded 40-byte legacy headers from the GNU CTF wire definitions.

The 16 seeds span wire versions 1 and 3, both byte orders, zlib/plain payloads, and internal/external integer names. Each has one object binding, one legacy inline variadic function with two integer arguments, and a distinct variable binding. Wire1 object IDs use one final 16-bit alignment word. `native_ctf_legacy` supplies bounded, separate ELF strings and symbol names. The contract tests assert the decoded records and both complete merge/serialization paths.
