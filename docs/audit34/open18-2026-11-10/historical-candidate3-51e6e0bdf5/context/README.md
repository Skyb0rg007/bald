> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../../ARTIFACTS.md).

# Verified functional evidence

Every regular file is stored byte for byte, including original whitespace and line endings. The logical manifest maps original paths to archive members and pins SHA-256 and sizes. Symlink target text is preserved without following it. No original evidence was deleted. This explicit small performance tree includes its generated measurement inputs, outputs, cache data and raw counters; CLI executables and SDK trees are not copied.

Extract each shard into a fresh directory to recover group-relative paths. Use the logical manifest when restoring an original absolute path. Every shard member was streamed through decompression and verified, then original inputs were rechecked.
