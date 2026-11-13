> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# Raw report logs

These shards preserve the remaining loose command logs byte for byte, including original whitespace. Every member was decompressed and its SHA-256 and size verified before any plaintext report copy was removed. `logical-path-manifest.json` records each original path relative to the report root. Extract every `raw-logs-*.tar.gz` into that root to restore identical files at their original paths. Historical JSON records and hashes are unchanged; their referenced log paths can be restored this way. Original `/tmp` logs and all earlier archives remain untouched. Earlier separately archived log groups remain in their original archive directories.
