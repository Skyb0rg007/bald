# Archived audit artifacts

This directory keeps regression sources, generators, concise reports, and small manifests. Raw logs, profiles, compressed archives, compiled outputs, and large measurement dumps are stored outside Git.

The complete pre-cleanup history is retained in the Git bundle identified by [artifacts.json](artifacts.json). Its SHA256 verifies the archive; obtain the bundle from the repository maintainer. The cleanup workspace retains it as `/workspace/bald-before-artifact-cleanup.bundle`.

To inspect an archived file:

```sh
git clone /path/to/bald-before-artifact-cleanup.bundle /tmp/bald-audit-archive
git -C /tmp/bald-audit-archive show main:docs/audit34/path/to/artifact
```

Legacy reports describe checks performed at their recorded source snapshots. References to raw files now refer to the archived copy. Earlier literal commit IDs may have changed during history cleanup; use the archive's log and file paths to locate the relevant snapshot.

Run generators in a workspace outside this checkout. Copy generators there first if they write output next to their own source file.

For new work, store bulk output in artifact storage and commit its location/checksum and a concise summary. Run `python3 scripts/check-git-size.py` before committing.
