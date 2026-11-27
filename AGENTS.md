Commit as `kevinheavey` (author and committer), set in the repository config.

Keep GitHub Actions workflows `workflow_dispatch`-only. Do not dispatch or rerun CI unless asked.

Keep raw logs, profiles, archives and other bulk output out of Git, and do not split archives to fit.

Before committing, run `scripts/check-crate-size.py`, `scripts/check-wildcard-imports.py`, `scripts/check-path-attributes.py`, `scripts/check-env-reads.py`, `scripts/check-pub-use.py` and `scripts/check-git-size.py`.

New workspace members need `[lints] workspace = true`.
