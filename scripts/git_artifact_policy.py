"""Keep reproducible audit inputs and small records; store bulk output elsewhere."""

from pathlib import PurePosixPath

SOURCE_SUFFIXES = {
    ".py", ".sh", ".mjs", ".js", ".ts", ".c", ".cc", ".cpp", ".cxx",
    ".h", ".hpp", ".s", ".asm", ".rs", ".ld", ".lds", ".wat", ".wast",
    ".tcl", ".cmake", ".go", ".java", ".ps1", ".bat", ".diff", ".patch",
}
SMALL_RECORD_SUFFIXES = {
    ".json", ".toml", ".yaml", ".yml", ".txt", ".csv", ".tsv", ".rsp",
    ".tbd", ".lock",
}


def violation_reason(path: str, size: int) -> str | None:
    if path == "CORRECTNESS-BACKLOG.md":
        return "generated backlogs must be at most 64 KiB" if size > 64 * 1024 else None
    if not path.startswith(("clanker-docs/audit34/", "scripts/results/")):
        return None
    name = PurePosixPath(path).name.lower()
    suffix = PurePosixPath(name).suffix
    if suffix in SOURCE_SUFFIXES or name in {"makefile", "cmakelists.txt", "license", "copying"}:
        return None
    if suffix in {".md", ".rst"}:
        limit = 256 * 1024
    elif suffix in SMALL_RECORD_SUFFIXES or name == "readme":
        limit = 64 * 1024
    else:
        return "store raw logs, profiles, archives and compiled outputs outside Git"
    return f"audit records must be at most {limit // 1024} KiB" if size > limit else None
