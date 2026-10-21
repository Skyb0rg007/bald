#!/usr/bin/env python3
"""Install/restore temporary Linux diagnostic probes; never a production change."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def sha(data):
    return hashlib.sha256(data).hexdigest()


def changes(bald, wild):
    edits = {}

    def replace(root, path, old, new):
        file = root / path
        original, current = edits.get(file, (file.read_bytes(), file.read_bytes()))
        old, new = old.encode(), new.encode()
        if current.count(old) != 1:
            raise RuntimeError(f"expected one patch anchor: {file}: {old!r}")
        edits[file] = original, current.replace(old, new)

    def add(root, path, content):
        file = root / path
        if file.exists():
            raise RuntimeError(f"refusing to overwrite {file}")
        edits[file] = None, content

    probe = Path(__file__).with_name("probe.rs").read_bytes()
    add(bald, "crates/bald-timing/src/probe.rs", probe)
    add(wild, "libwild/src/probe.rs", probe)
    replace(bald, "crates/bald-timing/src/lib.rs", "use anyhow::{Context, Result};",
            "pub mod probe;\n\nuse anyhow::{Context, Result};")
    replace(bald, "crates/bald-timing/src/lib.rs", "pub fn phase(&mut self, name: &str) {",
            'pub fn phase(&mut self, name: &str) {\n        probe::event(name);')
    for crate in ("bald-native-process", "bald-output"):
        replace(bald, f"crates/{crate}/Cargo.toml", "[dependencies]",
                '[dependencies]\nbald-timing = { path = "../bald-timing" }')
        # The added dependency already exists in the workspace lockfile.
        lock = bald / "Cargo.lock"
        original, current = edits.get(lock, (lock.read_bytes(), lock.read_bytes()))
        blocks = current.decode().split("[[package]]")
        for index, block in enumerate(blocks):
            if block.startswith(f'\nname = "{crate}"\n'):
                blocks[index] = block.replace('dependencies = [\n', 'dependencies = [\n "bald-timing",\n', 1)
                break
        else:
            raise RuntimeError(f"missing lock entry {crate}")
        edits[lock] = original, "[[package]]".join(blocks).encode()
    b = lambda path, old, new: replace(bald, path, old, new)
    w = lambda path, old, new: replace(wild, path, old, new)
    b("crates/bald-native-process/src/lib.rs", "    let completion = match run(link, wasm) {",
      '    bald_timing::probe::event("process_start");\n    let completion = match run(link, wasm) {')
    b("crates/bald-native-process/src/lib.rs", "                bald_output_unmap::join_deferred,",
      '                || {\n                    bald_timing::probe::event("deferred_unmap_begin");\n                    bald_output_unmap::join_deferred();\n                    bald_timing::probe::event("deferred_unmap_end");\n                },')
    b("crates/bald-native-process/src/lib.rs", "        unsafe {\n            storage.exit_after_arena_cleanup(",
      '        bald_timing::probe::event("arena_cleanup_begin");\n        unsafe {\n            storage.exit_after_arena_cleanup(')
    b("crates/bald-native-runtime/src/lib.rs", "    let done_fd = if parsed.common.fork {",
      '    bald_timing::probe::event("fork_begin");\n    let done_fd = if parsed.common.fork {')
    b("crates/bald-native-runtime/src/lib.rs", "    if done_fd.is_some() {\n        bald_input_cache_io",
      '    bald_timing::probe::event("link_child_start");\n    if done_fd.is_some() {\n        bald_input_cache_io')
    b("crates/bald-native-runtime/src/lib.rs", "        let mut handoff = Completion::default();",
      '        let mut handoff = Completion::default();\n        bald_timing::probe::event("dispatch_return");')
    b("crates/bald-native-runtime/src/lib.rs", "    output_transaction\n        .publish()",
      '    bald_timing::probe::event("publish_begin");\n    output_transaction\n        .publish()')
    b("crates/bald-native-runtime/src/lib.rs", "    bald_input_cache_store::settle_output_before_release(cache_commit, done_fd.is_some());",
      '    bald_timing::probe::event("publish_end");\n    bald_input_cache_store::settle_output_before_release(cache_commit, done_fd.is_some());\n    bald_timing::probe::event("output_ready");')
    b("crates/bald-native-runtime/src/lib.rs", "        subprocess::notify_parent(fd)",
      '        bald_timing::probe::event("notify_begin");\n        subprocess::notify_parent(fd)')
    b("crates/bald-native-runtime/src/lib.rs", '            .with_kind(ErrorKind::Environment)?;\n    }\n    if let Some(redirect) = redirect {\n        redirect.discard();',
      '            .with_kind(ErrorKind::Environment)?;\n        bald_timing::probe::event("notify_end");\n    }\n    if let Some(redirect) = redirect {\n        redirect.discard();')
    b("crates/bald-output/src/lib.rs", "    write_inner(request, reuse).with_kind(ErrorKind::InternalInvariant)",
      '    bald_timing::probe::span("writer_begin", "writer_end", || write_inner(request, reuse)).with_kind(ErrorKind::InternalInvariant)')
    b("crates/bald-output/src/lib.rs", "    } = write_parallel(ParallelWriteRequest {",
      '    } = bald_timing::probe::span("render_begin", "render_end", || write_parallel(ParallelWriteRequest {')
    b("crates/bald-output/src/lib.rs", "        population,\n    })?;",
      "        population,\n    }))?;")
    b("crates/bald-output/src/lib.rs", "    write_build_id(BuildIdRequest {",
      '    bald_timing::probe::span("build_id_begin", "bytes_complete", || write_build_id(BuildIdRequest {')
    b("crates/bald-output/src/lib.rs", "            .filter(|_| final_bytes && !tail_follows && needed(&file)),\n    });",
      "            .filter(|_| final_bytes && !tail_follows && needed(&file)),\n    }));")
    b("crates/bald-output/src/lib.rs", "    drop(map);\n    if defer_close {",
      '    bald_timing::probe::span("output_unmap_begin", "output_unmapped", || drop(map));\n    if defer_close {')
    w("libwild/src/lib.rs", "pub(crate) mod alignment;", "pub mod probe;\npub(crate) mod alignment;")
    w("wild/src/main.rs", "fn main() {", 'fn main() {\n    libwild::probe::event("process_start");')
    w("libwild/src/subprocess.rs", "    match unsafe { crate::host::process::fork_linker() }? {",
      '    crate::probe::event("fork_begin");\n    match unsafe { crate::host::process::fork_linker() }? {')
    w("libwild/src/subprocess.rs", "            crate::setup_tracing(&args)?;",
      '            crate::probe::event("link_child_start");\n            crate::setup_tracing(&args)?;')
    w("libwild/src/subprocess.rs", "                parent.notify_done();",
      '                crate::probe::event("notify_begin");\n                parent.notify_done();\n                crate::probe::event("notify_end");')
    w("libwild/src/subprocess.rs", "            Ok(0)\n        }\n        LinkerFork::Failed",
      '            crate::probe::event("cleanup_scope_end");\n            Ok(0)\n        }\n        LinkerFork::Failed')
    w("libwild/src/lib.rs", "    let _thread_guard = timing::enter_linker_thread();\n    let thread_pool",
      '    probe::event("link_child_start");\n    let _thread_guard = timing::enter_linker_thread();\n    let thread_pool')
    # Broad boundaries are intentionally semantic descriptions, not claimed
    # one-to-one phase matches with Bald's differently organised pipeline.
    w("libwild/src/lib.rs", "        let loaded = file_loader.load_inputs::<P>",
      '        probe::event("load_begin");\n        let loaded = file_loader.load_inputs::<P>')
    w("libwild/src/lib.rs", "        let loaded = loaded?;",
      '        let loaded = loaded?;\n        probe::event("load_end");')
    w("libwild/src/lib.rs", "        symbol_db.apply_wrapped_symbol_overrides();",
      '        probe::event("symbol_db_end");\n        symbol_db.apply_wrapped_symbol_overrides();')
    w("libwild/src/lib.rs", "        // Now that we know which archive entries",
      '        probe::event("archive_resolve_end");\n        // Now that we know which archive entries')
    w("libwild/src/lib.rs", "        let layout = layout::compute::<P, A, F>(",
      '        probe::event("section_resolve_end");\n        let layout = layout::compute::<P, A, F>(')
    w("libwild/src/lib.rs", "        P::write_output_file::<A, F>(&output, &layout)?;",
      '        probe::event("layout_end");\n        P::write_output_file::<A, F>(&output, &layout)?;\n        probe::event("writer_end");')
    w("libwild/src/lib.rs", "        result\n    }\n\n    pub fn file_system",
      '        probe::event("output_ready");\n        result\n    }\n\n    pub fn file_system')
    w("libwild/src/lib.rs", '        timing_phase!("Drop layout");',
      '        probe::event("layout_cleanup_begin");\n        timing_phase!("Drop layout");')
    w("libwild/src/lib.rs", '        timing_phase!("Drop inputs");',
      '        probe::event("input_cleanup_begin");\n        timing_phase!("Drop inputs");')
    w("libwild/src/file_writer.rs", '        timing_phase!("Write output file");',
      '        crate::probe::event("writer_begin");\n        timing_phase!("Write output file");')
    w("libwild/src/file_writer.rs", "        write_fn(&mut sized_output, layout)?;",
      '        crate::probe::event("render_begin");\n        write_fn(&mut sized_output, layout)?;\n        crate::probe::event("bytes_complete");')
    w("libwild/src/file_writer.rs", "            sized_output.flush()?;",
      '            sized_output.flush()?;\n            crate::probe::event("output_unmapped");')
    w("libwild/src/elf_writer.rs", "    write_file_contents::<C, A>(sized_output, layout)?;",
      '    write_file_contents::<C, A>(sized_output, layout)?;\n    crate::probe::event("render_end");')
    w("libwild/src/elf_writer.rs", "    write_gnu_build_id_note(sized_output, &layout.args().build_id, layout)?;",
      '    crate::probe::event("build_id_begin");\n    write_gnu_build_id_note(sized_output, &layout.args().build_id, layout)?;')
    # Fail before writing anything if a future source change consumes the
    # space needed by probes. The limit also applies to diagnostic builds.
    touched = {bald / "crates" / file.relative_to(bald).parts[1]
               for file in edits if file.is_relative_to(bald / "crates") and file.suffix == ".rs"}
    for crate in touched:
        sources = {file: file.read_bytes() for file in (crate / "src").rglob("*.rs")}
        sources.update({file: new for file, (_, new) in edits.items()
                        if file.is_relative_to(crate / "src")})
        count = sum(len(data.splitlines()) for data in sources.values())
        if count > 1000:
            raise RuntimeError(f"instrumented {crate.name} exceeds the crate-size limit: {count}")
    return edits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("apply", "restore"))
    parser.add_argument("--bald", type=Path, required=True)
    parser.add_argument("--wild", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    args = parser.parse_args()
    state = args.state.resolve()
    manifest = state / "probes.json"
    if args.action == "restore":
        rows = json.loads(manifest.read_text())["files"]
        for row in rows:
            file = Path(row["file"])
            if sha(file.read_bytes()) != row["instrumented_sha256"]:
                raise RuntimeError(f"instrumented file changed; refusing restore: {file}")
        for row in rows:
            file = Path(row["file"])
            if row["original"] is None:
                file.unlink()
            else:
                file.write_bytes((state / row["original"]).read_bytes())
        return
    if manifest.exists():
        raise RuntimeError("state already exists; use a new study directory")
    edits = changes(args.bald.resolve(), args.wild.resolve())
    state.mkdir(parents=True, exist_ok=True)
    rows = []
    for index, (file, (original, new)) in enumerate(edits.items()):
        backup = None if original is None else f"original-{index}"
        if backup:
            (state / backup).write_bytes(original)
        rows.append({"file": str(file), "original": backup,
                     "instrumented_sha256": sha(new)})
    metadata = {"files": rows, "heads": {
        key: subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        for key, root in (("bald", args.bald), ("wild", args.wild))}}
    manifest.write_text(json.dumps(metadata, indent=2) + "\n")
    for file, (_, new) in edits.items():
        file.write_bytes(new)
    for key, root in (("bald", args.bald), ("wild", args.wild)):
        (state / f"{key}.patch").write_bytes(subprocess.check_output(["git", "diff"], cwd=root))


if __name__ == "__main__":
    main()
