use super::{ParseState, Result, bail};

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    state: &mut ParseState<'arg>,
) -> Result<bool> {
    let mut next = |flag: &str| -> Result<&'arg str> {
        argv.next()
            .ok_or_else(|| anyhow::anyhow!("{flag} requires an argument"))
    };
    match arg {
            // Defaults or process-tuning hints that cannot change the image.
            "--no-warn-common" | "--no-warn-mismatch"
            | "--no-add-needed" | "--no-copy-dt-needed-entries"
            | "--no-ld-generated-unwind-info"
            // Advisory too: these ask the linker to trade memory for speed,
            // to size a hash table, or to keep doing what bald already does.
            // None of them changes the output, and refusing one fails a
            // build for nothing.
            | "--no-keep-memory" | "--keep-memory" | "--reduce-memory-overheads"
            | "--strip-discarded" | "--no-strip-discarded" | "-Bno-symbolic"
            | "--no-warn-backrefs"
            | "--no-warn-search-mismatch"
            // Compatibility spellings from other linkers' command lines that
            // describe what bald does anyway, or ask for nothing it can act
            // on: a.out archive selection, SunOS assertions, the small-data
            // threshold on architectures with no small data, the driver's own
            // -fuse-ld/-flto leaking through, debug flags ld also ignores.
            | "-g" | "-Qy"
            // PE output is NX-compatible unconditionally.
            | "--nxcompat"
            | "--ld-generated-unwind-info" | "--map-whole-files" | "--no-map-whole-files"
            | "--no-ctf-variables"
            | "--no-print-map-locals"
            | "--no-print-map-discarded"
            | "--no-demangle" => {}
            s if s.starts_with("--max-cache-size=")
                || s.starts_with("-flto")
                || s.starts_with("-fuse-ld=")
                || s == "--demangle=none" => {}
            "--warn-common" | "--warn-once" | "--sort-common"
            | "--warn-backrefs" | "--warn-textrel" | "--warn-alternate-em"
            | "--warn-constructors" | "--warn-section-align" | "--warn-multiple-gp"
            | "--ctf-share-types" | "--ctf-variables"
            | "--print-map-locals" | "--print-map-discarded" | "--demangle"
            | "-qmagic" | "--support-old-code" | "--traditional-format" => bail!(
                "{arg} is not implemented: silently accepting it would change output layout or requested diagnostics"
            ),
            "--error-handling-script" => bail!(
                "--error-handling-script is not implemented: Bald cannot run an external diagnostic helper"
            ),
            s if s.starts_with("--error-handling-script=") => bail!(
                "{s} is not implemented: Bald cannot run an external diagnostic helper"
            ),
            s if s.starts_with("--demangle=") => bail!(
                "{s} is not implemented: Bald emits symbol names without demangling"
            ),
            // -a archive|shared|default: HP-UX's spelling of -Bstatic and
            // -Bdynamic, and positional in the same way.
            "-a" => match next("-a")? {
                "archive" => state.input.link_static = true,
                "shared" | "default" => state.input.link_static = false,
                other => bail!("-a {other}: expected archive, shared or default"),
            },
            // An a.out architecture name, a SunOS assertion, a small-data
            // threshold, a SunOS default search path: values with nothing to
            // act on here, consumed so the flag does not eat an input file.
            "-A" | "--architecture" | "-assert" | "-G" | "--gpsize" | "-Y" => {
                next(arg)?;
            }
            // Refused by name rather than ignored: each of these changes what
            // the link produces or which files it reads, and doing nothing
            // about it would be the wrong answer rather than a smaller one.
            // Refused by name, each for its own reason, because each would
            // change what the link produces.
            "-c" | "--mri-script" => bail!(
                "{arg} is not implemented: MRI is a second script language, \
                 and bald speaks ld's"
            ),
            "-EB" => bail!(
                "-EB is not implemented: bald's targets are little-endian, and a \
                 big-endian image would need every writer to know it"
            ),
            "--embedded-relocs" | "--task-link" | "-Ur" => bail!(
                "{arg} is not implemented: an a.out-era feature with no ELF meaning"
            ),
            "--force-group-allocation" => bail!(
                "--force-group-allocation is not implemented: it would keep a \
                 section group's members separate in -r output, which changes \
                 what a later link sees"
            ),
            "--default-imported-symver" => bail!(
                "--default-imported-symver is not implemented: it versions symbols \
                 IMPORTED from a library that has no version definitions, and \
                 guessing which version to name would be worse than saying so"
            ),
            "--version-exports-section" => bail!(
                "{arg} is not implemented: bald does not emit a PE export-version section"
            ),
            "--enable-non-contiguous-regions" => bail!(
                "--enable-non-contiguous-regions is not implemented: it lets an \
                 output section spill from a full MEMORY region into the next one, \
                 which changes where code lands"
            ),
            "--split-by-file" | "--split-by-reloc" => bail!(
                "{arg} is not implemented: it splits an output section once it \
                 exceeds a size or relocation count, for targets whose relocation \
                 tables cannot address more, and none of bald's can"
            ),
        _ => return Ok(false),
    }
    Ok(true)
}
