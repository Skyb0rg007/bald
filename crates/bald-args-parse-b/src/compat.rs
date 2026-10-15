use super::{InputState, Result, bail};

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    input: &mut InputState<'arg>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        // Defaults or process-tuning hints that cannot change the image.
        "--no-warn-mismatch"
        | "--no-ld-generated-unwind-info"
        // Advisory too: these ask the linker to trade memory for speed,
        // to size a hash table, or to keep doing what bald already does.
        // None of them changes the output, and refusing one fails a
        // build for nothing.
        | "--no-keep-memory" | "--keep-memory" | "--reduce-memory-overheads"
        | "--strip-discarded" | "--no-strip-discarded"
        | "--no-warn-search-mismatch"
        // Compatibility spellings from other linkers' command lines that
        // describe what bald does anyway, or ask for nothing it can act
        // on: a.out archive selection, SunOS assertions, the small-data
        // threshold on architectures with no small data, the driver's own
        // -fuse-ld/-flto leaking through, debug flags ld also ignores.
        | "-g" | "-Qy"
        | "--map-whole-files" | "--no-map-whole-files"
        | "--no-ctf-variables"
        | "--no-print-map-locals"
        | "--no-print-map-discarded" => {}
        // GNU ld's default, which bald does not follow: it writes no
        // `.eh_frame` FDEs for the PLT (as lld, whose PLT has none either;
        // the x86-64 `.sframe` does describe it). Accepted for the command
        // lines that spell the default out; docs/compatibility.md says so.
        "--ld-generated-unwind-info" => {}
        s if s.starts_with("--max-cache-size=")
            || s.starts_with("-flto")
            || s.starts_with("-fuse-ld=")
            => {}
        "--warn-alternate-em"
        | "--warn-section-align" | "--warn-multiple-gp"
        | "--ctf-share-types" | "--ctf-variables"
        | "--print-map-locals" | "--print-map-discarded"
        | "-qmagic" | "--support-old-code" | "--traditional-format" => bail!(
            "{arg} is not implemented: silently accepting it would change output layout or requested diagnostics"
        ),
        "--error-handling-script" => bail!(
            "--error-handling-script is not implemented: Bald cannot run an external diagnostic helper"
        ),
        s if s.starts_with("--error-handling-script=") => bail!(
            "{s} is not implemented: Bald cannot run an external diagnostic helper"
        ),
        // Positional, as in GNU ld: the libraries a shared library read
        // after it needs join the link (`--add-needed` is the old name).
        "--copy-dt-needed-entries" | "--add-needed" => input.copy_needed = true,
        "--no-copy-dt-needed-entries" | "--no-add-needed" => input.copy_needed = false,
        // -a archive|shared|default: HP-UX's spelling of -Bstatic and
        // -Bdynamic, and positional in the same way.
        "-a" => match next("-a")? {
            "archive" => input.link_static = true,
            "shared" | "default" => input.link_static = false,
            other => bail!("-a {other}: expected archive, shared or default"),
        },
        // An a.out architecture name, a SunOS assertion, a small-data
        // threshold, a SunOS default search path: values with nothing to
        // act on here, consumed so the flag does not eat an input file.
        "-A" | "--architecture" | "-assert" | "-G" | "--gpsize" | "-Y" => {
            next(arg)?;
        }
        // Refused by name rather than ignored: each of these changes what
        // the link produces or which files it reads.
        "-c" | "--mri-script" => bail!(
            "{arg} is not implemented: MRI is a second script language, \
             and bald speaks ld's"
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
