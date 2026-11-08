use super::{InputState, Result, bail};
pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    arg: &str,
    argv: &mut I,
    input: &mut InputState<'arg>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        // Defaults or process-tuning hints that cannot change the image. Advisory too: these trade memory for speed, size a hash table,
        // warn about odd RISC-V uleb128 pairs, or keep doing what bald already does. None of them changes the output, and refusing one fails a build for nothing.
        "--no-keep-memory" | "--keep-memory" | "--reduce-memory-overheads"
        | "--strip-discarded" | "--no-strip-discarded"
        | "--no-warn-search-mismatch" | "--check-uleb128" | "--no-check-uleb128"
        // Compatibility spellings from other linkers' command lines that describe what bald does anyway, or ask for nothing it can act on: a.out archive selection, SunOS assertions, the small-data
        // threshold on architectures with no small data, the driver's own
        // -fuse-ld/-flto leaking through, debug flags ld also ignores.
        | "-g" | "-Qy" | "-qmagic"
        | "--map-whole-files" | "--no-map-whole-files"
        | "--no-ctf-variables" | "--ctf-variables"
        | "--no-print-map-locals"
        | "--no-print-map-discarded" => {}
        // lexsup.c's OPTION_IGNORE entries with a required argument: getopt
        // consumes a separate value, which is not an input.
        "-flto-partition" | "--flto-partition" | "--fuse-ld" => {
            next(arg)?;
        }
        s if s.starts_with("-flto")
            || s.starts_with("-fuse-ld=")
            => {}
        "--ctf-share-types" => ctf_sharing(next(arg)?)?,
        value if value.starts_with("--ctf-share-types=") => ctf_sharing(&value[18..])?,
        "--print-map-locals" | "--print-map-discarded" => bail!(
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
        // threshold: values with nothing to act on here, consumed so the
        // flag does not eat an input file.
        "-A" | "--architecture" => {
            next(arg)?;
        }
        // lexsup.c ignores these four assertions and refuses any other.
        "-assert" => match next(arg)? {
            "definitions" | "nodefinitions" | "nosymbolic" | "pure-text" => {}
            other => bail!("unrecognized -assert option `{other}'"),
        },
        // lexsup.c reads -G with strtoul and refuses anything left over.
        "-G" | "--gpsize" => gpsize(next(arg)?)?,
        s if s.starts_with("--gpsize=") => gpsize(&s["--gpsize=".len()..])?,
        s if s.starts_with("-G") && s.len() > 2 => gpsize(&s[2..])?,
        s if s.starts_with("-A") && s.len() > 2 => {}
        // GNU ld's default search path, which replaces an earlier one.
        "-Y" => input.default_dirlist = Some(next(arg)?.to_string()),
        s if s.starts_with("-Y") && s.len() > 2 => input.default_dirlist = Some(s[2..].to_string()),
        // Refused by name rather than ignored: each of these changes what
        // the link produces or which files it reads.
        "-c" | "--mri-script" => bail!(
            "{arg} is not implemented: MRI is a second script language, \
             and bald speaks ld's"
        ),
        "--embedded-relocs" | "--task-link" => bail!(
            "{arg} is not implemented: an a.out-era feature with no ELF meaning"
        ),
        "--default-imported-symver" => bail!(
            "--default-imported-symver is not implemented: it versions symbols \
             IMPORTED from a library that has no version definitions, and \
             guessing which version to name would be worse than saying so"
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

fn ctf_sharing(method: &str) -> Result<()> {
    if method != "share-unconflicted" {
        bail!("--ctf-share-types={method} is not implemented: supported method is share-unconflicted");
    }
    Ok(())
}
fn gpsize(value: &str) -> Result<()> {
    if bald_args_spelling::numbers::gnu_unsigned(value).is_none() {
        bail!("invalid number `{value}'");
    }
    Ok(())
}
