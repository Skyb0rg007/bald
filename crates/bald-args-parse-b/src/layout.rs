use super::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, Magic,
    OptimizationState, Result, bail, parse_address, parse_hash_style, parse_memtag_mode,
    parse_section_start, parse_u64, parse_unresolved, read_remap_file,
};

pub(super) struct State<'state> {
    pub common: &'state mut CommonState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    pub optimization: &'state mut OptimizationState,
}

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: State<'_>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        // --unique=PATTERN: every input section matching the pattern
        // gets an output section of its own. (The bare form is about
        // orphan sections, which mean something else without a default
        // script — refused above rather than guessed at.)
        s if s.starts_with("--unique=") => {
            state.elf_layout.unique = Some(s["--unique=".len()..].to_string())
        }
        // Mold's layout controls. Their `=` spellings reach these arms split
        // by the joined-value adapter.
        "--section-order" => {
            state.elf_layout.control.section_order =
                bald_layout_control::parse_section_order(next(arg)?)?
        }
        "--section-align" => state
            .elf_layout
            .control
            .section_align
            .push(bald_layout_control::parse_section_align(next(arg)?)?),
        "--physical-image-base" => {
            state.elf_layout.control.physical_image_base = Some(bald_layout_control::parse_number(
                "--physical-image-base",
                next(arg)?,
            )?)
        }
        "--filler" => {
            state.elf_layout.control.filler = Some(bald_layout_control::parse_filler(next(arg)?)?)
        }
        // Bare --unique is about orphan sections: the ones no script
        // named. It is not the same as `--unique=*`, which would give
        // every `.text.foo` an output section of its own.
        "--unique" => state.optimization.unique_orphans = true,
        // ---- lld spellings that carry their value in the next
        // argument. bald had the `=` forms; a build line written for lld
        // may use either.
        // lld's separated-value spellings of options bald had only with
        // `=`, and its own name for the image base.
        "--image-base" => {
            state.common.image_base = Some(parse_address(next(arg)?)?);
        }
        s if s.starts_with("--image-base=") => {
            state.common.image_base = Some(parse_address(&s["--image-base=".len()..])?);
        }
        // The separated spellings of options bald had only with `=`.
        "--lto" => bail!(
            "--lto is not implemented: silently discarding an LTO code-generation policy can change the program"
        ),
        "--plugin-opt" | "-plugin-opt" => state.elf_link.plugin_opts.push(next(arg)?.to_string()),
        // GNU's tuning knobs for tables and caches bald sizes itself.
        "--hash-size" | "--max-cache-size" => {
            next(arg)?;
        }
        s if s.starts_with("--max-cache-size=") => {}
        "--remap-inputs-file" => {
            let path = next(arg)?;
            read_remap_file(
                &mut state.common.aux_files,
                path,
                &mut state.optimization.remap_inputs,
                &mut state.common.aux_hash,
            )?;
        }
        "-Ttext" | "-Tdata" | "-Tbss" => {
            let addr = parse_address(next(arg)?)?;
            state
                .elf_layout
                .section_start
                .push((format!(".{}", &arg[2..]), addr));
        }
        s if s.starts_with("--no-lto-") => bail!(
            "{s} is not implemented: silently discarding an LTO policy can change the program"
        ),
        "--hash-style" => state.elf_layout.hash_style = parse_hash_style(next(arg)?)?,
        "--section-start" => state
            .elf_layout
            .section_start
            .push(parse_section_start(next(arg)?)?),
        "--unresolved-symbols" => state.elf_link.unresolved = parse_unresolved(next(arg)?)?,
        "--undefined-glob" => state
            .elf_dynamic
            .undefined_glob
            .push(next(arg)?.to_string()),
        s if s.starts_with("--undefined-glob=") => state
            .elf_dynamic
            .undefined_glob
            .push(s["--undefined-glob=".len()..].to_string()),
        "--error-limit" => {
            state.diagnostics.error_limit =
                parse_u64(next(arg)?).map_err(|e| anyhow::anyhow!("--error-limit: {e}"))? as usize;
            diagnostics.set_error_limit(state.diagnostics.error_limit);
        }
        s if s.starts_with("--error-limit=") => {
            state.diagnostics.error_limit = parse_u64(&s["--error-limit=".len()..])
                .map_err(|e| anyhow::anyhow!("--error-limit: {e}"))?
                as usize;
            diagnostics.set_error_limit(state.diagnostics.error_limit);
        }
        // ---- semantics bald can carry out
        "--no-allow-multiple-definition" => state.elf_link.z.allow_multiple_def = false,
        "--no-nmagic" => state.elf_layout.magic = Magic::Normal,
        "--dependent-libraries" => state.elf_link.dependent_libraries = true,
        "--no-dependent-libraries" => state.elf_link.dependent_libraries = false,
        "--gnu-unique" => state.elf_link.gnu_unique = true,
        "--no-gnu-unique" => state.elf_link.gnu_unique = false,
        "--use-android-relr-tags" => state.optimization.android_relr_tags = true,
        "--no-use-android-relr-tags" => state.optimization.android_relr_tags = false,
        // LLD 23 makes emission of its legacy Android note explicit. Bald's
        // existing --android-memtag-mode path already emits exactly that note;
        // without a mode LLD warns and treats this switch as a no-op too.
        "--android-memtag-note" => {}
        "--android-memtag-heap" => state.optimization.memtag_heap = true,
        "--no-android-memtag-heap" => state.optimization.memtag_heap = false,
        "--android-memtag-stack" => state.optimization.memtag_stack = true,
        "--no-android-memtag-stack" => state.optimization.memtag_stack = false,
        "--android-memtag-mode" => {
            state.optimization.memtag_mode = Some(parse_memtag_mode(next(arg)?)?)
        }
        s if s.starts_with("--android-memtag-mode=") => {
            state.optimization.memtag_mode =
                Some(parse_memtag_mode(&s["--android-memtag-mode=".len()..])?)
        }
        "--execute-only" => state.optimization.execute_only = true,
        "--no-execute-only" => state.optimization.execute_only = false,
        "--save-temps" => state.diagnostics.save_temps = true,
        _ => return Ok(false),
    }
    Ok(true)
}
