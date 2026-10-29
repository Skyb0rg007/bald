//! Non-layout directives of scripts read as input files.
use anyhow::{Context, Result, bail};
use bald_args_common::CommonArgs;
use bald_args_elf::ElfArgs;
use bald_input_script::ImplicitScript;

pub fn apply(
    common: &mut CommonArgs<'_>,
    elf: &mut ElfArgs,
    script: &mut ImplicitScript,
    format_selected: &mut bool,
) -> Result<()> {
    if elf.linking.ld_lld
        && !*format_selected
        && elf.script.script_targets.is_empty()
        && let Some((explicit, format)) = script.output_format.take()
        && let Some(name) = selected_target(explicit, &format, elf.optimization.big_endian)?
    {
        *format_selected = true;
        if let Some(raw) = bald_args_elf_formats::RawFormat::from_name(name) {
            if raw != bald_args_elf_formats::RawFormat::Binary {
                bail!("unknown output format: {name}");
            }
            elf.optimization.oformat.get_or_insert(raw);
        } else {
            elf.script.script_targets.push(name.to_owned());
        }
    }
    if let Some(output) = script.output.take()
        && elf.linking.ld_lld
        && !common.output_explicit
    {
        common.output_name = output;
        common.output = common.output_name.clone();
        common.output_explicit = true;
    }
    if script.startup.take().is_some() {
        if elf.script.startup_declared {
            bail!("{}: multiple STARTUP files", script.path);
        }
        // GNU validates positional STARTUP declarations but does not load them.
        elf.script.startup_declared = true;
    }
    elf.linking.force_common |= script.force_common;
    elf.linking.no_define_common |= script.inhibit_common;
    elf.script.force_group_allocation |= script.force_group_allocation;
    if elf.linking.no_define_common && !common.shared {
        bail!(
            "{}: INHIBIT_COMMON_ALLOCATION requires -shared",
            script.path
        );
    }
    for group in std::mem::take(&mut script.no_cross_refs) {
        elf.linking.no_cross_refs.push((
            group.to_only,
            group
                .sections
                .into_iter()
                .map(|name| name.into_bytes())
                .collect(),
        ));
    }
    if !script.version.is_empty() {
        let text = std::mem::take(&mut script.version);
        let checked = script.implicit_version.take();
        let result = if let Some(checked) = checked {
            match &mut elf.dynamic.version_script {
                Some(version) => version.append_tokenized(&checked.text, checked.tokens),
                None => bald_version_script::VersionScript::parse_tokenized(
                    &checked.text,
                    checked.tokens,
                    elf.linking.ld_lld,
                )
                .map(|version| elf.dynamic.version_script = Some(version)),
            }
        } else {
            let text = text.join(&b'\n');
            match &mut elf.dynamic.version_script {
                Some(version) => version.append_bytes(&text),
                None => {
                    bald_version_script::VersionScript::parse_bytes_with(&text, elf.linking.ld_lld)
                        .map(|version| elf.dynamic.version_script = Some(version))
                }
            }
        };
        result.with_context(|| format!("{}: VERSION", script.path))?;
        if let Some(version) = &mut elf.dynamic.version_script {
            version.lld = elf.linking.ld_lld;
        }
    }
    Ok(())
}

/// Explicit and positional format records are interleaved by input expansion.
pub fn prepare_formats(elf: &mut ElfArgs, scripts: &[ImplicitScript]) {
    if elf.linking.ld_lld && scripts.iter().any(|script| script.output_format.is_some()) {
        elf.script.script_targets.clear();
    }
}

/// Borrow format names until an actual argument override is required.
enum FormatReplay<'script> {
    Keep,
    Replace(Option<&'script str>),
}
impl FormatReplay<'_> {
    fn changes(&self, elf: &ElfArgs) -> bool {
        let targets = &elf.script.script_targets;
        match self {
            Self::Keep => false,
            Self::Replace(None) => !targets.is_empty(),
            Self::Replace(Some(name)) => {
                if bald_args_elf_formats::RawFormat::from_name(name).is_some() {
                    !targets.is_empty() || elf.optimization.oformat.is_none()
                } else {
                    targets.len() != 1 || targets[0] != *name
                }
            }
        }
    }
}

fn selected_target(
    explicit: bool,
    format: &bald_script_types::OutputFormat,
    big: Option<bool>,
) -> Result<Option<&str>> {
    let name = format
        .selected_text(big)
        .map_err(|error| error.into_anyhow())?;
    // Explicit uniform raw extensions were already applied during argument parsing.
    Ok((!explicit
        || !format.uniform()
        || bald_args_elf_formats::RawFormat::from_name(name).is_none())
    .then_some(name))
}

fn format_replay<'script>(
    elf: &ElfArgs,
    scripts: &'script [ImplicitScript],
) -> Result<FormatReplay<'script>> {
    if !elf.linking.ld_lld {
        return Ok(FormatReplay::Keep);
    }
    let mut replay = FormatReplay::Keep;
    for script in scripts {
        if let Some((explicit, format)) = &script.output_format {
            replay = FormatReplay::Replace(selected_target(
                *explicit,
                format,
                elf.optimization.big_endian,
            )?);
            if matches!(replay, FormatReplay::Replace(Some(_))) {
                break;
            }
        }
    }
    Ok(replay)
}

/// The ownership and directive work required by a validated replay.
pub enum Replay {
    None,
    Bindings,
    Directives,
}

/// Check borrowed effects before cloning complete common/ELF/layout arguments.
/// Legacy target names have already served input validation; only typed replay
/// changes the selected output constraint here, exactly as `apply` does.
pub fn replay(
    common: &CommonArgs<'_>,
    elf: &ElfArgs,
    scripts: &[ImplicitScript],
) -> Result<Replay> {
    if scripts.iter().any(ImplicitScript::has_other_directives)
        || elf.linking.no_define_common && !common.shared
        || elf.script.cli_script_order.is_some()
        || !elf.dynamic.defsym_aliases.is_empty()
        || elf.script.script_sections.as_deref().is_some_and(|layout| {
            layout.lld != elf.linking.ld_lld
                || layout.default_bounds_provided != elf.output_kind.is_shared()
                || elf.script.defsyms_only && !layout.lld && !layout.default_precedes
        })
    {
        return Ok(Replay::Directives);
    }
    let formats_change = format_replay(elf, scripts)?.changes(elf);
    if let Some(sections) = elf.script.script_sections.as_deref()
        && scripts
            .iter()
            .filter_map(|script| script.bindings.as_ref())
            .any(|bindings| bald_input_script::registration::applies_to(sections, bindings))
    {
        return Ok(
            if scripts.iter().any(|script| script.output_format.is_some()) {
                Replay::Directives
            } else {
                Replay::Bindings
            },
        );
    }
    Ok(if formats_change {
        Replay::Directives
    } else {
        Replay::None
    })
}

/// LLD validates each --version-script file before merging node indexes.
pub fn version_files(
    texts: &[Vec<u8>],
    lld: bool,
) -> anyhow::Result<bald_version_script::VersionScript> {
    if !lld {
        return Ok(bald_version_script::VersionScript::parse_bytes_with(
            &texts.join(b"\n".as_slice()),
            false,
        )?);
    }
    let mut files = texts.iter();
    let mut script = match files.next() {
        Some(text) => bald_version_script::VersionScript::parse_bytes_with(text, true)?,
        None => return Ok(Default::default()),
    };
    for text in files {
        script.append_bytes(text)?;
    }
    Ok(script)
}

/// Retain expanded opening positions without turning implicit roots into -u.
pub fn extraction(elf: &mut bald_args_elf::ElfArgs, script: &bald_input_script::ImplicitScript) {
    if elf.linking.ld_lld {
        return;
    }
    let order = elf.script.cli_script_order.get_or_insert_default();
    order.implicit_externs.extend(
        script
            .externs
            .iter()
            .map(|name| (name.clone(), script.load_position)),
    );
    order
        .implicit_definitions
        .extend(script.assignments.iter().map(|assign| {
            (
                assign.name.as_bytes().to_vec(),
                script.load_position,
                assign.provide,
            )
        }));
    if let Some(sections) = &script.sections {
        order.implicit_definitions.extend(
            sections
                .symbols()
                .into_iter()
                .map(|(name, provide, _)| (name.to_vec(), script.load_position, provide)),
        );
    }
}
