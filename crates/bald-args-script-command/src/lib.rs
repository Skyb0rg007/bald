//! Apply explicit scripts now, and the default script after all options.
use anyhow::Result;
use bald_args_script::{LinkerScriptState, ScriptInputMode, apply_linker_script};
use bald_args_state::{CommonState, ElfDynamicState, ElfLinkState, InputState, ParseState, ScriptState};

pub struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub common: &'state mut CommonState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_link: &'state mut ElfLinkState,
    pub script: &'state mut ScriptState,
}

pub fn apply(mut state: State<'_, '_>, path: &str, default: bool) -> Result<()> {
    if default {
        state.script.default_script = Some(path.to_owned());
        return Ok(());
    }
    state.script.explicit_script = true;
    apply_now(&mut state, path, false)
}

pub fn finish_default(state: &mut ParseState<'_>) -> Result<()> {
    let Some(path) = state.script.default_script.take() else {
        return Ok(());
    };
    if state.script.search_dirs.1 || state.common.lld && state.script.explicit_script {
        if state.common.lld {
            bald_args_script::check_default_path(
                state.common.chroot.as_deref(),
                &path,
                &state.input.lib_dirs,
                &mut state.common.aux_hash,
                state.script.file_remap.as_ref(),
            )?;
        }
        return Ok(());
    }
    apply_now(
        &mut State {
            input: &mut state.input,
            common: &mut state.common,
            elf_dynamic: &mut state.elf_dynamic,
            elf_link: &mut state.elf_link,
            script: &mut state.script,
        },
        &path,
        true,
    )
}

fn apply_now(state: &mut State<'_, '_>, path: &str, default: bool) -> Result<()> {
    let position = if default { usize::MAX } else { state.input.inputs.len() };
    bald_args_defsym_order::implicit::before_script(state.elf_dynamic);
    let group = state.input.group();
    let first_assignment = state
        .script
        .script_sections
        .as_ref()
        .and_then(|script| script.symbol_assignments().map(|assign| assign.id.get()).max())
        .map_or(0, |id| id + 1);

    let previous_target = if state.common.lld { state.script.target_output.take() } else { None };
    apply_linker_script(
        path,
        LinkerScriptState {
            file_remap: state.script.file_remap.as_ref(),
            pages: (state.elf_link.z.max_page_size, state.elf_link.z.flags.common_page_size),
            default_max_page_size: 0x1000,
            lld: state.common.lld,
            no_standard_libraries: state.common.information.no_standard_libraries,
            cli_script_order: &mut state.elf_dynamic.cli_script_order,
            sections: &mut state.script.script_sections,
            insert_text: &mut state.script.insert_text,
            entry: &mut state.script.script_entry,
            lib_dirs: &mut state.input.lib_dirs,
            search_dirs: &mut state.script.search_dirs,
            aux_hash: &mut state.common.aux_hash,
            aux_files: &mut state.common.aux_files,
            targets: &mut state.script.script_targets,
            target_output: &mut state.script.target_output,
            format_events: &mut state.script.format_events,
            output_arch: &mut state.script.script_output_arch,
            output: &mut state.script.output_from_script,
            startup: &mut state.script.startup_file,
            externs: &mut state.elf_dynamic.undefined,
            force_common: &mut state.elf_link.force_common,
            force_group_allocation: &mut state.script.force_group_allocation,
            linker_version: state.script.linker_version,
            inhibit_common: &mut state.elf_link.inhibit_common,
            version_text: &mut state.elf_dynamic.version_text,
            no_cross_refs: &mut state.elf_link.no_cross_refs,
            inputs: &mut state.input.inputs,
            no_input_scripts: &mut state.script.no_input_scripts,
            root: state.common.chroot.as_deref(),
            warnings: &mut state.script.warnings,
        },
        ScriptInputMode {
            as_needed: state.input.as_needed,
            copy_needed: state.input.copy_needed,
            whole_archive: state.input.whole_archive,
            link_static: state.input.link_static,
            group,
            lazy: state.input.lazy_objects,
        },
    )?;
    if state.common.lld {
        if let Some((_, binary)) = state.script.target_output {
            state.input.binary_format = binary;
            state.script.input_format_events.push((state.input.inputs.len(), binary));
        } else {
            state.script.target_output = previous_target;
        }
    }
    if !state.common.lld && state.script.search_dirs.1 {
        let sections = state.script.script_sections.get_or_insert_with(|| {
            bald_script_sections::Sections::from_parsed(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        });
        sections.inserts.retain(|insert| !insert.section.is_empty());
    }
    if !state.common.lld
        && let Some(script) = &state.script.script_sections
    {
        state.elf_dynamic.extraction_definitions.extend(
            script
                .symbol_assignments()
                .filter(|assign| assign.id.get() >= first_assignment)
                .map(|assign| (assign.name.as_bytes().to_vec(), position, assign.provide, group)),
        );
    }
    if !default && state.script.script_position.is_none() && state.script.script_sections.is_some() {
        state.script.script_position = Some(state.input.inputs.len());
        state.script.script_group = group;
    }
    bald_args_defsym_order::implicit::record_script_counts(state.elf_dynamic, default);
    Ok(())
}
