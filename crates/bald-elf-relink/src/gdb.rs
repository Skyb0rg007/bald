//! Index dependencies follow the output names selected by layout.
use bald_args_elf::LinkArgs;
use bald_fast_relink_plan::FastPatchPlan;
use bald_input_cache_patch::is_gdb_index_source;
use bald_script_sections::Place;

pub fn changed(plan: &FastPatchPlan, args: &LinkArgs<'_, '_>) -> bool {
    let script = args.elf.script.script_sections.as_deref();
    plan.output.changes_gdb_index_sources(|path, name, flags| {
        // Keep the existing proof for omitted pubnames and compressed inputs.
        if is_gdb_index_source(name) {
            return true;
        }
        let output = match script.and_then(|s| s.place(path, name, flags)) {
            Some(Place::Discard) => return false,
            Some(Place::Into { name, .. }) => name,
            None if script.is_some_and(|s| s.insert().is_none()) => name,
            None => bald_layout_bin_names::output_name(name),
        };
        is_gdb_index_source(output)
    })
}
