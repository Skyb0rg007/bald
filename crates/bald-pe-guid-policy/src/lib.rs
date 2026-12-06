#![forbid(unsafe_code)]

use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_guid::GuidHash;
use bald_pe_write_plan::{DebugPlan, PeOptions};
use std::hash::{Hash, Hasher};
struct PolicyHash(GuidHash);
impl Hasher for PolicyHash {
    fn finish(&self) -> u64 {
        Le::get_at::<u64>(&self.0.finish(), 0)
    }
    fn write(&mut self, bytes: &[u8]) {
        self.0.mix(bytes);
    }
    fn write_u16(&mut self, value: u16) {
        self.write(&value.to_le_bytes());
    }
    fn write_u32(&mut self, value: u32) {
        self.write(&value.to_le_bytes());
    }
    fn write_u64(&mut self, value: u64) {
        self.write(&value.to_le_bytes());
    }
    fn write_u128(&mut self, value: u128) {
        self.write(&value.to_le_bytes());
    }
    fn write_usize(&mut self, value: usize) {
        self.write_u64(value as u64);
    }
}
/// The exhaustive destructuring forces every new option to receive an explicit
/// policy decision. Cache generations, receivers and separate reports are not
/// image/PDB contents; mutable version-script memo tables are not hashed.
pub fn fingerprint(opts: &PeOptions) -> [u8; 16] {
    let PeOptions {
        script_sections,
        command_absolute_values,
        replan: _,
        auto_import,
        ignore_local_imports: _,
        runtime_pseudo_reloc,
        runtime_relocator_known: _,
        auto_import_symbols: _,
        incremental: _,
        incremental_record: _,
        defer_incremental_record: _,
        incremental_generation: _,
        incremental_inputs: _,
        incremental_archives: _,
        incremental_reserve_scales: _,
        cet_compat,
        ex_dll_characteristics,
        fixed,
        dynamic_base,
        nx_compat,
        high_entropy_va,
        file_characteristics,
        dll_characteristics,
        checksum,
        repro,
        function_pad_min,
        dependent_load_flags,
        force_unresolved,
        force_multiple,
        order,
        separate_debug_directory,
        build_id,
        build_id_guid,
        gnu_debug_directory,
        debug_record,
        require_entry,
        call_graph_profile_sort,
        call_graph_order_file,
        call_graph_order,
        guard_cf,
        safe_seh,
        coff_symbols,
        warn_long_section_names: _,
        mingw_section_names,
        short_section_names,
        dos_stub,
        section_layout,
        section_starts,
        duplicate_weak,
        msvc_weak,
        strict_msvc_absolutes,
        discard_local_symbols,
        retain_symbols,
        writable_text,
        gnu_symbols,
        gnu_dll,
        gnu_ld,
        leading_underscore,
        mingw_driver,
        no_seh,
        guard_longjmp,
        guard_ehcont,
        delay_load,
        timestamp,
        pdb_page_size,
        pdb_source_path,
        pdb_environment: _,
        natvis,
        pdb_streams,
        print_symbol_order: _,
        gc_sections,
        icf,
        image_base,
        subsystem,
        entry,
        entry_fallback,
        gnu_dll_only,
        machine,
        file_alignment,
        section_alignment,
        stack_reserve,
        stack_commit,
        heap_reserve,
        heap_commit,
        os_version,
        image_version,
        subsystem_version,
        pdb_path,
        type_server_dir: _,
        type_server_inputs,
        collect_export_metadata: _,
        base_file: _,
        export_all_symbols,
        auto_export_all,
        stdcall,
        auto_export_eager_members,
        excluded_symbols,
        excluded_bytes,
        excluded_raw_symbols,
        excluded_libraries,
        excluded_modules,
        version_script,
        no_default_excludes,
        exports,
        large_address_aware,
        allow_multiple_definition,
        dll,
        dll_name,
        map_names: _,
        lld_map: _,
        msvc_map: _,
        map_exports: _,
        pdb_names,
        map_demangle: _,
    } = opts;
    let mut hash = PolicyHash(GuidHash::new());
    if let Some(script) = script_sections {
        format!("{:?}{:?}", script.commands(), script.inserts).hash(&mut hash);
    }
    if !section_starts.is_empty() {
        "section-starts".hash(&mut hash);
        section_starts.hash(&mut hash);
    }
    if !command_absolute_values.is_empty() {
        "command-absolute-values".hash(&mut hash);
        command_absolute_values.hash(&mut hash);
    }
    "pe-image-pdb-policy".hash(&mut hash);
    macro_rules! fields {
        ($($field:ident),* $(,)?) => { $(stringify!($field).hash(&mut hash); $field.hash(&mut hash);)* };
    }
    fields!(
        auto_import,
        runtime_pseudo_reloc,
        cet_compat,
        ex_dll_characteristics,
        fixed,
        dynamic_base,
        nx_compat,
        high_entropy_va,
        file_characteristics,
        dll_characteristics,
        checksum,
        repro,
        function_pad_min,
        dependent_load_flags,
        force_unresolved,
        force_multiple,
        order,
        separate_debug_directory,
        build_id,
        build_id_guid,
        gnu_debug_directory,
        debug_record,
        require_entry,
        call_graph_profile_sort,
        call_graph_order_file,
        guard_cf,
        safe_seh,
        coff_symbols,
        mingw_section_names,
        short_section_names,
        dos_stub,
        section_layout,
        duplicate_weak,
        msvc_weak,
        strict_msvc_absolutes,
        discard_local_symbols,
        retain_symbols,
        writable_text,
        gnu_symbols,
        gnu_dll,
        gnu_ld,
        leading_underscore,
        mingw_driver,
        no_seh,
        guard_longjmp,
        guard_ehcont,
        delay_load,
        timestamp,
        pdb_page_size,
        pdb_source_path,
        natvis,
        pdb_streams,
        gc_sections,
        image_base,
        subsystem,
        entry,
        entry_fallback,
        gnu_dll_only,
        machine,
        file_alignment,
        section_alignment,
        stack_reserve,
        stack_commit,
        heap_reserve,
        heap_commit,
        os_version,
        image_version,
        subsystem_version,
        pdb_path,
        type_server_inputs,
        export_all_symbols,
        auto_export_all,
        excluded_symbols,
        excluded_bytes,
        excluded_libraries,
        excluded_modules,
        no_default_excludes,
        exports,
        large_address_aware,
        allow_multiple_definition,
        dll,
    );
    // GNU image identities describe the linked image; PDB module paths still
    // name real source locations but do not change that image's CodeView GUID.
    "pdb_names".hash(&mut hash);
    if *gnu_ld {
        None::<Vec<(String, String)>>.hash(&mut hash);
    } else {
        pdb_names.hash(&mut hash);
    }
    if *dll || !exports.is_empty() || *auto_export_all || *export_all_symbols {
        dll_name.hash(&mut hash);
    }
    let mut eager = auto_export_eager_members.iter().collect::<Vec<_>>();
    eager.sort_unstable();
    eager.hash(&mut hash);
    let mut raw = excluded_raw_symbols.iter().collect::<Vec<_>>();
    raw.sort_unstable();
    raw.hash(&mut hash);
    (*icf as u8).hash(&mut hash);
    [
        stdcall.kill_at,
        stdcall.add_alias,
        stdcall.fixup,
        stdcall.fixup_warnings,
        stdcall.msvc,
        stdcall.mingw,
        stdcall.warn_duplicates,
    ]
    .hash(&mut hash);
    call_graph_order.len().hash(&mut hash);
    for edge in call_graph_order {
        edge.caller.as_bytes().hash(&mut hash);
        edge.callee.as_bytes().hash(&mut hash);
        edge.weight.hash(&mut hash);
    }
    version_script.is_some().hash(&mut hash);
    if let Some(script) = version_script {
        script.lld.hash(&mut hash);
        script.nodes.len().hash(&mut hash);
        for node in script.nodes.iter() {
            node.name.hash(&mut hash);
            node.parents.hash(&mut hash);
            for cpp in [false, true] {
                for local in [false, true] {
                    node.patterns(cpp, local).len().hash(&mut hash);
                    for pattern in node.patterns(cpp, local) {
                        pattern.expression_bytes().as_ref().hash(&mut hash);
                    }
                }
            }
        }
    }
    hash.0.finish()
}
pub fn apply(debug: Option<&mut DebugPlan>, opts: &PeOptions) {
    if let Some(debug) = debug
        && debug.record_size != 0
        && !debug.unsigned_record
        && opts.build_id_guid.is_none()
    {
        debug.guid = bald_pe_guid::codec::mix_policy(debug.guid, fingerprint(opts));
    }
}
pub fn records(imports: Option<&[bald_coff_archive::ShortImport]>, opts: &PeOptions) -> Option<Vec<Vec<u8>>> {
    imports.map(|imports| bald_pe_guid::codec::with_policy(bald_pe_guid::codec::fields(imports), fingerprint(opts)))
}
