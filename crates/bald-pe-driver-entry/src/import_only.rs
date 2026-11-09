//! lld-link's definition-only import-library mode.
use anyhow::{Context, Result};
use bald_args_common::InputKind;
use bald_input_load::{InputContext, mmap_input};
use bald_pe_driver_types::LinkRequest;
use bald_pe_write_exports::{ExportOptions, collect, plan};
use bald_pe_write_types::{ExportSymbol, StdcallExports};

pub fn run(context: &InputContext<'_>, request: &LinkRequest<'_, '_>) -> Result<bool> {
    let args = request.options;
    if !args.lld_link
        || request.inputs.iter().any(|input| match &input.kind {
            InputKind::File(path) => !args.definitions.iter().any(|def| def == std::path::Path::new(path.as_ref())),
            InputKind::NativeFile(path) => !args.definitions.contains(path),
            InputKind::ScriptFile(file) => !args.definitions.contains(&file.path),
            InputKind::Lib(_) | InputKind::Framework(_) => true,
        })
    {
        return Ok(false);
    }
    let machine = args.machine.unwrap_or(bald_coff_types::IMAGE_FILE_MACHINE_AMD64);
    let mut requests = Vec::new();
    let mut module_name = None;
    for path in &args.definitions {
        let data = mmap_input(context, path)?;
        let def = bald_pe_definition::parse_module_definition(&path.display().to_string(), data, false)?;
        if def.name.is_some() {
            module_name = def.name;
        }
        requests.extend(def.exports);
    }
    for spec in &args.exports {
        requests.push(bald_pe_export_request::parse_export(spec.as_bytes(), "/EXPORT")?);
    }
    if requests.is_empty() {
        anyhow::bail!("no input files");
    }
    let output_name = request.output.file_name().context("output has no file name")?;
    let mut dll = module_name.map_or_else(
        || std::path::PathBuf::from(output_name).with_extension("dll").as_os_str().as_encoded_bytes().to_vec(),
        |name| name.to_vec(),
    );
    if !dll.contains(&b'.') {
        dll.extend_from_slice(b".dll");
    }
    let name = dll.as_slice();
    let options = ExportOptions {
        requests: &requests,
        all_symbols: false,
        filter: bald_pe_auto_export::filter::AutoExportFilter { lld: true, ..Default::default() },
        dll_name: name,
        stdcall: StdcallExports { msvc: true, mingw: args.lld_mingw, ..args.stdcall },
    };
    let i386 = machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let collected = collect(&[], &[], options, i386)?;
    let assigned = plan(&[], &[], &Default::default(), options, i386, collected, true)?;
    let exports: Vec<_> = assigned
        .requests
        .into_iter()
        .map(|request| ExportSymbol {
            name: request.name,
            symbol: (!request.forwarder).then_some(request.target.clone()),
            ordinal: request.ordinal,
            explicit_ordinal: request.explicit_ordinal,
            is_data: request.data,
            noname: request.noname,
            private: request.private,
            is_constant: request.constant,
            forwarder: request.forwarder.then_some(request.target),
            renames: request.renames,
        })
        .collect();
    if !args.no_implib {
        let path = args.out_implib.clone().unwrap_or_else(|| request.output.with_extension("lib"));
        let bytes = bald_pe_implib::lld_link_import_library(machine, name, &exports, args.lld_mingw)?;
        bald_output_io::write_artifact(&path, &bytes, request.output_transaction)?;
    }
    Ok(true)
}
