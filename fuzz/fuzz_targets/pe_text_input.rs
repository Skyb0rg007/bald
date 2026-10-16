#![no_main]
use libfuzzer_sys::fuzz_target;
use std::fmt::Write;

fn quoted(out: &mut String, value: &str) -> bool {
    if value.contains(['"', '\r', '\n']) {
        return false;
    }
    out.push('"');
    out.push_str(value);
    out.push('"');
    true
}

fn export_signature(
    export: &bald_pe_export_request::ExportRequest,
) -> (&str, &str, bool, Option<u16>, bool, bool, bool) {
    (
        &export.name,
        &export.target,
        export.forwarder,
        export.ordinal,
        export.noname,
        export.data,
        export.private,
    )
}

fn check_round_trip(definition: &bald_pe_definition::ModuleDefinition) {
    let mut canonical = String::new();
    if let Some(name) = &definition.name {
        canonical.push_str("LIBRARY ");
        if !quoted(&mut canonical, name) {
            return;
        }
        if let Some(base) = definition.image_base {
            write!(canonical, " BASE={base}").unwrap();
        }
        canonical.push('\n');
    }
    if let Some((reserve, commit)) = definition.stack {
        write!(canonical, "STACKSIZE {reserve}").unwrap();
        if let Some(commit) = commit {
            write!(canonical, ",{commit}").unwrap();
        }
        canonical.push('\n');
    }
    if let Some((reserve, commit)) = definition.heap {
        write!(canonical, "HEAPSIZE {reserve}").unwrap();
        if let Some(commit) = commit {
            write!(canonical, ",{commit}").unwrap();
        }
        canonical.push('\n');
    }
    if let Some((major, minor)) = definition.image_version {
        writeln!(canonical, "VERSION {major}.{minor}").unwrap();
    }
    canonical.push_str("EXPORTS\n");

    let mut expected = Vec::new();
    for value in &definition.exports {
        let export = bald_pe_export_request::parse_export(value.as_bytes(), "fuzz.def").unwrap();
        canonical.push_str("  ");
        if !quoted(&mut canonical, &export.name) {
            return;
        }
        if export.target != export.name {
            canonical.push('=');
            if !quoted(&mut canonical, &export.target) {
                return;
            }
        }
        if let Some(ordinal) = export.ordinal {
            write!(canonical, " @{ordinal}").unwrap();
        }
        if export.noname {
            canonical.push_str(" NONAME");
        }
        if export.data {
            canonical.push_str(" DATA");
        }
        if export.private {
            canonical.push_str(" PRIVATE");
        }
        canonical.push('\n');
        expected.push(export);
    }

    let reparsed =
        bald_pe_definition::parse_module_definition("roundtrip.def", canonical.as_bytes(), false)
            .expect("canonical module definition must reparse");
    assert_eq!(reparsed.name, definition.name);
    assert_eq!(reparsed.image_base, definition.image_base);
    assert_eq!(reparsed.stack, definition.stack);
    assert_eq!(reparsed.heap, definition.heap);
    assert_eq!(reparsed.image_version, definition.image_version);
    assert_eq!(reparsed.exports.len(), expected.len());
    for (value, expected) in reparsed.exports.iter().zip(&expected) {
        let actual =
            bald_pe_export_request::parse_export(value.as_bytes(), "roundtrip.def").unwrap();
        assert_eq!(export_signature(&actual), export_signature(expected));
    }
}

fuzz_target!(|data: &[u8]| {
    // Exercise the command-line and .drectve grammar independently, including
    // non-UTF-8 symbol names.
    let _ = bald_pe_export_request::parse_export(data, "fuzz directive");

    // A successfully parsed module definition promises to translate every
    // export into the shared /EXPORT: grammar. Keep that boundary executable:
    // accepting an export here that the downstream parser rejects would turn
    // a valid .def parse into a later, context-losing link failure.
    if let Ok(definition) = bald_pe_definition::parse_module_definition("fuzz.def", data, false) {
        for export in &definition.exports {
            bald_pe_export_request::parse_export(export.as_bytes(), "fuzz.def")
                .expect("module-definition exports must use the shared export grammar");
        }
        check_round_trip(&definition);
    }
});
