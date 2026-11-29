#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::Write;

fn quoted(out: &mut Vec<u8>, value: &[u8]) -> bool {
    if value.iter().any(|byte| matches!(byte, b'"' | b'\r' | b'\n')) {
        return false;
    }
    out.push(b'"');
    out.extend_from_slice(value);
    out.push(b'"');
    true
}

fn check_round_trip(definition: &bald_pe_definition_types::ModuleDefinition) {
    let mut canonical = Vec::new();
    if definition.library || definition.name.is_some() || definition.image_base.is_some() {
        canonical.extend_from_slice(if definition.library { b"LIBRARY " } else { b"NAME " });
        let name = definition.name.as_ref().map_or(&[][..], |name| name.as_slice());
        if !quoted(&mut canonical, name) {
            return;
        }
        if let Some(base) = definition.image_base {
            write!(canonical, " BASE={base}").unwrap();
        }
        canonical.push(b'\n');
    }
    if let Some((reserve, commit)) = definition.stack {
        write!(canonical, "STACKSIZE {reserve}").unwrap();
        if let Some(commit) = commit {
            write!(canonical, ",{commit}").unwrap();
        }
        canonical.push(b'\n');
    }
    if let Some((reserve, commit)) = definition.heap {
        write!(canonical, "HEAPSIZE {reserve}").unwrap();
        if let Some(commit) = commit {
            write!(canonical, ",{commit}").unwrap();
        }
        canonical.push(b'\n');
    }
    if let Some((major, minor)) = definition.image_version {
        writeln!(canonical, "VERSION {major}.{minor}").unwrap();
    }
    for export in &definition.exports {
        // LLVM's DEF grammar can consume a quoted @number as the previous
        // export's ordinal. Start a statement for each export.
        canonical.extend_from_slice(b"EXPORTS\n  ");
        if !quoted(&mut canonical, export.name.as_ref()) {
            return;
        }
        if export.forwarder || export.target != export.name {
            canonical.push(b'=');
            if !quoted(&mut canonical, export.target.as_ref()) {
                return;
            }
        }
        if let Some(ordinal) = export.ordinal {
            write!(canonical, " @{ordinal}").unwrap();
        }
        if export.noname {
            canonical.extend_from_slice(b" NONAME");
        }
        if export.data {
            canonical.extend_from_slice(b" DATA");
        }
        if export.private {
            canonical.extend_from_slice(b" PRIVATE");
        }
        if export.constant {
            canonical.extend_from_slice(b" CONSTANT");
        }
        if let Some(name) = export.import_name() {
            canonical.extend_from_slice(b" == ");
            if !quoted(&mut canonical, name.as_ref()) {
                return;
            }
        }
        if let Some(name) = export.export_as() {
            canonical.extend_from_slice(b" EXPORTAS ");
            if !quoted(&mut canonical, name.as_ref()) {
                return;
            }
        }
        canonical.push(b'\n');
    }

    let reparsed = bald_pe_definition::parse_module_definition("roundtrip.def", &canonical, false)
        .expect("canonical module definition must reparse");
    assert_eq!(reparsed.name, definition.name);
    assert_eq!(reparsed.library, definition.library);
    assert_eq!(reparsed.image_base, definition.image_base);
    assert_eq!(reparsed.stack, definition.stack);
    assert_eq!(reparsed.heap, definition.heap);
    assert_eq!(reparsed.image_version, definition.image_version);
    assert_eq!(reparsed.exports, definition.exports);
}

fuzz_target!(|data: &[u8]| {
    // Exercise the command-line and .drectve grammar independently, including
    // non-UTF-8 symbol names.
    let _ = bald_pe_export_request::parse_export(data, "fuzz directive");

    // DEF requests are structured byte identities. Check their parser contract
    // and round-trip actual bytes without routing them through argv delimiters.
    if let Ok(definition) = bald_pe_definition::parse_module_definition("fuzz.def", data, false) {
        for export in &definition.exports {
            assert!(!export.name.is_empty() && !export.target.is_empty());
            assert!(!export.name.contains(&0) && !export.target.contains(&0));
        }
        check_round_trip(&definition);
    }
});
