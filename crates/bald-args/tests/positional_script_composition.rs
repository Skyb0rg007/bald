use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

#[test]
fn positional_layouts_compose_with_explicit_layouts_in_document_order() {
    for program in ["ld", "ld.lld"] {
        for partial in [false, true] {
            for first in [
                "SECTIONS {}",
                "before = 7;",
                "before = 7; INSERT AFTER .text;",
                "before = 7; SECTIONS {}",
                "MEMORY { RAM : ORIGIN = 0x400000, LENGTH = 0x10000 } SECTIONS {}",
                "SECTIONS { .first : { before = .; BYTE(1); *(.first) } }",
            ] {
                let path = std::env::temp_dir().join(format!(
                    "bald-compose-{}-{}.ld",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::write(&path, first).unwrap();
                let text = path.to_str().unwrap();
                let mut options = vec!["-T", text, "input.o"];
                if partial {
                    options.push("-r");
                }
                let result = parse_with_diagnostics_and_program(
                    &Diagnostics::default(),
                    options.iter().copied(),
                    Some(OsStr::new(program)),
                );
                std::fs::remove_file(&path).unwrap();
                if program == "ld.lld" && first == "before = 7; INSERT AFTER .text;" {
                    assert!(result.is_err(), "LLD requires INSERT immediately after SECTIONS");
                    continue;
                }
                let ControlFlow::Continue(mut args) = result.unwrap() else {
                    panic!("unexpected informational option")
                };
                // The ELF runtime sets the personality before input scripts are applied.
                args.elf.linking.ld_lld = program == "ld.lld";
                let mut second = bald_script::parse_linking_for(
                    "SECTIONS { .text : { *(.text) } .second 0x401000 : { second = .; QUAD(1); *(.second) } } \
                     alias = second; PROVIDE(provided = second); HIDDEN(hidden = second);",
                    None,
                    false,
                    program == "ld.lld",
                )
                .unwrap();
                let implicit = bald_input_script::directives("second.ld", &mut second).unwrap();
                bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, vec![implicit]).unwrap();
                let layout = args.elf.script.script_sections.as_ref().unwrap();
                if program == "ld.lld" && !first.contains("INSERT") {
                    assert!(
                        layout.inserts.is_empty(),
                        "a real layout replaces the synthetic default anchor: {program} {partial} {first} {:?}",
                        layout.inserts
                    );
                }
                let names: Vec<_> = layout.names().collect();
                assert_eq!(names.last().copied(), Some(b".second".as_slice()));
                assert_eq!(names.contains(&b".first".as_slice()), first.contains(".first"));
                assert_eq!(layout.regions().len(), usize::from(first.contains("MEMORY")));
                let symbols = layout.symbols();
                // Named INSERTs may already be spliced by the explicit-script parser.
                // Their definition must survive regardless of the internal marker.
                if first.contains("INSERT") {
                    assert!(symbols.contains(&(b"before".as_slice(), false, false)));
                }
                assert!(symbols.contains(&(b"alias".as_slice(), false, false)));
                assert!(symbols.contains(&(b"provided".as_slice(), true, false)));
                assert!(symbols.contains(&(b"hidden".as_slice(), false, true)));
                let identities: Vec<_> = layout.effective_assignments().map(|a| a.id).collect();
                assert_eq!(identities.iter().collect::<HashSet<_>>().len(), identities.len());
                let inputs: Vec<_> = layout.commands().iter().flat_map(|c| c.input_specs()).map(|s| s.rank).collect();
                assert_eq!(inputs.iter().collect::<HashSet<_>>().len(), inputs.len());
            }
        }
    }
}

#[test]
fn explicit_and_positional_insert_groups_keep_independent_source_ranges() {
    for program in ["ld", "ld.lld"] {
        let path = std::env::temp_dir().join(format!(
            "bald-compose-inserts-{}-{}.ld",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, "SECTIONS { .old : { old = .; BYTE(1); } } INSERT AFTER .text;").unwrap();
        let options = ["-T", path.to_str().unwrap(), "--defsym=seam=1", "new.ld", "base.ld", "input.o"];
        let ControlFlow::Continue(mut args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            options.iter().copied(),
            Some(OsStr::new(program)),
        )
        .unwrap() else {
            panic!("unexpected informational option")
        };
        std::fs::remove_file(&path).unwrap();
        args.elf.linking.ld_lld = program == "ld.lld";
        let scripts =
            ["SECTIONS { .new : { new = .; BYTE(2); } } INSERT BEFORE .text;", "SECTIONS { .text : { *(.text) } }"]
                .into_iter()
                .enumerate()
                .map(|(position, text)| {
                    let mut parsed = bald_script::parse_linking_for(text, None, false, program == "ld.lld").unwrap();
                    let mut script =
                        bald_input_script::directives(&format!("insert-{position}.ld"), &mut parsed).unwrap();
                    script.position = position;
                    script
                })
                .collect();
        let result = bald_args_script::apply_implicit_scripts(&mut args.common, &mut args.elf, scripts);
        result.unwrap();
        let layout = args.elf.script.script_sections.as_ref().unwrap();
        // GNU accepts this syntax too. The reference JSON in
        // docs/audit34/fixes66-2026-11-09 records its separate output projection;
        // this parser test retains every source command with a distinct identity.
        let data: Vec<_> = layout
            .commands()
            .iter()
            .filter_map(bald_script_sections::Command::output)
            .flat_map(|output| &output.body)
            .filter_map(|command| match command {
                bald_script_sections::SecCommand::Data(data) => Some(data),
                bald_script_sections::SecCommand::Assign(_)
                | bald_script_sections::SecCommand::Input(_)
                | bald_script_sections::SecCommand::Fill(_) => None,
            })
            .collect();
        assert_eq!(data.len(), 2, "both BYTE commands survive argument replay");
        assert_eq!(data.iter().map(|data| data.id).collect::<HashSet<_>>().len(), 2);
        assert!(matches!(data[0].expr, bald_script_expr::Expr::Num(2)));
        assert!(matches!(data[1].expr, bald_script_expr::Expr::Num(1)));
        assert_eq!(layout.names().collect::<Vec<_>>(), [b".new".as_slice(), b".text", b".old"]);
        assert!(matches!(layout.commands().first(), Some(bald_script_sections::Command::Assign(a))
            if a.name.as_bytes() == b"seam"));
        let identities: HashSet<_> = layout.effective_assignments().map(|a| a.id).collect();
        assert_eq!(identities.len(), 3);
    }
}
