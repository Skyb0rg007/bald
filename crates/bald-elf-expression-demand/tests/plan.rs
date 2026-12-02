use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_args_elf::LinkArgs;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::sync::Arc;

#[test]
fn phdr_and_guarded_roots_follow_frontend_phase_without_unused_provides() {
    for lld in [false, true] {
        let ControlFlow::Continue(mut args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            ["a.o"].into_iter(),
            Some(OsStr::new(if lld { "ld.lld" } else { "ld" })),
        )
        .unwrap() else {
            panic!("unexpected informational result")
        };
        args.elf.linking.ld_lld = lld;
        let text = "PHDRS { text PT_LOAD AT(physical) FLAGS(permission); } PROVIDE(unused = dormant); guarded = DEFINED(optional) ? optional : 0; alias = guarded; SECTIONS { .text : { LONG(ordinary) } :text }";
        args.elf.script.script_sections =
            Some(Arc::new(bald_script_parse::parse_linking_for(text, None, false, lld).unwrap().sections.unwrap()));
        let plan = bald_elf_expression_demand::plan(&LinkArgs { common: &args.common, elf: &args.elf }, &[0], 1);
        let reads: Vec<_> = plan.reads.iter().map(|read| read.name.as_bytes()).collect();
        // GNU does not open archive demand for data emitted inside a section.
        assert_eq!(reads.contains(&b"ordinary".as_slice()), lld);
        assert!(!reads.contains(&b"permission".as_slice()));
        assert!(!reads.contains(&b"dormant".as_slice()));
        assert!(!reads.contains(&b"guarded".as_slice()));
        assert_eq!(reads.contains(&b"physical".as_slice()), lld);
        assert_eq!(reads.contains(&b"optional".as_slice()), lld);
        assert_eq!(plan.provides.iter().filter(|p| !p.unconditional).count(), 1);
        assert_eq!(plan.provides[0].reads[0].name.as_bytes(), b"dormant");
    }
}

#[test]
fn guarded_reads_freeze_only_preceding_unconditional_script_definitions() {
    for (before, after, known) in [("flag = 0;", "", true), ("", "flag = 1;", false), ("PROVIDE(flag = 1);", "", false)]
    {
        for condition in ["DEFINED(flag)", "!!DEFINED(flag)", "(DEFINED(flag) || 0)"] {
            let ControlFlow::Continue(mut args) = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                ["a.o"].into_iter(),
                Some(OsStr::new("ld.bfd")),
            )
            .unwrap() else {
                panic!("informational parse")
            };
            let text = format!("{before} PROVIDE(chosen = {condition} && !DEFINED(native) ? fast : slow); {after}");
            args.elf.script.script_sections = Some(Arc::new(
                bald_script_parse::parse_linking_for(&text, None, false, false).unwrap().sections.unwrap(),
            ));
            let plan = bald_elf_expression_demand::plan(&LinkArgs { common: &args.common, elf: &args.elf }, &[0], 1);
            let chosen = plan.provides.iter().find(|p| p.name.as_bytes() == b"chosen").unwrap();
            let fast = chosen.reads.iter().find(|r| r.name.as_bytes() == b"fast").unwrap().guard.as_ref().unwrap();
            assert_eq!(fast.predicate_value(&|_| false), known);
            assert!(!fast.predicate_value(&|name| name == b"native"), "native facts stay dynamic");
        }
    }
}
