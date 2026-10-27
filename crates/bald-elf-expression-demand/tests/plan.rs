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
        let text = "PHDRS { text PT_LOAD AT(physical) FLAGS(permission); } PROVIDE(unused = dormant); guarded = DEFINED(optional) ? optional : 0; SECTIONS { .text : { LONG(ordinary) } :text }";
        args.elf.script.script_sections = Some(Arc::new(
            bald_script_parse::parse_linking_for(text, None, false, lld)
                .unwrap()
                .sections
                .unwrap(),
        ));
        let plan = bald_elf_expression_demand::plan(
            &LinkArgs {
                common: &args.common,
                elf: &args.elf,
            },
            &[0],
            1,
        );
        let reads: Vec<_> = plan.reads.iter().map(|read| read.name.as_bytes()).collect();
        assert!(reads.contains(&b"ordinary".as_slice()));
        assert!(!reads.contains(&b"permission".as_slice()));
        assert!(!reads.contains(&b"dormant".as_slice()));
        assert_eq!(reads.contains(&b"physical".as_slice()), lld);
        assert_eq!(reads.contains(&b"optional".as_slice()), lld);
        assert_eq!(plan.provides.len(), 1);
        assert_eq!(plan.provides[0].reads[0].name.as_bytes(), b"dormant");
    }
}
