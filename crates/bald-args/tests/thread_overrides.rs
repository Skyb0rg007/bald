use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn a_later_gold_worker_count_replaces_an_earlier_llvm_job_count() {
    for program in ["bald", "ld"] {
        for options in [
            vec!["--threads=0x2", "--thread-count=2"],
            vec!["--threads=0x2", "--thread-count", "2"],
            vec!["--threads=0x2", "-thread-count", "0x2"],
        ] {
            let args = [vec!["--personality=lld"], options.clone(), vec!["input.o"]].concat();
            let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                args.into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!("unexpected print request")
            };
            assert_eq!(args.common.threads, Some(2), "{program} {options:?}");
        }
        // An advisory phase count does not replace the real worker control.
        for options in [["--thread-count=2", "--threads=0x2"], ["--threads=0x2", "--thread-count-initial=2"]] {
            let error = parse_with_diagnostics_and_program(
                &Diagnostics::default(),
                ["--personality=lld"].into_iter().chain(options).chain(["input.o"]),
                Some(OsStr::new(program)),
            )
            .err()
            .expect("an active invalid job count was ignored");
            assert!(error.to_string().contains("invalid job count: 0x2"), "{program}: {error}");
        }
    }
}
