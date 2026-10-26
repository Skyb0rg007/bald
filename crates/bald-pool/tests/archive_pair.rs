use bald_args_common::{Input, InputKind};
use bald_env::WorkerConfig;
use bald_execution::Scope;
use bald_pool::sized_elf_builder;
use std::num::NonZeroUsize;

fn file(name: &'static str) -> Input<'static> {
    Input {
        kind: InputKind::File(name.into()),
        direct: true,
        script_applied: false,
        as_needed: false,
        copy_needed: false,
        whole_archive: false,
        weak: false,
        lazy: false,
        binary: false,
        link_static: false,
        group: 0,
    }
}

#[test]
fn archive_pair_refinement_preserves_explicit_widths() {
    let inputs = [file("main.o"), file("members.a")];
    for requested in [1, 2, 4, 8] {
        let builder = sized_elf_builder(
            WorkerConfig::default(),
            Some(requested),
            &inputs,
            Some(2 << 20),
            true,
            false,
        );
        assert_eq!(builder.get_num_threads(), requested);
    }
}

#[test]
fn archive_pair_refinement_preserves_embedded_limits() {
    for limit in [1, 2, 3] {
        let _scope = Scope::enter(NonZeroUsize::new(limit)).unwrap();
        let inputs = [file("main.o"), file("members.a")];
        let builder = sized_elf_builder(
            WorkerConfig::default(),
            None,
            &inputs,
            Some(2 << 20),
            true,
            false,
        );
        let capacity = bald_pool::threads(WorkerConfig::default(), None);
        assert_eq!(builder.get_num_threads(), limit.min(capacity));
        let pool = bald_execution::build(builder).unwrap();
        pool.broadcast(|_| assert!(bald_execution::embedded()));
        assert_eq!(rayon::current_thread_index(), None);
    }
}

#[test]
fn ordinary_pairs_stay_narrow_and_archive_hints_respect_capacity() {
    std::thread::spawn(|| {
        let environment = WorkerConfig::default();
        let inputs = [file("main.o"), file("other.o")];
        let ordinary = sized_elf_builder(environment, None, &inputs, Some(2 << 20), true, false);
        let capacity = bald_pool::threads(environment, None);
        assert_eq!(ordinary.get_num_threads(), 2.min(capacity));
        for name in ["members.a", "members.rlib"] {
            let inputs = [file("main.o"), file(name)];
            let archive = sized_elf_builder(environment, None, &inputs, Some(2 << 20), true, false);
            assert_eq!(archive.get_num_threads(), 4.min(capacity));
        }
    })
    .join()
    .unwrap();
}

#[test]
fn archive_hints_preserve_environment_controls() {
    if std::env::var_os("BALD_TEST_ARCHIVE_WORKER_CHILD").is_some() {
        let environment = bald_env::workers();
        assert!(environment.configured());
        let inputs = [file("main.o"), file("members.a")];
        for requested in [None, Some(1), Some(2), Some(8)] {
            let expected =
                bald_pool::sized_builder(environment, requested, 2, Some(2 << 20), true, false);
            let actual =
                sized_elf_builder(environment, requested, &inputs, Some(2 << 20), true, false);
            assert_eq!(actual.get_num_threads(), expected.get_num_threads());
        }
        return;
    }
    for value in ["1", "2", "8", "0", "invalid"] {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "archive_hints_preserve_environment_controls"])
            .env("BALD_TEST_ARCHIVE_WORKER_CHILD", "1")
            .env("RAYON_NUM_THREADS", value)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{value}: {}",
            String::from_utf8_lossy(&result.stdout)
        );
    }
}
