use bald_args_macho::MachoArgs;
use bald_args_state::{CommonState, ElfLinkState};

fn parse(args: &[&str]) -> MachoArgs {
    let mut common = CommonState::default();
    let mut elf_link = ElfLinkState::default();
    let mut macho = MachoArgs::default();
    let mut argv = args.iter().copied();
    while let Some(arg) = argv.next() {
        assert!(
            bald_args_parse_macho::handle(
                arg,
                &mut argv,
                bald_args_parse_macho::State {
                    common: &mut common,
                    elf_link: &mut elf_link,
                    macho: &mut macho
                }
            )
            .unwrap()
        );
    }
    macho
}

#[test]
fn file_lists_accumulate_with_files_and_individual_requests() {
    let dir = std::env::temp_dir().join(format!("bald-list-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a");
    let b = dir.join("b");
    let empty = dir.join("empty");
    std::fs::write(&a, "_foo\n").unwrap();
    std::fs::write(&b, "_bar\n").unwrap();
    std::fs::write(&empty, "").unwrap();
    for (file, single, exported) in [
        ("-exported_symbols_list", "-exported_symbol", true),
        ("-unexported_symbols_list", "-unexported_symbol", false),
    ] {
        for reverse in [false, true] {
            let (a, b) = if reverse { (&b, &a) } else { (&a, &b) };
            let state = parse(&[
                single,
                "_first",
                file,
                a.to_str().unwrap(),
                file,
                b.to_str().unwrap(),
                file,
                empty.to_str().unwrap(),
                single,
                "_last",
            ]);
            let names = if exported {
                state.exported_symbols
            } else {
                state.unexported_symbols
            }
            .unwrap();
            let middle = if reverse {
                ["_bar", "_foo"]
            } else {
                ["_foo", "_bar"]
            };
            assert_eq!(
                names.iter().map(|name| name.as_bytes()).collect::<Vec<_>>(),
                [
                    b"_first".as_slice(),
                    middle[0].as_bytes(),
                    middle[1].as_bytes(),
                    b"_last"
                ]
            );
        }
        let state = parse(&[file, empty.to_str().unwrap()]);
        assert_eq!(
            if exported {
                state.exported_symbols
            } else {
                state.unexported_symbols
            },
            Some(Vec::new())
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn order_qualifiers_survive_late_and_changed_architecture() {
    let dir = std::env::temp_dir().join(format!("bald-order-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("order");
    std::fs::write(&file, "arm64:_foo\nx86_64:_bar\narm64:_bar\nx86_64:_foo\n").unwrap();
    for args in [
        vec!["-order_file", file.to_str().unwrap(), "-arch", "x86_64"],
        vec![
            "-arch",
            "arm64",
            "-order_file",
            file.to_str().unwrap(),
            "-arch",
            "x86_64",
        ],
        vec!["-order_file", file.to_str().unwrap()],
    ] {
        let state = parse(&args);
        for arch in ["x86_64", "x86_64h", "arm64", "arm64e"] {
            let selected: Vec<_> = state
                .order_file
                .as_ref()
                .unwrap()
                .iter()
                .filter_map(|line| bald_args_macho::order_file_symbol(line.as_bytes(), arch))
                .collect();
            assert_eq!(
                selected,
                if arch.starts_with("arm") {
                    [b"_foo".as_slice(), b"_bar"]
                } else {
                    [b"_bar".as_slice(), b"_foo"]
                }
            );
        }
    }
    assert_eq!(
        bald_args_macho::order_file_symbol(b"x86_64:lib.a(foo.o):-[Foo setBar:]", "x86_64"),
        Some(b"-[Foo setBar:]".as_slice())
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn order_subtype_qualifiers_do_not_match_the_base_cpu() {
    for (cpu, alias) in [("arm64", "arm64e"), ("x86_64", "x86_64h")] {
        assert_eq!(
            bald_args_macho::order_file_symbol(format!("{alias}:_foo").as_bytes(), cpu),
            None
        );
        assert_eq!(
            bald_args_macho::order_file_symbol(format!("{cpu}:_foo").as_bytes(), alias),
            Some(b"_foo".as_slice())
        );
    }
}
