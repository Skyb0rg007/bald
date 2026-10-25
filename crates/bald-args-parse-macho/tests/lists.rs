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
            assert_eq!(names, ["_first", middle[0], middle[1], "_last"]);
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
