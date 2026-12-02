//! A common inside an `--as-needed` group against a library defining the
//! same name, and definitions entering the group after it, run alike when
//! linked by GNU ld 2.44 and bald.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;

const MAIN: &str = ".weak s1\n.globl _start\n.text\n_start: mov ptr(%rip),%rax\nmov (%rax),%rdi\nmov $60,%eax\nsyscall\n\
    .data\nptr: .quad s1\n";

struct Group {
    t: AsmLinks,
    main: String,
    library: String,
    common: String,
    definition: String,
}

impl Group {
    fn new() -> Option<Self> {
        if !elf_x86_64_host() || !gnu_ld().is_file() {
            eprintln!("skipping: needs GNU ld 2.44 on an x86-64 Linux ELF host");
            return None;
        }
        let t = AsmLinks::new();
        let library = t.dso(&gnu_ld(), "libS", ".data\n.globl s1\ns1: .quad 11\n");
        let (main, common) = (t.obj("main", MAIN), t.obj("common", ".comm s1,8,8\n"));
        let definition = t.obj("newdef", ".data\n.globl added\nadded: .quad 1\n");
        Some(Self { t, main, library, common, definition })
    }

    /// Link `inputs` with GNU ld and bald, each program exiting `expected`.
    fn exits(&self, inputs: &[&str], expected: i32) {
        let rpath = self.t.path("").display().to_string();
        let args = [&["-dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-rpath", &rpath][..], inputs].concat();
        for linker in [gnu_ld(), self.t.bald("ld.bfd")] {
            self.t.link_ok(&linker, &args);
            assert_eq!(self.t.exit_code("out"), Some(expected), "{inputs:?} {}", linker.display());
        }
    }

    /// `--as-needed --start-group libS.so common.o <members> --end-group`.
    fn group<'a>(&'a self, before: &[&'a str], members: &[&'a str]) -> Vec<&'a str> {
        let open = ["--as-needed", "--start-group", &self.library, &self.common];
        [&[self.main.as_str()][..], before, &open, members, &["--end-group"]].concat()
    }
}

#[test]
fn a_grouped_common_beats_an_as_needed_library_definition() {
    let Some(g) = Group::new() else { return };
    for grouped in [false, true] {
        let inputs: Vec<&str> =
            if grouped { g.group(&[], &[]) } else { vec![g.main.as_str(), "--as-needed", &g.library, &g.common] };
        g.exits(&inputs, 0);
    }
}

#[test]
fn a_later_group_definition_keeps_the_library_only_for_a_strong_reference() {
    let Some(g) = Group::new() else { return };
    for weak in [false, true] {
        let reference = g.t.obj("use", &format!("{}.data\n.quad added\n", if weak { ".weak added\n" } else { "" }));
        for earlier in [false, true] {
            let inputs = if earlier {
                g.group(&[&g.definition], &[&reference])
            } else {
                g.group(&[], &[&reference, &g.definition])
            };
            g.exits(&inputs, if !weak && !earlier { 11 } else { 0 });
        }
    }
    let reference = g.t.obj("newuse", ".data\n.quad added\n");
    let tentative = g.t.obj("newcommon", ".comm added,8,8\n");
    g.exits(&g.group(&[], &[&reference, &tentative]), 11);
}

#[test]
fn a_needed_library_needing_a_later_definition_keeps_the_common_library() {
    let Some(g) = Group::new() else { return };
    let reference = g.t.obj("mainref", ".data\n.quad bfn\n");
    for needs_added in [false, true] {
        let extra = if needs_added { ".quad added\n" } else { "" };
        let library = g.t.dso(&gnu_ld(), "libRef", &format!(".data\n.globl bfn\nbfn: .quad 1\n{extra}"));
        g.exits(&g.group(&[&reference], &[&library, &g.definition]), if needs_added { 11 } else { 0 });
    }
}
