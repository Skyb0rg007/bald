//! Which `/defaultlib` provider an lld-link search selects (working
//! directory, `/libpath`, `LIB`, archive directives) and which spellings
//! `/nodefaultlib` suppresses, checked through the selected provider's bytes
//! against the reference lld-link and across warm incremental links.

use crate::lld_link_fixture::Image;
use crate::warm_fresh_links::Twins;
use bald_test_support_base::fs::make_file_link;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;

const FLAGS: [&str; 4] = ["/entry:entry", "/subsystem:console", "/timestamp:0", "/opt:noref,noicf"];

struct Search {
    twins: Twins,
    entry: String,
}

impl Search {
    fn new() -> Option<Self> {
        let twins = Twins::new(&["llvm-ar"])?;
        let entry = twins.obj("entry", ".text\n.globl entry\nentry:ret\n.data\n.quad value\n", "x86_64");
        Some(Search { twins, entry })
    }

    fn path(&self, name: &str) -> String {
        self.twins.path(name).display().to_string()
    }

    /// `<directory>/<name>.lib` holding a `value` of `value`.
    fn library(&self, directory: &str, value: u32, name: &str) -> String {
        std::fs::create_dir_all(self.twins.path(directory)).unwrap();
        let object = self.twins.obj("provider", &format!(".data\n.globl value\nvalue:.long {value}\n"), "x86_64");
        // Join natively: on Windows a library search yields `dir\name.lib`,
        // and suppression compares that spelling, not `dir/name.lib`.
        let archive = self.twins.path(directory).join(format!("{name}.lib")).display().to_string();
        let _ = std::fs::remove_file(&archive);
        self.twins.links.tool("llvm-ar", &["rcs", &archive, &object]);
        archive
    }

    fn directive(&self, name: &str, text: &str) -> String {
        self.twins.obj(name, &format!(".section .drectve,\"yn\"\n.ascii \"{text}\"\n"), "x86_64")
    }

    /// Link `inputs` with `flags` by the reference and, warm and fresh, by
    /// bald: both link exactly when `expected` is some, and then `value` is
    /// it; a reference failure names `value`.
    fn selected(&self, inputs: &[&str], flags: &[&str], expected: Option<u32>) {
        let args = [&FLAGS[..], flags, inputs].concat();
        let reference = self.twins.link(&self.twins.lld_link(), &args, "reference", false);
        let stderr = String::from_utf8_lossy(&reference.stderr);
        assert_eq!(reference.status.success(), expected.is_some(), "{flags:?}: {stderr}");
        self.twins.compare(&self.twins.bald("lld-link"), &args, expected.is_some());
        match expected {
            Some(expected) => {
                for image in ["reference", "out"] {
                    assert_eq!(provided(&self.twins.path(image)), expected, "{image} {flags:?}");
                }
            }
            None => assert!(stderr.contains("value"), "{stderr}"),
        }
    }
}

/// The `value` the pointer at the start of `.data` reaches.
fn provided(image: &Path) -> u32 {
    let image = Image::load(image);
    let target = image.pointer_at(image.find(b".data").unwrap().rva) - image.base;
    image.integer(target as u32, 4) as u32
}

#[test]
fn working_directory_libpath_and_lib_precede_in_order_and_new_candidates_win() {
    let Some(mut search) = Search::new() else { return };
    let first = search.library("first", 11, "choice");
    let second = search.library("second", 22, "choice");
    search.library("environment", 33, "choice");
    search.twins.env.push(("LIB", search.twins.path("environment")));
    let libpath = |directory: &str| format!("/libpath:{}", search.path(directory));
    for directive in [false, true] {
        let request = search.directive("request", " /defaultlib:choice");
        let inputs: Vec<&str> =
            if directive { vec![search.entry.as_str(), request.as_str()] } else { vec![search.entry.as_str()] };
        let default: &[&str] = if directive { &[] } else { &["/defaultlib:choice"] };
        for (paths, expected) in [(&["first", "second"][..], 11), (&["second", "first"], 22), (&[], 33)] {
            let paths: Vec<String> = paths.iter().map(|path| libpath(path)).collect();
            let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
            search.selected(&inputs, &[default, &paths].concat(), Some(expected));
        }
        // A previously absent higher-priority path must invalidate a retained proof.
        search.library(".", 44, "choice");
        let first_path = format!("/libpath:{}", Path::new(&first).parent().unwrap().display());
        search.selected(&inputs, &[default, &[&first_path]].concat(), Some(44));
        std::fs::remove_file(search.twins.path("choice.lib")).unwrap();
        search.selected(&inputs, &[default, &[&first_path]].concat(), Some(11));
        search.selected(&inputs, &["/nodefaultlib", second.as_str()], Some(22));
    }
}

/// Canonical file identity deduplicates loads, but suppression uses the
/// requested spelling, and a suppressed missing library is never opened.
#[test]
fn suppression_matches_requested_spellings_not_file_identity() {
    let Some(search) = Search::new() else { return };
    let library = search.library("libs", 51, "choice");
    make_file_link(&library, search.twins.path("alias.lib")).unwrap();
    let libpath = format!("/libpath:{}", search.path("libs"));
    let indirect = search.path("libs/../libs/choice.lib");
    for request in ["choice", "choice.lib", library.as_str(), indirect.as_str()] {
        for suppress in ["choice", "choice.lib", "CHOICE", "CHOICE.LIB", library.as_str()] {
            let flags = [&libpath, &format!("/defaultlib:{request}"), &format!("/nodefaultlib:{suppress}")];
            search.selected(
                &[search.entry.as_str()],
                &flags.map(String::as_str),
                request.contains("/../").then_some(51),
            );
        }
    }
    let entry = search.entry.as_str();
    search.selected(&[entry], &["/defaultlib:alias", &format!("/nodefaultlib:{library}")], Some(51));
    search.selected(&[entry], &["/defaultlib:alias", "/nodefaultlib:alias"], None);
    search.selected(&[entry, library.as_str()], &["/nodefaultlib", "/defaultlib:nonexistent"], Some(51));
    search.selected(&[entry, library.as_str()], &["/defaultlib:nonexistent", "/nodefaultlib:nonexistent"], Some(51));
}

#[test]
fn host_case_folding_decides_directive_suppression() {
    let Some(search) = Search::new() else { return };
    search.library("libs", 51, "choice");
    let case_sensitive = !search.twins.path("libs/CHOICE.lib").exists();
    let libpath = format!("/libpath:{}", search.path("libs"));
    for suppression in ["choice", "CHOICE"] {
        let directive = search.directive("suppress", &format!(" /nodefaultlib:{suppression} /defaultlib:choice"));
        let expected = (case_sensitive && suppression == "CHOICE").then_some(51);
        search.selected(&[search.entry.as_str(), directive.as_str()], &[&libpath], expected);
    }
}

#[test]
fn an_existing_mixed_case_library_is_resolved_before_folding() {
    let Some(search) = Search::new() else { return };
    let library = search.library("MixedDir", 82, "Mixed");
    let libpath = format!("/libpath:{}", search.path("MixedDir"));
    for name in ["Mixed", "Mixed.lib", library.as_str()] {
        search.selected(
            &[search.entry.as_str()],
            &[&libpath, &format!("/defaultlib:{name}"), &format!("/nodefaultlib:{name}")],
            None,
        );
    }
}

#[test]
fn mingw_frontends_and_disallowlib_follow_lld() {
    let Some(search) = Search::new() else { return };
    search.library("libs", 91, "choice");
    let directive = search.directive("mingw", " /defaultlib:choice");
    let libpath = format!("/libpath:{}", search.path("libs"));
    let inputs = [search.entry.as_str(), directive.as_str()];
    search.selected(&inputs, &["/lldmingw", &libpath], Some(91));
    search.selected(&inputs, &["/lldmingw", &libpath, "/nodefaultlib:choice"], None);
    search.selected(&[search.entry.as_str()], &[&libpath, "/defaultlib:choice", "/disallowlib:CHOICE"], None);
    let search_path = format!("-L{}", search.path("libs"));
    for linker in [reference_lld_path(Flavor::LdLld), search.twins.bald("ld.lld")] {
        search.twins.link_ok(&linker, &["-m", "i386pep", "-e", "entry", &search_path, inputs[0], inputs[1]], "out");
        assert_eq!(provided(&search.twins.path("out")), 91, "{}", linker.display());
    }
}

#[test]
fn directive_order_quoted_names_and_libraries_requested_by_selected_members() {
    let Some(search) = Search::new() else { return };
    let library = search.library("quoted dir", 63, "two words");
    let libpath = format!("/libpath:{}", search.path("quoted dir"));
    for (order, expected) in [
        (r#" /defaultlib:\"two words\" /nodefaultlib:\"two words\""#, Some(63)),
        (r#" /nodefaultlib:\"two words\" /defaultlib:\"two words\""#, None),
    ] {
        let directive = search.directive("directive", order);
        search.selected(&[search.entry.as_str(), directive.as_str()], &[&libpath], expected);
    }
    // A defaultlib discovered only after an archive extraction joins the fixed point.
    let seed = search.twins.obj(
        "seed",
        ".text\n.globl seed\nseed:ret\n.section .drectve,\"yn\"\n.ascii \" /defaultlib:later\"\n",
        "x86_64",
    );
    let archive = search.path("seed.lib");
    search.twins.links.tool("llvm-ar", &["rcs", &archive, &seed]);
    let later = search.library(".", 77, "later");
    search.selected(&[search.entry.as_str(), archive.as_str()], &["/include:seed"], Some(77));
    // Unselected archive directives cannot open a missing library.
    std::fs::remove_file(later).unwrap();
    search.selected(&[search.entry.as_str(), archive.as_str(), library.as_str()], &[], Some(63));
    // The GNU frontend ignores /DEFAULTLIB directives; lld-link /lldmingw reads them.
    let result = search.twins.link(
        &search.twins.bald("ld.bfd"),
        &["-m", "i386pep", "-e", "entry", search.entry.as_str(), seed.as_str()],
        "out",
        false,
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success());
    assert!(stderr.contains("value") && !stderr.contains("cannot find default library"), "{stderr}");
}
