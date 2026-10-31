use bald_layout_bin_names::{is_crt_list_file, output_name_from};

#[test]
fn gnu_crt_exclusions_match_the_default_script_globs() {
    for name in [
        "crtbegin.o",
        "clang_rt.crtbegin.o",
        "/x/crtendS.o",
        "lib.a(crtbeginT.o)",
    ] {
        assert!(is_crt_list_file(name), "{name}");
        assert_eq!(output_name_from(name, b".ctors"), b".ctors");
    }
    for name in [
        "crtbegin_x.o",
        "crtbegin-x86_64.o",
        "crtendfoo.o",
        "crtbegin",
        "other.o",
    ] {
        assert!(!is_crt_list_file(name), "{name}");
        assert_eq!(output_name_from(name, b".ctors"), b".init_array");
    }
}

#[test]
fn lld_crt_boundaries_follow_basename_and_exact_suffix_rule() {
    use bald_layout_default_names::lld_crt_rank;
    for path in [
        "crtbegin.o",
        "crtbeginS.o",
        "lib.a(crtbeginT.o)",
        "/x/clang_rt.crtbegin-x86_64.o",
    ] {
        assert_eq!(lld_crt_rank(path), 0, "{path}");
    }
    for path in ["crtend.o", "crtendS.o", "clang_rt.crtend-anything.o"] {
        assert_eq!(lld_crt_rank(path), 2, "{path}");
    }
    for path in [
        "crtbeginXY.o",
        "crtbegin_foo.o",
        "crtend_foo.o",
        "clang_rt.crtbegin",
        "xcrtbegin.o",
    ] {
        assert_eq!(lld_crt_rank(path), 1, "{path}");
    }
}
