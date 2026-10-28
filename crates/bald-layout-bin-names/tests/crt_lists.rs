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
