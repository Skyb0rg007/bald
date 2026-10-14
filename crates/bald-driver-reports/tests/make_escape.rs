use bald_driver_reports::make_escape;

/// Make reads a backslash literally unless it precedes a space, a `#` or
/// another such backslash: only those are escaped.
#[test]
fn make_escape_matches_how_make_reads_names() {
    assert_eq!(make_escape("plain/a.o"), "plain/a.o");
    assert_eq!(make_escape(r"a\b.o"), r"a\b.o");
    assert_eq!(make_escape(r"C:\dir\a.obj"), r"C:\dir\a.obj");
    assert_eq!(make_escape("c d.o"), r"c\ d.o");
    assert_eq!(make_escape("h#i.o"), r"h\#i.o");
    assert_eq!(make_escape("d$e.o"), "d$$e.o");
    assert_eq!(make_escape(r"p\ q.o"), r"p\\\ q.o");
    assert_eq!(make_escape(r"x\#y.o"), r"x\\\#y.o");
    assert_eq!(make_escape(r"tail\"), r"tail\");
}
