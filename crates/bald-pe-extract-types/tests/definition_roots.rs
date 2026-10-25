use bald_pe_extract_types::explicit_local_export_target;

#[test]
fn definition_roots_preserve_delimiters_and_distinguish_forwarders() {
    for (request, target) in [
        (
            b"\0a,b\0c=d\0x=x,@7\0\0\0".as_slice(),
            Some(b"c=d".as_slice()),
        ),
        (b"\0a=b\0c,d\0x=x\0\0\0".as_slice(), Some(b"c,d".as_slice())),
        (
            b"\0a.b,c\0a.b,c\0x\0\0\0".as_slice(),
            Some(b"a.b,c".as_slice()),
        ),
        (b"\0a,b\0other.foo\0x=x\0\0\0".as_slice(), None),
        (b"foo=bar,@7".as_slice(), Some(b"bar".as_slice())),
    ] {
        assert_eq!(explicit_local_export_target(request), target);
    }
}
