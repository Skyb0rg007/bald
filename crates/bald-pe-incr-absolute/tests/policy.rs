use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_ABSOLUTE;
use bald_pe_incr_refs::policy::{invariants_digest, invariants_keeping};
fn bytes(symbols: &[(i16, u32)], directives: &[u8]) -> Vec<u8> {
    let at = 60 + directives.len();
    let mut b = vec![0; at];
    b[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[2..4].copy_from_slice(&1u16.to_le_bytes());
    b[8..12].copy_from_slice(&(at as u32).to_le_bytes());
    b[12..16].copy_from_slice(&(symbols.len() as u32).to_le_bytes());
    b[20..28].copy_from_slice(b".drectve");
    b[36..40].copy_from_slice(&(directives.len() as u32).to_le_bytes());
    b[40..44].copy_from_slice(&60u32.to_le_bytes());
    b[60..].copy_from_slice(directives);
    for &(section, value) in symbols {
        b.extend_from_slice(b"bound\0\0\0");
        b.extend_from_slice(&value.to_le_bytes());
        b.extend_from_slice(&section.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&[2, 0]);
    }
    b.extend_from_slice(&4u32.to_le_bytes());
    b
}
#[test]
fn excluding_an_absolute_never_excludes_a_common_with_the_same_name_or_a_directive() {
    let cases = [
        bytes(&[(-1, 7), (0, 128)], b" /include:fixed"),
        bytes(&[(-1, 9), (0, 128)], b" /include:fixed"),
        bytes(&[(-1, 9), (0, 256)], b" /include:fixed"),
        bytes(&[(-1, 9), (0, 128)], b" /include:other"),
    ];
    let digest = |data: &[u8]| {
        let object = CoffObject::parse("owner", data).unwrap();
        invariants_keeping(&object, |symbol, name| {
            symbol.section_number != IMAGE_SYM_ABSOLUTE || name != b"bound"
        })
    };
    assert_eq!(digest(&cases[0]), digest(&cases[1]));
    assert_ne!(digest(&cases[0]), digest(&cases[2]));
    assert_ne!(digest(&cases[0]), digest(&cases[3]));
    assert_ne!(
        invariants_digest(&CoffObject::parse("old", &cases[0]).unwrap()),
        invariants_digest(&CoffObject::parse("new", &cases[1]).unwrap())
    );
}
#[test]
fn scoped_alignments_preserve_every_other_directive_and_invalid_alignment_diagnostic() {
    use bald_pe_incr_refs::policy::invariants_scoped;
    let digest = |directives: &[u8]| {
        let data = bytes(&[(0, 64)], directives);
        let object = CoffObject::parse("owner", &data).unwrap();
        let retained: Vec<_> = object
            .directives()
            .filter(|(name, value)| {
                !(name.eq_ignore_ascii_case(b"aligncomm")
                    && value
                        .and_then(bald_pe_write_symbols::symbols::common_alignment)
                        .is_some_and(|(name, _)| name == b"bound"))
            })
            .collect();
        invariants_scoped(
            &object,
            |symbol, name| symbol.common_size().is_none() || name != b"bound",
            &retained,
        )
    };
    assert_eq!(
        digest(b" /include:kept -aligncomm:bound,4"),
        digest(b" /INCLUDE:kept -aligncomm:bound,8")
    );
    for (before, after) in [
        (b" /include:kept".as_slice(), b" /include:other".as_slice()),
        (b" /export:kept", b" /export:other"),
        (b" /alternatename:a=bound", b" /alternatename:a=other"),
        (b" -aligncomm:other,4", b" -aligncomm:other,8"),
        (b" -aligncomm:bound,99", b" -aligncomm:bound,4"),
    ] {
        assert_ne!(digest(before), digest(after));
    }
}
