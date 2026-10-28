use bald_layout_bin_classify::gnu_text::{group, rank};

#[test]
fn implicit_text_groups_respect_name_boundaries_and_personality() {
    for (family, expected) in [("unlikely", 0), ("exit", 1), ("startup", 2), ("hot", 3)] {
        for name in [format!(".text.{family}"), format!(".text.{family}.f")] {
            assert_eq!(group(name.as_bytes()), expected);
            assert_eq!(
                rank(true, false, name.as_bytes())
                    .unwrap()
                    .spec()
                    .unwrap()
                    .get(),
                u32::from(expected)
            );
            assert!(
                rank(false, false, name.as_bytes())
                    .unwrap()
                    .spec()
                    .is_none()
            );
            assert!(rank(true, true, name.as_bytes()).unwrap().spec().is_none());
        }
        assert_eq!(group(format!(".text.{family}suffix").as_bytes()), 5);
    }
    assert_eq!(group(b".text.a_unlikely"), 0);
    for name in [
        b".text.hot.f_unlikely".as_slice(),
        b".text.startup.f_unlikely",
        b".text.exit.f_unlikely",
        b".text.sorted.01_unlikely",
    ] {
        assert_eq!(group(name), 0);
    }
    assert_eq!(group(b".text.a_unlikely.more"), 5);
    assert_eq!(group(b".text.sorted.01"), 4);
    assert_eq!(group(b".text.sorted"), 5);
    for short in [b"".as_slice(), b".", b".t", b".text", b".text.ho"] {
        assert_eq!(group(short), 5);
    }
}
