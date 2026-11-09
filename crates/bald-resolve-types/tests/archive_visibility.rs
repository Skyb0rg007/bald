use bald_elf_types::{STT_COMMON, STT_FUNC, STT_OBJECT, STT_TLS};
use bald_resolve_types::{Global, TLS_COMMON, merge_visibility};

#[test]
fn excluded_archive_provenance_preserves_every_elf_type_and_visibility() {
    for kind in 0..16 {
        for visibility in 0..4 {
            for reserved in [0, 0x80] {
                let mut global = Global::undefined(b"member");
                global.undef_type = kind | reserved;
                global.visibility = visibility;
                global.hide_archive();
                assert_eq!(global.unresolved_type(), kind);
                assert_eq!(global.archive_visibility(), Some(visibility));
                assert_eq!(global.visibility(), merge_visibility(visibility, 2));
                global.hide_archive();
                assert_eq!(global.archive_visibility(), Some(visibility));
                global.set_unresolved_type(STT_FUNC);
                assert_eq!(global.unresolved_type(), STT_FUNC);
                assert_eq!(global.archive_visibility(), Some(visibility));
                assert_eq!(global.undef_type & 0x80, reserved);
            }
        }
    }
}

#[test]
fn excluded_archive_common_types_keep_their_personality_and_tls_rules() {
    let mut global = Global::undefined(b"common");
    global.set_unresolved_type(STT_COMMON);
    global.visibility = 3;
    global.hide_archive();
    assert_eq!(global.common_type(true), STT_COMMON);
    assert_eq!(global.common_type(false), STT_OBJECT);
    global.tls |= TLS_COMMON;
    assert_eq!(global.common_type(true), STT_TLS);
    assert_eq!(global.common_type(false), STT_TLS);
    assert_eq!(global.archive_visibility(), Some(3));
}
