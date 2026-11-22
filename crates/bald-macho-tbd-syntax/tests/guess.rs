//! The inlined install names guessed ahead of a stub's parse.
use bald_macho_tbd_syntax::guess_inlined_install_names;

#[test]
fn guesses_install_names_after_the_first_document() {
    let text = concat!(
        "--- !tapi-tbd\ntbd-version: 4\ninstall-name: '/usr/lib/libSystem.B.dylib'\n",
        "reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ '/usr/lib/system/liba.dylib' ]\n",
        "--- !tapi-tbd\ntbd-version: 4\ninstall-name: '/usr/lib/system/liba.dylib'\n",
        "exports:\n  - targets: [ arm64-macos ]\n    symbols: [ _a ]\n",
        "--- !tapi-tbd\ninstall-name:    \"/usr/lib/system/libb.dylib\"\r\n",
        "--- !tapi-tbd\ninstall-name:\n",
        "...\n",
    );
    assert_eq!(guess_inlined_install_names(text), ["/usr/lib/system/liba.dylib", "/usr/lib/system/libb.dylib"]);
    assert!(guess_inlined_install_names("--- !tapi-tbd\ninstall-name: /usr/lib/libz.dylib\n...\n").is_empty());
    // An indented key belongs to a nested mapping, not a document.
    assert!(guess_inlined_install_names("x: 1\ninstall-name: /a\n  install-name: /b\n").is_empty());
}
