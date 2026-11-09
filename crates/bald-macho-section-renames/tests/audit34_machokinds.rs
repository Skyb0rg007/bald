//! Mach-O audit regression (round 34, MACHOKINDS): which sections move to
//! __DATA_CONST when the deployment target or `-no_pie` turns it off.

use bald_macho_section_renames::const_data;

/// Severity: wrong-output (low; loader-visible segment layout). Input: any
/// GOT-using object.
///
/// When __DATA_CONST is off by default (macOS before 10.15, iOS/tvOS
/// before 13, watchOS before 6, or an x86_64 `-no_pie` executable), both
/// references keep `__got` in `__DATA`: ld64 adds the
/// `__DATA,__got -> __DATA_CONST,__got` rename only `if (fUseDataConstSegment)`
/// (Options.cpp), and ld64.lld 23 writes `__DATA,__got` for
/// `-platform_version macos 10.14 10.14`, `ios 12 12` and x86_64 `-no_pie`.
/// bald still creates a `__DATA_CONST` segment for `__got` (and
/// `__auth_got`) there, which an explicit `-no_data_const` does not do.
/// Repro: `adrp x0, _puts@GOTPAGE` linked with `-platform_version macos
/// 10.14 10.14`. Offending code: `crates/bald-macho-section-renames/src/lib.rs`
/// `const_data` (`None if !data_const_default => matches!(name, "__got" |
/// "__auth_got")`).
#[test]
fn got_stays_in_data_when_data_const_is_off_by_default() {
    for section in ["__got", "__auth_got"] {
        assert!(
            !const_data(None, false, "__DATA", section),
            "__DATA,{section} moves to __DATA_CONST although __DATA_CONST is off by default"
        );
        assert!(!const_data(Some(false), true, "__DATA", section), "-no_data_const keeps {section} in __DATA");
        assert!(const_data(None, true, "__DATA", section));
    }
}
