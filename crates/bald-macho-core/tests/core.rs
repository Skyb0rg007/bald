//! The Mach-O core types' behaviour.

use bald_macho_core::{OutputKind, OutputMode, checked_align_up, matches_symbol_pattern};

#[test]
fn output_mode_resolves_executable_dependencies_without_invalid_states() {
    assert_eq!(
        OutputMode::resolve(OutputKind::Executable, false),
        OutputMode::StaticExecutable
    );
    assert_eq!(
        OutputMode::resolve(OutputKind::Executable, true),
        OutputMode::DynamicExecutable
    );
    assert_eq!(
        OutputMode::resolve(OutputKind::Dylib, false),
        OutputMode::Dylib
    );
    assert_eq!(
        OutputMode::resolve(OutputKind::Bundle, false),
        OutputMode::Bundle
    );
    for mode in [
        OutputMode::DynamicExecutable,
        OutputMode::Dylib,
        OutputMode::Bundle,
    ] {
        assert!(mode.has_dyld());
    }
    assert!(!OutputMode::StaticExecutable.has_dyld());
}

#[test]
fn symbol_patterns_match_raw_names() {
    let patterns = vec!["_exact".to_string(), "_prefix*".to_string()];
    assert!(matches_symbol_pattern(b"_exact", &patterns));
    assert!(matches_symbol_pattern(b"_prefix\xff", &patterns));
    assert!(!matches_symbol_pattern(b"_exact_suffix", &patterns));
    assert!(!matches_symbol_pattern(b"\xff", &[String::new()]));
    assert!(matches_symbol_pattern(b"_raw\xff", &[b"_raw\xff".to_vec()]));
    assert!(matches_symbol_pattern(
        b"_raw\xfftail",
        &[b"_raw\xff*".to_vec()]
    ));
    assert!(!matches_symbol_pattern(b"_raw", &[b"_raw\xff".to_vec()]));
}

#[test]
fn checked_alignment_reports_overflow() {
    assert_eq!(checked_align_up(0x1001, 0x1000, "test").unwrap(), 0x2000);
    assert_eq!(checked_align_up(0x1001, 0, "test").unwrap(), 0x1001);
    let error = checked_align_up(u64::MAX, 0x4000, "test value").unwrap_err();
    assert!(error.to_string().contains("overflows while aligning"));
}
