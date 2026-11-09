# Audit 34 — MACHOREL (Mach-O `-r` output and remaining ld64 options vs ld64.lld 23)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-MACHOREL-01 | x86_64 macOS and arm64 iOS-device images are ad-hoc code signed by default; ld64 and ld64.lld sign by default only arm64 macOS/simulator images | wrong-output (low) | `crates/bald-args-macho/src/lib.rs` (`no_adhoc_codesign` default) / `crates/bald-macho-driver/src/lib.rs` (`no_code_signature`) | `crates/bald/tests/audit34_machorel.rs::adhoc_signature_default_follows_architecture_and_platform` | failing |
