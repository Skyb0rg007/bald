# Audit 34 — MACHOKINDS (less common Mach-O output kinds, platforms and deployment-target choices vs ld64.lld 23 / ld64)

References: ld64.lld 23 (`target/reference-lld/*/ld64.lld`); for options
ld64.lld does not implement (`-static`, `-init`), ld64 source
(`apple-oss-distributions/ld64` main: Options.cpp, InputFiles.cpp,
OutputFile.cpp, ld.hpp).

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-MACHOKINDS-01 | Default fixup format thresholds disagree with both references: arm64 iOS 13.4–14.x, tvOS 14.x and watchOS 7.x device images get LC_DYLD_INFO_ONLY (ld64 `supportsChainedFixups`, back-deployed to iOS 13.4, and ld64.lld 23 write chained fixups), and iOS-simulator 15.x dylibs/bundles get chained fixups (both write classic opcodes) | wrong-output (low) | `crates/bald-macho-core/src/lib.rs` `chained_fixups_by_default` | `crates/bald/tests/audit34_machokinds.rs::chained_fixups_default_follows_backdeployed_device_minimums` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-02 | `-static` with a dylib/.tbd on the command line produces a dynamic executable (MH_DYLDLINK, LC_LOAD_DYLINKER, LC_MAIN, `_main` entry); ld64 ignores the dylib with a warning and keeps a static image entered at `start` | wrong-output | `crates/bald-macho-prepare/src/lib.rs` / `bald-macho-core` `OutputMode::resolve` (mode from `!dylibs.is_empty()`) | `crates/bald/tests/audit34_machokinds.rs::static_executable_ignores_dylib_inputs` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-03 | With __DATA_CONST off by default (macOS < 10.15, iOS/tvOS < 13, watchOS < 6, x86_64 `-no_pie`), `__got`/`__auth_got` still go to a `__DATA_CONST` segment; ld64 and ld64.lld keep them in `__DATA` | wrong-output (low) | `crates/bald-macho-section-renames/src/lib.rs` `const_data` | `crates/bald-macho-section-renames/tests/audit34_machokinds.rs::got_stays_in_data_when_data_const_is_off_by_default` | fixed (the `None if !data_const_default` arm now returns false, as an explicit `-no_data_const` already did) |
| A34-MACHOKINDS-04 | Chained fixups always use DYLD_CHAINED_PTR_64_OFFSET (arm64e: ARM64E_USERLAND24) whatever the deployment target; for macOS 11 `-fixup_chains` ld64 and ld64.lld write DYLD_CHAINED_PTR_64 | wrong-output (low) | `crates/bald-macho-chained/src/lib.rs` (fixed pointer format) | `crates/bald/tests/audit34_machokinds.rs::chained_pointer_format_follows_deployment_target` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-05 | `-init` is accepted for executables and bundles (LC_ROUTINES_64 written, never run for a main executable); ld64: "-init can only be used with -dynamiclib" | accepts-invalid (low) | `crates/bald-macho-link-image/src/image.rs` `init_address` / arg handling | `crates/bald/tests/audit34_machokinds.rs::init_routine_requires_a_dylib` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-06 | `-static` accepts `-rpath` (dropped), `-dyld_env` (writes LC_DYLD_ENVIRONMENT) and `-fixup_chains` (dropped); ld64 rejects each for a static executable | accepts-invalid (low) | `crates/bald-macho-driver-ld64/src/lib.rs` `apply` | `crates/bald/tests/audit34_machokinds.rs::static_executable_rejects_dyld_only_options` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-07 | A binary dylib whose LC_BUILD_VERSION minos is newer than the link's minimum gives no warning (ld64.lld: "has version 13.0.0, which is newer than target minimum of 12"; ld64 warns too); objects do warn | missing-diagnostic (low) | `crates/bald-macho-driver-load/src/lib.rs` (dylibs skip the check) | `crates/bald/tests/audit34_machokinds.rs::newer_dylib_deployment_target_warns` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-08 | A `-<platform>_version_min` link records the minimum as the SDK version; ld64 infers it from the `-syslibroot` path (`MacOSX14.2.sdk` -> sdk 14.2) | wrong-output (low) | `crates/bald-args-parse-macho/src/lib.rs` (`version_min_platform` arm) | `crates/bald/tests/audit34_machokinds.rs::version_min_link_infers_sdk_from_syslibroot` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-09 | `-static` executables carry LC_DYSYMTAB, LC_BUILD_VERSION, LC_FUNCTION_STARTS, LC_DATA_IN_CODE and an ad-hoc signature, all of which ld64 omits for a non-PIE static image | wrong-output (low) | `crates/bald-macho-commands/src/lib.rs` / signing default in `crates/bald-macho-driver/src/lib.rs` | `crates/bald/tests/audit34_machokinds.rs::static_executable_load_commands_follow_ld64` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-10 | `-sdk_version` is accepted for a zippered (macOS + Mac Catalyst) link and applied to macOS; ld64: "-sdk_version may not be used for zippered binaries" | accepts-invalid (low) | `crates/bald-args-parse-macho/src/lib.rs` (`-sdk_version` arm) | `crates/bald/tests/audit34_machokinds.rs::sdk_version_is_refused_for_zippered_output` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |
| A34-MACHOKINDS-11 | LC_SOURCE_VERSION is written unconditionally: `-no_source_version` is ignored and pre-2012 targets (macOS < 10.8) get it; ld64 omits it in both cases, ld64.lld never writes it | wrong-output (low) | `crates/bald-args-macho/src/obsolete.rs` / `crates/bald-macho-commands/src/lib.rs` | `crates/bald/tests/audit34_machokinds.rs::source_version_command_follows_ld64_rules` | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

11 distinct root causes; one fixed (03). The e2e tests were run against the
shared debug `bald` built from main; each fails for the stated reason.

## Notes

Method: differential links of small llvm-mc objects with ld64.lld 23 and
bald, comparing headers and load commands (normalised `llvm-objdump --macho
--private-headers`), chained-fixup headers, binds/rebases and section
placement, over output kinds (executable, `-dylib`, `-bundle` with
`-bundle_loader` incl. a fat loader, `-static`, `-preload`/`-kext`/`-dylinker`
which both ignore), every platform (macOS, iOS, tvOS, watchOS, visionOS,
DriverKit, Mac Catalyst, simulators, zippered) and deployment targets around
each threshold. ld64 behaviour was read from its source where ld64.lld does
not implement the option.

Matched the reference: MH_BUNDLE header/flags and no LC_ID_DYLIB, bundle
`-compatibility_version`/`-current_version` errors, `-bundle_loader`
outside `-bundle`, `-pagezero_size` (0, unaligned, > 4 GiB, dylib/bundle),
LC_VERSION_MIN_* vs LC_BUILD_VERSION by target, zippered LC_BUILD_VERSION
pairs and their error rules, object/dylib platform mismatch errors,
`-no_pie` (ignored on arm64; x86_64 non-PIE with no rebases, refused with
`-fixup_chains`), `-dyld_env` errors, duplicate `-rpath`, `-upward-l`
(ld64's LC_LOAD_UPWARD_DYLIB precedence over weak), `-lazy-l`,
`-mark_dead_strippable_dylib` (flag and implicit dropping of unused
dead-strippable dylibs), `-application_extension`, `-stack_size` checks,
dylib version parsing, numeric-option overflow (no panics).

Not counted (references disagree, or documented ld64-style choices):
macOS 12 / DriverKit / Mac Catalyst / iOS-simulator-15 executable chained
defaults (ld64 vs ld64.lld differ; bald follows one), DYLD_CHAINED_PTR_64 vs
64_OFFSET on macOS 12+ (ld64 64_OFFSET, ld64.lld 64), `-bundle_loader` given
a dylib (ld64 binds to the main executable ordinal like bald; ld64.lld to the
dylib), Mac Catalyst minOS bumping when zippering (ld64 only), ad-hoc signing
of Mac Catalyst (ld64 only), catalyst-only objects in a zippered link,
device objects in simulator links (ld64.lld lenient), `-static` itself and
`-init` (ld64.lld unimplemented; bald follows ld64 except as filed), no lazy
binding, load-command order, `ntools`, `-dylib -static` option precedence,
arm64_32/i386/armv7 (unsupported, refused like ld64.lld for i386).
