# Audit 34 — MACHODYLIB (Mach-O dylib / text-stub loading vs ld64.lld 23)

| ID | Title | Severity | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-MACHODYLIB-01 | TAPI v1–v3 stub with `archs: [ arm64 ]` and `platform: ios`/`tvos`/`watchos` (a device library) is accepted in an arm64 simulator link; ld64.lld rejects it | wrong-output (accepts incompatible library) | `crates/bald-macho-tbd-syntax/src/lib.rs` `matches_platform` | `crates/bald-macho-dylib/tests/audit34_machodylib.rs::legacy_device_platform_stub_is_rejected_for_arm64_simulator` | failing |
| A34-MACHODYLIB-02 | Inlined documents of a *re-exported* stub are not processed: a public inlined library is not linked implicitly (no LC_LOAD_DYLIB, bound to the umbrella), and an unreachable inlined library's symbols are exported through the umbrella (link succeeds, launch fails) | wrong-output (medium) | `crates/bald-macho-driver-dylibs/src/lib.rs` `parse_inner` (nested `inlined` ignored) | `crates/bald/tests/audit34_machodylib.rs::reexported_stub_public_inlined_library_is_linked_implicitly`, `::reexported_stub_unreachable_inlined_library_exports_nothing` | failing |
| A34-MACHODYLIB-03 | A re-exported install name resolves to the stub's inlined document before the `-L`/`-F` basename search; ld64.lld searches the paths first | wrong-output (low) | `crates/bald-macho-dylib/src/reexports.rs` `resolve` / `crates/bald-macho-driver-dylibs/src/lib.rs` `parse_inner` | `crates/bald/tests/audit34_machodylib.rs::reexport_basename_in_search_path_wins_over_inlined_document` | failing |
| A34-MACHODYLIB-04 | An explicitly linked, unused dylib with a symbol-level `$ld$previous$` directive loses its LC_LOAD_DYLIB without `-dead_strip_dylibs` | wrong-output (low) | `crates/bald-macho-driver/src/lib.rs` (`redirected_inputs` marked `autolinked`) | `crates/bald/tests/audit34_machodylib.rs::symbol_level_previous_directive_keeps_unused_explicit_library` | failing |
| A34-MACHODYLIB-05 | A public re-exported library renamed by `$ld$install_name$`/`$ld$previous$` is folded into its umbrella (implicit-link test runs on the rewritten name): no load command, import bound to the umbrella | wrong-output (low/medium) | `crates/bald-macho-driver-dylibs/src/lib.rs` `parse_inner` (`public(&nested.install_name)` after `directives::apply`) | `crates/bald/tests/audit34_machodylib.rs::install_name_directive_keeps_public_reexport_implicitly_linked` | failing |
| A34-MACHODYLIB-06 | An umbrella's `$ld$hide$` does not hide the same name exported by a library it re-exports | wrong-output (low) | `crates/bald-macho-dylib-directives/src/lib.rs` + `crates/bald-macho-driver-dylibs/src/lib.rs` `parse_inner` | `crates/bald/tests/audit34_machodylib.rs::umbrella_hide_directive_hides_reexported_symbol` | failing |
| A34-MACHODYLIB-07 | `-flat_namespace`: a binary dylib's LC_LOAD_DYLIB dependency that cannot be found is silently skipped; ld64.lld errors "unable to locate library ... for -flat_namespace" (F811 claims the error) | wrong-output (accepts) (low) | `crates/bald-macho-driver-dylibs/src/lib.rs` `parse_inner` (`if !froms[from].2 { continue; }`) | `crates/bald/tests/audit34_machodylib.rs::flat_namespace_missing_binary_dependency_is_an_error` | failing |
| A34-MACHODYLIB-08 | An import exported both through an earlier library's re-export and directly by a later library binds to the later one; ld64 and ld64.lld take the first library in load order | wrong-output (medium) | `crates/bald-macho-dylib-plan/src/lib.rs` `plan` (own-exports pass before re-exports pass) | `crates/bald-macho-dylib-plan/tests/audit34_machodylib.rs::earlier_library_reexport_wins_over_later_direct_export` | failing |
| A34-MACHODYLIB-09 | `-application_extension` gives no warning for an unsafe library that a safe one re-exports (ld64.lld checks every loaded dylib) | missing-diagnostic (low) | `crates/bald-macho-driver-dylibs/src/lib.rs` `parse_inner` (folded re-export's `app_extension_unsafe` dropped); `crates/bald-macho-driver-ld64/src/lib.rs` `warn_dylibs` | `crates/bald/tests/audit34_machodylib.rs::application_extension_warns_about_unsafe_reexported_library` | failing |
| A34-MACHODYLIB-10 | A binary dylib with MH_NO_REEXPORTED_DYLIBS still has its LC_REEXPORT_DYLIB commands followed, binding symbols dyld will not find through it | wrong-output (low, contradictory input) | `crates/bald-macho-dylib/src/lib.rs` `parse_dylib_bytes_impl` | `crates/bald-macho-dylib/tests/audit34_machodylib.rs::no_reexported_dylibs_flag_suppresses_reexports` | fixed |
| A34-MACHODYLIB-11 | A binary dylib without LC_ID_DYLIB is accepted and its command-line path becomes the client's LC_LOAD_DYLIB name; ld64.lld rejects it | wrong-output (low, malformed input) | `crates/bald-macho-dylib/src/lib.rs` `parse_dylib_bytes_impl` (`install_name` defaults to `name`) | `crates/bald-macho-dylib/tests/audit34_machodylib.rs::binary_dylib_without_id_command_is_rejected` | failing |
| A34-MACHODYLIB-12 | `-framework Foo` also probes `Foo.framework/Versions/Current/Foo[.tbd]`, so an earlier `-F` directory whose framework lacks the top-level entry shadows a complete framework in a later one; ld64.lld looks only at the top level | wrong-output (low) | `crates/bald-macho-driver-paths/src/lib.rs` `find_framework` | `crates/bald/tests/audit34_machodylib.rs::framework_search_ignores_versions_current_without_top_level_entry` | failing |
| A34-MACHODYLIB-13 | A public library implicitly linked through an earlier dylib's re-export ranks after every input in symbol resolution, so a later explicit dylib exporting the same name wins (ld64.lld/ld64 resolve through the earlier re-exporter) | wrong-output (medium) | `crates/bald-macho-driver-dylibs/src/lib.rs` `parse_inner` (implicit libraries appended after the inputs) + `crates/bald-macho-dylib-plan/src/lib.rs` `plan` (index order is precedence) | `crates/bald/tests/audit34_machodylib.rs::implicit_reexport_resolves_before_later_explicit_library` | failing |

13 distinct root causes (A34-MACHODYLIB-02 has two tests for one cause). One is fixed (10).

## Notes

Compared with ld64.lld 23 through randomized worlds of 1–4 libraries (TBD
v1–v5 and binary dylibs built by ld64.lld or by bald, public / private /
`@rpath` / framework install names, re-export DAGs, inlined documents,
`$ld$hide$`/`$ld$install_name$`/`$ld$previous$` directives, weak, TLV and
ObjC exports, allowable clients) linked into executables and dylibs under
`-l`/`-weak-l`/`-needed-l`/`-reexport-l`/`-hidden-l`, frameworks, direct
paths, `-dead_strip_dylibs`, `-flat_namespace`, `-no_implicit_dylibs`,
`-undefined dynamic_lookup`, classic and chained fixups, arm64 and x86_64,
comparing load commands, binds and export tries; plus 1,500 YAML syntax
variants (flow/block lists, quoting, comments, CRLF, key order), 800
structured TBD v5 mutations, ~16,000 byte-mutated stubs and binary dylibs
(no crashes), `-L`/`-F`/`-syslibroot`/`-Z`/`-search_dylibs_first` order,
framework suffixes, fat slices, 240–300 dylib ordinal encodings, client-name
derivation, catalyst/simulator platform rules and `$ld$` directives on
explicit libraries. These matched.

Not counted (deliberate or reference defects): implicit re-exports' load
commands appended after explicit dylibs; no implicit dylibs under
`-flat_namespace`; implicit dylibs inherit their re-exporter's weak load;
binding of a library that is both re-exported and linked directly; LLD
dropping dead-strippable or `-dead_strip_dylibs` re-exports; LLD exporting
`undefineds:` and other-platform symbols of a stub; LLD skipping the
allowable-client check once a dylib was loaded as a re-export; `$ld$add$`;
lenient acceptance of malformed stubs LLD rejects (CRLF v1, inconsistent
indentation, versions such as `1.`); missing "re-exported so cannot be
weak-linked" warning; diamond re-exports whose ordinal differs only by
traversal order.
