//! Resolution fixtures shared by the integration tests.
use bald_lto_resolution::ResolutionOptions;

/// GNU-mode options with every export and diagnostic policy off.
pub fn options() -> ResolutionOptions<'static> {
    ResolutionOptions {
        exports_all: false,
        preserve_all: false,
        allow_multiple_definitions: false,
        duplicate_warnings: None,
        lld: false,
        comdats: None,
        demangle: false,
        version_script: None,
        dynamic_list: None,
    }
}
