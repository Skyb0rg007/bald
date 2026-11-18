use bald_gcc_lto_discovery::{default_lto_wrapper, default_plugin};
use std::path::Path;

#[test]
fn compiler_reported_default_plugin_exists() {
    if let Some(plugin) = default_plugin() {
        assert!(Path::new(&plugin).is_file());
        assert!(default_lto_wrapper().is_some());
    }
}
