#[test]
fn embedded_library_loading_never_hands_off_the_host_process() {
    bald_dynamic_library::library::set_process_loader_host(|| panic!("host process handoff"));
    let _scope = bald_execution::Scope::enter(None).unwrap();
    #[cfg(not(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static")))]
    bald_dynamic_library::library::require_dynamic_runtime().unwrap();
    #[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
    assert!(bald_dynamic_library::library::require_dynamic_runtime().is_err());
}
