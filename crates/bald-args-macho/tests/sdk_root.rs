use bald_args_macho::MachoArgs;

fn legacy(root: &str) -> MachoArgs {
    let mut args =
        MachoArgs { platform_version: (1, 13 << 16, 13 << 16), legacy_platform_version: true, ..MachoArgs::default() };
    args.syslibroot.push(root.into());
    args
}

#[test]
fn only_recognized_versioned_sdk_basenames_supply_an_inferred_version() {
    for (root, sdk) in [
        ("/tmp/Random15", 13 << 16),
        ("/tmp/Random15.sdk", 13 << 16),
        ("/tmp/sdk-fixture.42a1", 13 << 16),
        ("/tmp/MacOSX.sdk", 13 << 16),
        ("/tmp/MacOSX15.0.sdk/Headers", 13 << 16),
        ("/tmp/MacOSX15.0.sdk", 15 << 16),
        ("/tmp/MacOSX15.2.1.sdk", (15 << 16) | (2 << 8) | 1),
        ("/tmp/MacOSX15.2.Internal.sdk", (15 << 16) | (2 << 8)),
        ("/tmp/iPhoneOS18.0.sdk", 18 << 16),
        ("/tmp/iPhoneSimulator18.1.sdk", (18 << 16) | (1 << 8)),
        ("/tmp/AppleTVOS18.sdk", 18 << 16),
        ("/tmp/WatchSimulator11.sdk", 11 << 16),
        ("/tmp/XROS2.sdk", 2 << 16),
        ("/tmp/MacOSX+15.sdk", 13 << 16),
        ("/tmp/MacOSX15.256.sdk", 13 << 16),
        ("/tmp/MacOSX15.1.2.3.sdk", 13 << 16),
        ("/tmp/MacOSX15.sdk.trailing", 13 << 16),
    ] {
        let mut args = legacy(root);
        args.finish_syslibroots();
        assert_eq!(args.platform_version, (1, 13 << 16, sdk), "{root}");
    }
}

#[test]
fn explicit_sdk_platform_and_catalyst_versions_keep_their_existing_precedence() {
    let mut sdk = legacy("/tmp/MacOSX15.sdk");
    sdk.sdk_version = Some(16 << 16);
    sdk.platform_version.2 = 16 << 16;
    sdk.finish_syslibroots();
    assert_eq!(sdk.platform_version.2, 16 << 16);

    let mut platform = legacy("/tmp/MacOSX15.sdk");
    platform.set_platform_version((1, 13 << 16, 17 << 16)).unwrap();
    platform.finish_syslibroots();
    assert_eq!(platform.platform_version.2, 17 << 16);

    let mut catalyst = legacy("/tmp/iPhoneOS18.sdk");
    catalyst.platform_version.0 = 6;
    catalyst.finish_syslibroots();
    assert_eq!(catalyst.platform_version.2, 13 << 16);
}
