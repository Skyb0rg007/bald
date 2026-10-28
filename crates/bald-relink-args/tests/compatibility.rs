use bald_relink_args::{ArgumentHashes, argument_hashes, hash_byte, hash_bytes};

#[test]
fn byte_chunks_match_the_public_fold_at_every_boundary() {
    let bytes: Vec<_> = (0..48u8)
        .map(|byte| byte.wrapping_mul(73).wrapping_add(19))
        .collect();
    for seed in [0, 1, u64::MAX, 0xcbf2_9ce4_8422_2325] {
        for offset in 0..8 {
            for length in 0..=33 {
                let bytes = &bytes[offset..offset + length];
                let mut expected = seed;
                for &byte in bytes {
                    hash_byte(&mut expected, byte);
                }
                let mut actual = seed;
                hash_bytes(&mut actual, bytes);
                assert_eq!(actual, expected, "offset {offset}, length {length}");
            }
        }
    }
}

#[test]
fn preoptimization_snapshots_preserve_all_four_identities() {
    // Captured from the unchanged old implementation with exe=[11,22,33],
    // aux=77. Only its cwd/umask suffix is removed and reapplied below.
    // Owned tokens preserve distinct pointers for the equal-spelling ignored
    // option and literal operand. Cases include early/late name divergence,
    // normalized directories, unchanged rcgu names, Unicode and empty values.
    type Case<'a> = (&'a [&'a str], &'a [usize], &'a [usize], [u64; 4]);
    let cases: &[Case<'_>] = &[
        (
            &["-o", "out", "a.o", "b.o", "-shared"],
            &[2, 3],
            &[],
            [
                3227562495526616743,
                16868282803656187556,
                3227562495526616743,
                3227562495526616743,
            ],
        ),
        (
            &[
                "-o",
                "out",
                "a.o",
                "-shared",
                "/tmp/rustcAbC123/unit.hash.rcgu.o",
                "b.o",
                "-L/usr/lib",
            ],
            &[2, 4, 5],
            &[],
            [
                6809057513196338298,
                4638465418411800019,
                7962576928254237178,
                13413456572119079935,
            ],
        ),
        (
            &["a.o", "/tmp/rustcAbC123/member.o", "-o", "out", "b.o"],
            &[0, 1, 4],
            &[],
            [
                4581598542426998967,
                11616201385776889605,
                13715275842682042071,
                13715275842682042071,
            ],
        ),
        (
            &["a.o", "/tmp/plain.rcgu.o", "b.o"],
            &[0, 1, 2],
            &[],
            [
                12965505548167760036,
                4472844779971535811,
                12965505548167760036,
                16460872705767182315,
            ],
        ),
        (
            &["-o", "--stats", "--stats", "a.o"],
            &[3],
            &[2],
            [
                13606044922729161305,
                17198882497940799718,
                13606044922729161305,
                13606044922729161305,
            ],
        ),
        (
            &["--", "--stats", "a.o"],
            &[1, 2],
            &[],
            [
                15715565393493435991,
                4979253166609538340,
                15715565393493435991,
                15715565393493435991,
            ],
        ),
        (
            &["日本語.o", "é.rcgu.o", "-o", "out"],
            &[0, 1],
            &[],
            [
                3054867788248405227,
                9143354294377426042,
                3054867788248405227,
                6794002900496797417,
            ],
        ),
        (
            &["-shared", "-o", "out"],
            &[],
            &[],
            [
                6781223449875463504,
                6781223449875463504,
                6781223449875463504,
                6781223449875463504,
            ],
        ),
        (
            &["-rpath", "", "a.o"],
            &[2],
            &[],
            [
                10349055990399262968,
                2220246298775495683,
                10349055990399262968,
                10349055990399262968,
            ],
        ),
    ];
    for (text, direct, ignored, prefix) in cases {
        let owned: Vec<_> = text.iter().map(|text| text.to_string()).collect();
        let argv: Vec<_> = owned.iter().map(String::as_str).collect();
        let actual = argument_hashes(
            &argv,
            direct.iter().map(|&i| argv[i]),
            ignored.iter().map(|&i| argv[i]),
            Some([11, 22, 33]),
            77,
            true,
        );
        let mut expected = *prefix;
        if let Ok(directory) = std::env::current_dir() {
            for &byte in directory.as_os_str().as_encoded_bytes() {
                for key in &mut expected {
                    hash_byte(key, byte);
                }
            }
        }
        #[cfg(unix)]
        for byte in bald_output_stage::umask().to_le_bytes() {
            for key in &mut expected {
                hash_byte(key, byte);
            }
        }
        assert_eq!(
            actual,
            ArgumentHashes {
                strict: expected[0],
                rename: expected[1],
                stable: expected[2],
                churn: expected[3]
            },
            "{text:?}"
        );
    }
}
