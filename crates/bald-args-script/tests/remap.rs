use bald_args_script::read_remap_file;
use bald_args_values::parse_remap_rule;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);
struct File(PathBuf);
impl File {
    fn new(text: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "bald-remap-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, text).unwrap();
        Self(path)
    }
    fn read(&self) -> (Vec<(Vec<u8>, PathBuf)>, u64) {
        let mut files = Vec::new();
        let mut rules = Vec::new();
        let mut hash = 0;
        read_remap_file(
            &mut files,
            None,
            self.0.to_str().unwrap(),
            &mut rules,
            &mut hash,
        )
        .unwrap();
        assert_eq!(files.as_slice(), std::slice::from_ref(&self.0));
        (rules, hash)
    }
}
impl Drop for File {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).unwrap();
    }
}

#[test]
fn file_rules_preserve_the_same_identities_as_direct_rules() {
    for rule in [
        "logical.o=chosen#suffix.o",
        "logical#tag.o=chosen.o",
        "logical.o=#chosen.o",
        "logical.o=chosen.o#",
        "logical.o=chosen #.o",
        "logical#.o=chosen.o",
        "logical.o=",
    ] {
        assert_eq!(
            File::new(&format!("{rule}\n")).read().0,
            [parse_remap_rule(rule).unwrap()]
        );
    }
    for edge in ['\u{a0}', '\u{2003}', '\u{3000}', '\u{85}'] {
        for rule in [
            format!("{edge}logical.o=chosen.o"),
            format!("logical.o=chosen.o{edge}"),
        ] {
            assert_eq!(
                File::new(&format!("{rule}\n")).read().0,
                [parse_remap_rule(&rule).unwrap()]
            );
        }
    }
}

#[test]
fn ascii_padding_comments_crlf_and_empty_lines() {
    let file =
        File::new(" \t\x0b\x0c# ignored=ignored\r\n\n\t\x0b\x0c logical.o=chosen.o \t\x0b\x0c\r\n");
    assert_eq!(file.read().0, [(b"logical.o".to_vec(), "chosen.o".into())]);
}

#[test]
fn edits_to_hash_or_unicode_paths_invalidate_auxiliary_hash() {
    let file = File::new("logical.o=chosen#one.o\n");
    let (first, hash) = file.read();
    for text in ["logical.o=chosen#two.o\n", "logical.o=chosen.o\u{a0}\n"] {
        std::fs::write(&file.0, text).unwrap();
        let (next, next_hash) = file.read();
        assert_ne!(first, next);
        assert_ne!(hash, next_hash);
    }
}

#[test]
fn remap_delimiters_are_validated_for_direct_and_file_rules() {
    for rule in ["a=b=c", "a==b", "a=b=", "=a=b", "a", "=b"] {
        assert!(parse_remap_rule(rule).is_err(), "{rule}");
        let file = File::new(rule);
        assert!(
            read_remap_file(
                &mut Vec::new(),
                None,
                file.0.to_str().unwrap(),
                &mut Vec::new(),
                &mut 0
            )
            .is_err()
        );
    }
    assert_eq!(
        parse_remap_rule("a=").unwrap(),
        (b"a".to_vec(), PathBuf::new())
    );
}

#[test]
#[cfg(unix)]
fn raw_patterns_paths_and_comments_survive_remap_file_edits() {
    use std::os::unix::ffi::OsStrExt;
    let file = File::new("");
    let mut previous_hash = None;
    for byte in [0xff, 0xc3] {
        let text = [
            b" # ignored \xff\nlogical*=raw".as_slice(),
            &[byte],
            b".o\nunused",
            &[byte],
            b"=unused.o\n",
        ]
        .concat();
        std::fs::write(&file.0, text).unwrap();
        let (rules, hash) = file.read();
        assert_eq!(rules[0].0, b"logical*");
        assert_eq!(
            rules[0].1.as_os_str().as_bytes(),
            [b"raw".as_slice(), &[byte], b".o"].concat()
        );
        assert_eq!(rules[1].0, [b"unused".as_slice(), &[byte]].concat());
        assert_ne!(previous_hash, Some(hash));
        previous_hash = Some(hash);
    }
}
