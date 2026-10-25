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
    fn read(&self) -> (Vec<(String, String)>, u64) {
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
        "a=b=c.o",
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
    assert_eq!(file.read().0, [("logical.o".into(), "chosen.o".into())]);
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
