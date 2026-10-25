mod reference;
use bald_pdb_linker::command_line;

fn check(args: &[&str]) {
    assert_eq!(
        command_line(args),
        reference::command_line(args),
        "{args:?}"
    );
}

#[test]
fn rendering_preserves_empty_arguments_and_escaping() {
    for args in [
        vec![],
        vec![""],
        vec!["", "", "a"],
        vec!["a", "", "b", ""],
        vec!["\"", " ", "\"\"", "a\"b\"c"],
        vec!["a\tb", "\n", "\r", "\0", "\\\"", "目录/对象.obj"],
    ] {
        check(&args);
    }
    assert_eq!(command_line(&["", "", "a", "", "b", ""]), "a  b ");
    let alphabet = ['a', ' ', '"', '\\', '\t', '目'];
    for len in 0..=6 {
        for mut code in 0..alphabet.len().pow(len) {
            let mut word = String::new();
            for _ in 0..len {
                word.push(alphabet[code % alphabet.len()]);
                code /= alphabet.len();
            }
            check(&[&word]);
            check(&["", &word, "", &word, "end", ""]);
        }
    }
}

#[test]
fn rendering_preserves_every_unicode_scalar() {
    for value in 0..=0x10ffff {
        if let Some(ch) = char::from_u32(value) {
            let word = format!("prefix{ch}\"后缀");
            check(&["", &word, "next"]);
        }
    }
}
