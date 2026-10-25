// Frozen pre-optimization renderer.
pub fn command_line<S: AsRef<str>>(args: &[S]) -> String {
    let mut out = String::new();
    for arg in args {
        let arg = arg.as_ref();
        if !out.is_empty() {
            out.push(' ');
        }
        let quoted = arg.contains([' ', '"']);
        if quoted {
            out.push('"');
        }
        out.push_str(&arg.replace('"', "\"\""));
        if quoted {
            out.push('"');
        }
    }
    out
}
