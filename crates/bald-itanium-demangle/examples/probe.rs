use std::io::BufRead;
fn main() {
    let mut names: Vec<String> = std::env::args().skip(1).collect();
    if names.is_empty() {
        names = std::io::stdin()
            .lock()
            .lines()
            .map_while(Result::ok)
            .collect();
    }
    for name in names {
        println!(
            "{}\t{}\t{}",
            name,
            bald_itanium_demangle::demangle(name.as_bytes()).unwrap_or_default(),
            bald_itanium_demangle::demangle_llvm(name.as_bytes()).unwrap_or_default()
        );
    }
}
