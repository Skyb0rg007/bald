use std::io::{self, BufRead};
fn main() {
    for l in io::stdin().lock().lines() {
        let l = l.unwrap();
        let n = l.split('\t').next().unwrap();
        let d = bald_msvc_demangle::demangle(n.as_bytes())
            .map(|v| String::from_utf8(v).unwrap())
            .unwrap_or_else(|| n.to_string());
        println!("{n}\t{d}");
    }
}
