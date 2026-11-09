fn main() {
    let path = std::env::args().nth(1).unwrap();
    match bald_temporal_profile::read(&std::fs::read(path).unwrap()) {
        Ok(traces) => for trace in traces {
            println!("{}", trace.iter().map(|name| name.iter().map(|b| format!("{b:02x}")).collect::<String>()).collect::<Vec<_>>().join(","));
        },
        Err(error) => { eprintln!("{error:#}"); std::process::exit(1); }
    }
}
