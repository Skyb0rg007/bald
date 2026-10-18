use bald_test_support_base::cross::Cross;

pub fn prepare_tls(t: &Cross, tls: &str, main: &str) {
    t.write("tls.c", tls);
    t.write("main.c", main);
    t.write("def.c", "__thread int ext = 1000;\n");
    t.cc(&["-O2", "-fPIE", "-c", "main.c", "def.c"]);
    t.cc(&["-fPIC", "-shared", "def.c", "-o", "libdef.so"]);
}

pub fn standard_dso(t: &Cross, library: &str, main: &str, expected: &str, extra: &[&str]) {
    t.write("lib.c", library);
    t.write("main.c", main);
    t.cc(&["-fPIC", "-shared", "-O2", "lib.c", "-o", "libl.so"]);
    for (exe, mode) in [
        ("nopie", "-no-pie"),
        ("pie", "-pie"),
        ("now", "-Wl,-z,now"),
        ("lazy", "-Wl,-z,lazy"),
        ("sysv", "-Wl,--hash-style=sysv"),
        ("both", "-Wl,--hash-style=both"),
    ] {
        let mut args = vec![mode];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["-O2", "main.c", "-L.", "-ll", "-o", exe]);
        t.cc(&args);
        t.expect(exe, expected);
    }
}

pub fn absolute_pic_refusal(t: &Cross, name: &str, object: &str, rtype: &str) {
    for kind in ["-pie", "-shared"] {
        let refused = t.bald(&[kind, "-e", "f", object, "-o", "out"]);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            !refused.status.success()
                && stderr.contains(&format!("{rtype} cannot refer to absolute symbol `abs1`")),
            "{name} {kind}: {stderr}"
        );
    }
    t.bald_ok(&["-e", "f", object, "-o", "fixed"]);
}

pub fn assemble(t: &Cross, source: &std::path::Path) -> std::path::PathBuf {
    let object = source.with_extension("o");
    t.tool(
        "as",
        &[source.to_str().unwrap(), "-o", object.to_str().unwrap()],
    );
    object
}

pub fn tls_model(t: &Cross, model: &str, kind: &str, flags: &[&str]) {
    let exe = format!("{model}-{kind}");
    let model_flag = format!("-ftls-model={model}");
    let mut args = vec!["-O2", model_flag.as_str(), "-o", exe.as_str(), "tls.c"];
    args.extend_from_slice(flags);
    t.cc(&args);
    t.expect(&exe, "tls 23 1\n");
}
