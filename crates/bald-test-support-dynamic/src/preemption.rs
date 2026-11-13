//! A shared library's PC- and GOT-relative references to a symbol the loader
//! may bind elsewhere, checked the same way on each target whose scan names
//! its relocation types one by one.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// One reference form. `body` names its target `SYM`; `rtype` is the type
/// bald names when it refuses it.
pub struct Reference<'a> {
    pub name: &'a str,
    pub body: &'a str,
    pub rtype: &'a str,
}

/// A target's assembly dialect.
pub struct Target<'a> {
    /// Text at the top of every source (`.syntax unified`, `.abiversion 2`).
    pub header: &'a str,
    /// A function's return.
    pub ret: &'a str,
    /// A call to `fn`, which a shared library makes through a PLT entry.
    pub call: &'a str,
    /// Assemble the source at the path and return the object.
    pub assemble: &'a dyn Fn(&Path) -> PathBuf,
}

/// Each reference is refused in a shared library against a default-visible
/// definition (`dat`) and an import from another library (`ext`, still
/// preemptible under -Bsymbolic), as lld refuses it. It links against a
/// protected or hidden definition, with -Bsymbolic or a dynamic list that
/// leaves `dat` out, and in an executable, PIE or not, where an import gets
/// a copy; a call to a preemptible function goes through the PLT.
pub fn check_preemptible_references(dir: &Path, target: &Target<'_>, references: &[Reference<'_>]) {
    let header = target.header;
    let ret = target.ret;
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    };
    let lib = (target.assemble)(&write(
        "lib.s",
        &format!("{header}\n.data\n.globl ext\n.type ext, %object\n.size ext, 4\next:\n.long 0\n"),
    ));
    let libext = dir.join("libext.so");
    let linked = bald(&["-shared"], &[&lib], &libext);
    assert!(linked.status.success(), "{}", stderr(&linked));
    let list = write("dynamic-list", "{ other; };\n");
    let list = format!("--dynamic-list={}", list.display());
    let object = |name: &str, body: &str| {
        (target.assemble)(&write(
            &format!("{name}.s"),
            &format!(
                "{header}\n.text\n.globl f\n.type f, %function\nf:\n{body}\n{ret}\n\
                 .data\n.p2align 2\n.globl dat\n.globl pdat\n.globl hdat\n\
                 .protected pdat\n.hidden hdat\n.type dat, %object\n.type pdat, %object\n\
                 .type hdat, %object\n.size dat, 4\n.size pdat, 4\n.size hdat, 4\n\
                 dat:\npdat:\nhdat:\n.long 0\n\
                 .protected cdat\n.comm cdat,4,4\n\
                 .section .text.fn, \"ax\"\n.globl fn\n.type fn, %function\nfn:\n{ret}\n"
            ),
        ))
    };
    let out = dir.join("out");
    for reference in references {
        for sym in ["dat", "ext", "pdat", "hdat", "cdat"] {
            let name = format!("{}-{sym}", reference.name);
            let obj = object(&name, &reference.body.replace("SYM", sym));
            let link = |args: &[&str]| bald(&[&["-e", "f"], args].concat(), &[&obj, &libext], &out);
            let refused: &[&[&str]] = match sym {
                "dat" => &[&["-shared"]],
                "ext" => &[&["-shared"], &["-shared", "-Bsymbolic"]],
                _ => &[],
            };
            for args in refused {
                if reference.rtype == "R_PPC64_TOC16_HA" {
                    let gnu = bald_as("gnu", &[&["-e", "f"][..], *args].concat(), &[&obj, &libext], &out);
                    // GNU permits a TOC-relative reference to this object's
                    // definition, but an imported definition is unresolvable
                    // even with -Bsymbolic. LLD rejects both preemptible forms.
                    if sym == "dat" {
                        assert!(gnu.status.success(), "GNU {name} {args:?}: {}", stderr(&gnu));
                    } else {
                        let diagnostic = format!("{} against `{sym}`", reference.rtype);
                        assert!(
                            !gnu.status.success()
                                && stderr(&gnu).contains(&diagnostic)
                                && stderr(&gnu).contains("cannot be resolved at link time"),
                            "GNU {name} {args:?}: {}",
                            stderr(&gnu)
                        );
                    }
                }
                let output = link(args);
                let expected = format!("{} against `{sym}` cannot bind to a preemptible symbol", reference.rtype);
                assert!(
                    !output.status.success() && stderr(&output).contains(&expected),
                    "{name} {args:?}: {}",
                    stderr(&output)
                );
            }
            let accepted: &[&[&str]] = match sym {
                "dat" => &[&["-shared", "-Bsymbolic"], &["-shared", &list], &["-pie"], &[]],
                "ext" => &[&["-pie"], &[]],
                _ => &[&["-shared"]],
            };
            for args in accepted {
                let output = link(args);
                assert!(output.status.success(), "{name} {args:?}: {}", stderr(&output));
            }
        }
    }
    let call = object("call", target.call);
    let linked = bald(&["-shared", "-e", "f"], &[&call], &out);
    assert!(linked.status.success(), "{}", stderr(&linked));
}

fn bald(args: &[&str], inputs: &[&Path], output: &Path) -> Output {
    bald_as("lld", args, inputs, output)
}

fn bald_as(personality: &str, args: &[&str], inputs: &[&Path], output: &Path) -> Output {
    Command::new(bald_test_support_base::bald_executable())
        .env("BALD_PERSONALITY", personality)
        .args(args)
        .args(inputs)
        .arg("-o")
        .arg(output)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}
