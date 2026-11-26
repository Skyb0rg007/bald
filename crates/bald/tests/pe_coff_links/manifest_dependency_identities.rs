//! Embedded manifest dependencies from `/manifestdependency` options and
//! `.drectve` directives, deduplicated as lld-link does, through retained
//! input edits, archives and `/manifest:no`.

use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::LINKERS;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use std::path::PathBuf;

fn find(data: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    data[from..].windows(needle.len()).position(|window| window == needle).map(|at| at + from)
}

/// The attributes, sorted, of each dependent assembly identity in the
/// embedded manifest.
fn manifest(image: &Image) -> Vec<Vec<(String, String)>> {
    let start = find(&image.data, b"<?xml", 0).expect("no manifest");
    let end = find(&image.data, b"</assembly>", start).unwrap();
    let xml = String::from_utf8(image.data[start..end].to_vec()).unwrap();
    let mut identities = Vec::new();
    for dependent in xml.split("<dependentAssembly>").skip(1) {
        let dependent = dependent.split("</dependentAssembly>").next().unwrap();
        for element in dependent.split("<assemblyIdentity").skip(1) {
            let mut rest = element.split("/>").next().unwrap().trim();
            let mut attributes = Vec::new();
            while let Some((name, value)) = rest.split_once('=') {
                let value = value.trim_start();
                let quote = value.chars().next().unwrap();
                let (value, tail) = value[1..].split_once(quote).unwrap();
                attributes.push((name.trim().to_owned(), value.to_owned()));
                rest = tail.trim_start();
            }
            attributes.sort();
            identities.push(attributes);
        }
    }
    identities
}

#[test]
fn manifest_dependencies_follow_identity_channels_and_retained_edits() {
    if !available(&[]) {
        return;
    }
    let mut f = Fixture::new();
    let entry = f.entry(Arch::X64, "");
    let identities = [
        "type='win32' name='Example' version='1.0.0.0' processorArchitecture='*'",
        "type=\"win32\" name=\"Example\" version=\"1.0.0.0\" processorArchitecture=\"*\"",
        "type='win32'  name='Example' version='1.0.0.0' processorArchitecture='*'",
        "type='win32' name='Example' version='2.0.0.0' processorArchitecture='*'",
        "type='win32' name='Exämple' version='1.0.0.0' processorArchitecture='amd64'",
    ];
    let generations: [Vec<&str>; 6] = [
        vec![identities[0]; 3],
        identities[..3].to_vec(),
        identities.to_vec(),
        identities[3..].to_vec(),
        vec![],
        identities[..1].to_vec(),
    ];
    let (mut object, mut twin) = (PathBuf::new(), PathBuf::new());
    for (generation, dependencies) in generations.iter().enumerate() {
        let directives: Vec<String> = dependencies
            .iter()
            .map(|dependency| format!("/manifestdependency:\"{}\"", dependency.replace('"', "\\\"")))
            .collect();
        let directives = directives.join(" ");
        // Bytes keep assembler quoting from changing the dependency value;
        // the object paths stay fixed so retained links replace inputs.
        let source = if directives.is_empty() {
            ".text\n".to_owned()
        } else {
            let bytes: Vec<String> = directives.bytes().map(|byte| byte.to_string()).collect();
            format!(".section .drectve,\"yn\"\n.byte {}\n", bytes.join(","))
        };
        object = f.cc("dependencies", &source, Arch::X64);
        twin = f.cc("dependencies-twin", &source, Arch::X64);
        let options: Vec<String> =
            dependencies.iter().take(2).map(|dependency| format!("/manifestdependency:{dependency}")).collect();
        let mut flags = vec!["/manifest:embed"];
        flags.extend(options.iter().map(String::as_str));
        let inputs = [&entry, &object, &twin];
        let expected = manifest(&f.link(Linker::Lld, "manifest-ref", &inputs, &flags).0);
        f.cache = Some(f.path("cache"));
        let warm = manifest(
            &f.link(Linker::Bald, "manifest-warm", &inputs, &[&["/incremental", "--stats"][..], &flags].concat()).0,
        );
        assert_eq!(warm, expected, "generation {generation}");
        f.cache = None;
        assert_eq!(warm, manifest(&f.link(Linker::Bald, "manifest-fresh", &inputs, &flags).0));
    }

    let archive = f.path("manifest-dependencies.lib");
    f.tool("llvm-ar", &[&"rcs".into(), &archive, &object, &twin]);
    for whole in [false, true] {
        let whole_flag = format!("/wholearchive:{}", archive.display());
        let mut flags = vec!["/manifest:embed"];
        if whole {
            flags.push(&whole_flag);
        }
        let expected = manifest(&f.link(Linker::Lld, "manifest-archive-reference", &[&entry, &archive], &flags).0);
        let actual = manifest(&f.link(Linker::Bald, "manifest-archive-candidate", &[&entry, &archive], &flags).0);
        assert_eq!(actual, expected, "whole {whole}");
        assert_eq!(actual.len(), usize::from(whole));
    }
    for linker in LINKERS {
        let (image, _) = f.link(linker, "manifest-disabled", &[&entry, &object, &twin], &["/manifest:no"]);
        assert!(find(&image.data, b"<?xml", 0).is_none(), "{linker:?}");
    }
}
