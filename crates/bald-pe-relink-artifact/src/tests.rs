//! Exercise clone-style replay even on Linux, where retention normally keeps
//! the same inode. No PE compiler, runner, SDK or reflink filesystem is needed.
use super::{Proof, Update, capture, encode, proof_path};
use bald_args_diagnostics::Diagnostics;
use bald_args_pe::PeArgs;
use bald_env::CacheMode;
use bald_input_cache_format::{CacheHeader, CacheOutputIdentity};
use bald_input_cache_state::{CacheHandles, args_identity, note_input, open_for_output};
use bald_input_name::NoteTime;
use bald_input_storage::LinkStorage;
use bald_output_io::OutputTransaction;
use bald_output_retain::side::{output_proof, save_bytes};
use bald_pe_driver_types::LinkRequest;
use std::path::Path;

fn request<'a>(
    output: &'a Path,
    transaction: &'a OutputTransaction,
    options: &'a PeArgs,
    diagnostics: &'a Diagnostics,
) -> LinkRequest<'a, 'a> {
    LinkRequest {
        section_starts: &[],
        script_sections: None,
        script_targets: &[],
        script_arch: None,
        ignore_ir_undefined: false,
        stats: false,
        retry_archive_selection: false,
        ld_lld: false,
        worker_route: None,
        inputs: &[],
        lib_dirs: &[],
        output,
        output_name: output,
        output_transaction: transaction,
        entry: "entry",
        entry_explicit: true,
        shared: false,
        image_base: None,
        allow_multiple_definition: false,
        noinhibit_exec: false,
        gc_sections: false,
        icf: Default::default(),
        incremental: true,
        llvm_options: &[],
        options,
        map_file: None,
        diagnostics,
        strip_debug: false,
        strip_all: false,
        undefined: &[],
        require_defined: &[],
        version_script: None,
        wrap: &[],
        defsyms: &[],
        defsym_aliases: &[],
        gnu_build_id: None,
        discard_locals: false,
        retain_symbols: None,
        omagic: false,
    }
}

#[test]
fn pdb_replay_refreshes_a_new_inode_only_after_verifying_its_bytes() {
    for tamper in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("app.exe");
        let pdb = dir.path().join("app.pdb");
        let cache_path = dir.path().join("cache");
        std::fs::write(&output, b"sealed image generation").unwrap();
        std::fs::write(&pdb, b"sealed pdb generation").unwrap();
        let original = std::fs::metadata(&pdb).unwrap();
        let storage = LinkStorage::new();
        let (metadata, identity) = bald_input_cache_io::stat_path(&output).unwrap();
        let open = || {
            open_for_output(
                &storage,
                &CacheMode::Path(cache_path.clone()),
                &output,
                7,
                8,
                0,
                true,
            )
            .unwrap()
        };
        let initial = open();
        let arguments = args_identity(CacheHandles::new(Some(&initial)).recorder().read()).unwrap();
        let mut header = vec![0; CacheHeader::data_offset(0).unwrap()];
        CacheHeader {
            code_root: [0; 16],
            generation: [0x19; 16],
            entry_count: 0,
            args_hash: arguments.args_hash(),
            rename_args_hash: arguments.rename_args_hash(),
            output: CacheOutputIdentity::of(&metadata, identity),
            notes_offset: 0,
            notes_len: 0,
            build_id_offset: 0,
            build_id_len: 0,
            build_id_kind: 0,
            incremental: true,
            recent_relink: false,
            size_relocations: false,
        }
        .encode_into(storage.name_hash().keys(), &mut header);
        std::fs::write(&cache_path, header).unwrap();
        let session = open();
        let handles = CacheHandles::new(Some(&session));
        note_input(
            handles.recorder(),
            "input.o",
            b"input generation",
            NoteTime {
                mtime_ns: 10,
                stamp: 1,
            },
            false,
            None,
        );
        let cache = handles.recorder().read();
        let paths = vec![pdb.clone()];
        let proof_file = proof_path(cache).unwrap();
        let old_proof = output_proof(&paths).unwrap();
        save_bytes(&proof_file, &old_proof).unwrap();
        let captured = capture(&paths, &cache_path).unwrap();
        let payload = encode(&captured, arguments.args_hash()).unwrap();
        bald_relink_artifact::save_payload(
            &cache_path,
            &output,
            &payload,
            bald_relink_artifact::input_manifest(cache).unwrap(),
        )
        .unwrap();
        // Preserve the old inode so the filesystem cannot recycle its number.
        std::fs::rename(&pdb, dir.path().join("old.pdb")).unwrap();
        let transaction = OutputTransaction::default();
        let diagnostics = Diagnostics::default();
        let options = PeArgs {
            pdb: Some(pdb.clone()),
            ..Default::default()
        };
        let request = request(&output, &transaction, &options, &diagnostics);
        // Raw argv identities cannot authorize replay in a bound namespace.
        let unbound = encode(&captured, 7).unwrap();
        bald_relink_artifact::save_payload(
            &cache_path,
            &output,
            &unbound,
            bald_relink_artifact::input_manifest(cache).unwrap(),
        )
        .unwrap();
        assert!(Proof::read(cache, &request).is_none());
        bald_relink_artifact::save_payload(
            &cache_path,
            &output,
            &payload,
            bald_relink_artifact::input_manifest(cache).unwrap(),
        )
        .unwrap();
        let proof = Proof::read(cache, &request).expect("missing PDB has sealed replay bytes");
        // Model clonefile's result with an ordinary copy, regardless of host.
        std::io::copy(
            &mut proof.maps[0].1.source().unwrap(),
            &mut std::fs::File::create(&pdb).unwrap(),
        )
        .unwrap();
        std::fs::File::options()
            .write(true)
            .open(&pdb)
            .unwrap()
            .set_modified(original.modified().unwrap())
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_ne!(original.ino(), std::fs::metadata(&pdb).unwrap().ino());
        }
        assert_ne!(old_proof, output_proof(&paths).unwrap());
        if tamper {
            std::fs::write(&pdb, b"edited pdb generation").unwrap();
        }
        assert_eq!(proof.finish(cache, &request, Update::Null), !tamper);
        if tamper {
            assert_eq!(std::fs::read(&proof_file).unwrap(), old_proof);
            assert!(Proof::read(cache, &request).is_none());
        } else {
            assert_eq!(
                std::fs::read(&proof_file).unwrap(),
                output_proof(&paths).unwrap()
            );
            let next = Proof::read(cache, &request)
                .expect("refreshed identity must support the next null link");
            assert!(next.finish(cache, &request, Update::Null));
        }
    }
}

#[test]
fn a_deleted_implicit_manifest_requires_its_sealed_generation() {
    for sealed in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("app.exe");
        let manifest = directory.path().join("app.exe.manifest");
        let cache_path = directory.path().join("cache");
        std::fs::write(&output, b"image generation").unwrap();
        std::fs::write(&manifest, b"dependency generation").unwrap();
        let storage = LinkStorage::new();
        let (metadata, identity) = bald_input_cache_io::stat_path(&output).unwrap();
        let open = || {
            open_for_output(
                &storage,
                &CacheMode::Path(cache_path.clone()),
                &output,
                7,
                8,
                0,
                true,
            )
            .unwrap()
        };
        let initial = open();
        let arguments = args_identity(CacheHandles::new(Some(&initial)).recorder().read()).unwrap();
        let mut bytes = vec![0; CacheHeader::data_offset(0).unwrap()];
        CacheHeader {
            code_root: [0; 16],
            generation: [0x31; 16],
            entry_count: 0,
            args_hash: arguments.args_hash(),
            rename_args_hash: arguments.rename_args_hash(),
            output: CacheOutputIdentity::of(&metadata, identity),
            notes_offset: 0,
            notes_len: 0,
            build_id_offset: 0,
            build_id_len: 0,
            build_id_kind: 0,
            incremental: true,
            recent_relink: false,
            size_relocations: false,
        }
        .encode_into(storage.name_hash().keys(), &mut bytes);
        std::fs::write(&cache_path, bytes).unwrap();
        let session = open();
        let handles = CacheHandles::new(Some(&session));
        note_input(
            handles.recorder(),
            "input.obj",
            b"input generation",
            NoteTime {
                mtime_ns: 10,
                stamp: 1,
            },
            false,
            None,
        );
        let cache = handles.recorder().read();
        let paths = vec![manifest.clone()];
        save_bytes(&proof_path(cache).unwrap(), &output_proof(&paths).unwrap()).unwrap();
        if sealed {
            let payload = encode(
                &capture(&paths, &cache_path).unwrap(),
                arguments.args_hash(),
            )
            .unwrap();
            bald_relink_artifact::save_payload(
                &cache_path,
                &output,
                &payload,
                bald_relink_artifact::input_manifest(cache).unwrap(),
            )
            .unwrap();
        }
        std::fs::remove_file(&manifest).unwrap();
        let transaction = OutputTransaction::default();
        let diagnostics = Diagnostics::default();
        let options = PeArgs {
            lld_link: true,
            ..Default::default()
        };
        let request = request(&output, &transaction, &options, &diagnostics);
        assert_eq!(request.cache_side_outputs(), paths);
        let proof = Proof::read(cache, &request);
        assert_eq!(proof.is_some(), sealed);
        if let Some(proof) = proof {
            assert!(proof.rewrite_maps);
            proof.stage(&request).unwrap();
            transaction.publish().unwrap();
            assert_eq!(std::fs::read(&manifest).unwrap(), b"dependency generation");
            assert!(proof.finish(cache, &request, Update::Null));
        }
    }
}
