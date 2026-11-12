"""Read-only exact six-patch and genuine-reference proof for focused evidence."""
import difflib
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

BASE='e1da8ffbc22711df50b282ed4226bdfb35978d68'
SOURCE='82ee9482834e5d8c1e6340613adfdabb4dc8068e'
ROOT=Path('/workspace/bald')
MANIFEST=Path('/tmp/open31-focused-final-source-adapters.json')
APPROVED={
 'crates/bald-gc-unwind/tests/conditional.rs':('501824c851fb3a5a95bfb3085c1476d675435b5bef092cbe66eaf450f68d766e','5bde73ec38ecf5e53ae6f0da2127d98ed272d22dc485a597abe721bbe6dd66b0'),
 'crates/bald-layout-dyn-inputs/tests/weak_zero.rs':('9c1c71fae6eee7d4258f537b32287b5cb8dca9ca36ce317749ccb38eff70dffc','769d9a1671ebcf77ca0e44b99a4defc25c9ae9d43a4d3a392be5e6858987a391'),
 'crates/bald-macho-input/tests/relocation_bounds.rs':('ce37da6a6fd53edee0ebc68b76f979c9b4ff420bb92019abd43c7e07c7a4f09c','b2b3bc002d9b32e94fa22a631061408b4983fd4df6884b964cde0d5ba5e48fa4'),
 'crates/bald-macho/tests/linking_regressions.rs':('b87b20da2723969932d2836696b0cb58de5925e0b6743a06762e01f217c8817d','2b0077b027f3d030ed630aefeba0c32697ed63b99fedafa63193dfbfea4683d0'),
 'crates/bald-pe-write-exports/tests/lto_weak.rs':('751ddcd06280ebb3f05426b362e40b3e0770b254d3d48a2f2c979765c713be6d','2be838873280961f6b8a45b94d67e38d49bb4a93b2ef45ea9a397c6e51dc1b8f'),
 'crates/bald-pe-write-exports/tests/reference/mod.rs':('53e110830a571a5466fd60687113211cd7993430dea6525cae971413af508692','fd5d48c661eaa850c6c240dcf83b905ff19232c2452121e500fa9d5c3f4a5562'),
}
sha=lambda p:hashlib.file_digest(Path(p).open('rb'),'sha256').hexdigest()
read=lambda p:json.loads(Path(p).read_text())
ref=lambda p:dict(path=str(Path(p).resolve(strict=True)),sha256=sha(p),bytes=Path(p).stat().st_size)
def git(*argv):return subprocess.check_output(['git',*argv],cwd=ROOT).decode().strip()
def pe(path):
    b=Path(path).read_bytes();coff=struct.unpack_from('<I',b,60)[0]+4
    nsec=struct.unpack_from('<H',b,coff+2)[0];opt=coff+20
    magic=struct.unpack_from('<H',b,opt)[0];dd=opt+(112 if magic==0x20b else 96)
    er,esz=struct.unpack_from('<II',b,dd);sh=opt+struct.unpack_from('<H',b,coff+16)[0]
    def offset(rva):
        for i in range(nsec):
            size,va,rawsize,raw=struct.unpack_from('<IIII',b,sh+40*i+8)
            if va<=rva<va+max(size,rawsize):return raw+rva-va
        raise AssertionError(('Export RVA outside sections',rva))
    def u32(rva):return struct.unpack_from('<I',b,offset(rva))[0]
    def string(rva):
        at=offset(rva);return b[at:b.index(0,at)].decode()
    return dict(export_rva=er,dll_name_rva=u32(er+12),dll_name_delta=u32(er+12)-er,dll_name=string(u32(er+12)),names=[string(u32(u32(er+32)+4*i)) for i in range(u32(er+24))],directory_hex=b[offset(er):offset(er)+esz].hex())

def verify_maintenance(adapters,producer,canonical_paths):
    producer=Path(producer).resolve(strict=True)
    assert adapters==read(MANIFEST) and set(adapters)==set(APPROVED)
    for name,(before,after) in APPROVED.items():
        item=adapters[name]
        assert '/tests/' in name and '/src/' not in name and name not in canonical_paths
        assert (item['original_sha256'],item['adapted_sha256'])==(before,after)
        original=subprocess.check_output(['git','show',SOURCE+':'+name],cwd=ROOT)
        maintained=(ROOT/name).read_bytes()
        assert hashlib.sha256(original).hexdigest()==before and hashlib.sha256(maintained).hexdigest()==after
        assert (producer/name).read_bytes()==maintained
        diff=''.join(difflib.unified_diff(original.decode().splitlines(True),maintained.decode().splitlines(True),fromfile=name+' (qualified)',tofile=name+' (maintained)'))
        assert item['diff']==diff
        assertions=lambda body:[line.strip() for line in body.decode().splitlines() if re.match(r'\s*assert(?:_[a-z]+)?!',line)]
        assert assertions(original)==assertions(maintained),'Assertion lines changed'
    records=ROOT/'docs/audit34/open31-2026-11-12'
    baseline=read(records/'baseline-build-receipt.json');candidate=read(records/'candidate-build-receipt.json')
    assert baseline['baseline_source']==BASE and candidate['qualified_source_commit']==SOURCE
    macho_path=Path('/dev/shm/open31-macho-baseline-reference-complete-tbd/report.json');macho=read(macho_path)
    assert macho['status']=='completed-observations-only'
    for arm,item in macho['binaries'].items():
        assert sha(item['path'])==item['sha256'] and str(Path(item['path']).resolve(strict=True))==item['resolved']
    assert macho['binaries']['baseline']['sha256']==baseline['baseline_binary_sha256']
    assert macho['binaries']['candidate']['sha256']==candidate['candidate_binary_sha256']
    logs=[]
    for command in macho['commands']:
        for stream in ['stdout','stderr']:
            assert sha(command[stream])==command[stream+'_sha256'];logs.append(ref(command[stream]))
    assert 'LLD 23.' in Path(macho['commands'][0]['stdout']).read_text()
    for shape,library in [('private','root'),('public','libchild')]:
        for arm in ['baseline','candidate','reference']:
            item=macho['cases'][shape][arm]
            assert item['link']['returncode']==item['bind']['returncode']==0
            text=Path(item['bind']['stdout']).read_text()
            lines=[line.strip() for line in text.splitlines() if '_foo' in line]
            assert lines==item['binding_lines'] and len(lines)==1 and lines[0].split()[-2:]==[library,'_foo']
        directory=macho_path.parent/shape
        for path in [directory/'root.tbd',directory/'child.tbd']:
            text=path.read_text();assert text.count('--- !tapi-tbd')==text.count('\n...\n')
    for shape,expected in [('missing-id',1),('valid-id-control',0)]:
        case=macho['cases'][shape];assert sha(case['fixture'])==case['fixture_sha256']
        assert case['baseline']['returncode']==case['candidate']['returncode']==expected
    assert 'missing LC_ID_DYLIB' in Path(macho['cases']['missing-id']['baseline']['stderr']).read_text()
    # This is deliberately legacy nlist-parser evidence, not a claim that the
    # minimal sectionless dylib is accepted as a complete LLD linkable image.
    diagnosis_path=Path('/tmp/open31-macho-static-diagnosis.json');diagnosis=read(diagnosis_path)
    trees=diagnosis['identical_complete_dylib_parser_dependency_package_trees'];assert len(trees)==10
    for package,tree in trees.items():assert git('rev-parse',BASE+':'+package)==git('rev-parse',SOURCE+':'+package)==tree
    pe_path=Path('/dev/shm/open31-pe-baseline-reference-attempt3/evidence.json');pe_evidence=read(pe_path);pe_root=pe_path.parent
    pe_log_path=Path('/tmp/open31-pe-baseline-reference-attempt3.log');pe_commands=[]
    for line in pe_log_path.read_text().splitlines():
        try:item=json.loads(line)
        except json.JSONDecodeError:continue
        if 'command' in item:pe_commands.append(item)
    assert len(pe_commands)==9 and all(row['returncode']==0 for row in pe_commands)
    assert pe_commands[0]['stdout']==pe_evidence['version'] and 'LLD 23.' in pe_evidence['version']
    assert sha(pe_root/'lld-link')==sha(pe_root/'ld.lld')==macho['binaries']['reference']['sha256']
    actual_layout=pe(pe_root/'audit.dll');assert actual_layout==pe_evidence['layout'] and actual_layout['dll_name_delta']==40
    assert actual_layout['dll_name']=='audit.dll' and actual_layout['names']==['fx']
    exports={mode:pe(pe_root/(mode+'.dll'))['names'] for mode in ['native','lto']}
    assert exports==pe_evidence['exports']==dict(native=['api','impl','sval'],lto=['api','g','hook','impl','sval'])
    assert '/export:forward=other.function_5,@2,NONAME' in pe_commands[2]['command']
    assert '-flto' not in pe_commands[3]['command'] and '-flto' in pe_commands[5]['command']
    for index in [4,6]:assert '--export-all-symbols' in pe_commands[index]['command']
    assert '.weak.hook.default' in pe_commands[7]['stdout'] and '.weak.g.default' in pe_commands[7]['stdout']
    assert 'Name: alias_fn' in pe_commands[8]['stdout'] and 'Name: walias' in pe_commands[8]['stdout']
    previous=[Path('/tmp/open31-pe-baseline-reference.log'),Path('/tmp/open31-pe-baseline-reference-attempt2.log'),Path('/tmp/open31-macho-baseline-reference.log')]
    return dict(status='six exact test-only patches and genuine reference evidence verified',source_commit=SOURCE,baseline_source=BASE,
        validator=ref(Path(__file__).resolve()),adapter_manifest=ref(MANIFEST),approved_patches=adapters,
        macho_report=ref(macho_path),macho_raw_command_logs=logs,macho_static_diagnosis=ref(diagnosis_path),identical_parser_package_trees=trees,
        pe_evidence=ref(pe_path),pe_raw_command_log=ref(pe_log_path),pe_outputs=[ref(pe_root/name) for name in ['audit.dll','native.dll','lto.dll']],
        retained_prior_probe_logs=[ref(p) for p in previous],
        boundary='Six helper-test API/fixture/oracle repairs only; all original assertions retained, canonical173 suite bytes and qualified production blobs unchanged. Full actual1124 execution still required; reference probes do not count as target passes.')
