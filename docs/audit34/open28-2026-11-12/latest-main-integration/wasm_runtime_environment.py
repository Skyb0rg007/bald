"""Pure metadata/environment pinning for the LLVM19 WASM-only supplementary controls."""
import ast,hashlib,os
from pathlib import Path
sha=lambda path:hashlib.file_digest(Path(path).open('rb'),'sha256').hexdigest()
KEYS=['LLVM_CONFIG','CXX','PATH','LD_LIBRARY_PATH','BALD_CACHE','RAYON_NUM_THREADS','LANG','LC_ALL','TZ','VALGRIND_LIB']
def compiler_runtime(compiler):
    launcher=Path(compiler).resolve(strict=True);actual=launcher
    if launcher.read_bytes().startswith(b'#!'):
        calls=[node for node in ast.walk(ast.parse(launcher.read_text())) if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='execv']
        assert len(calls)==1 and isinstance(calls[0].args[0],ast.Constant)
        actual=Path(calls[0].args[0].value).resolve(strict=True)
    expected=Path('/workspace/.bald-tools/llvm/usr/lib/llvm-19/bin/clang').resolve(strict=True)
    assert actual==expected, 'WASM fixture producer must genuinely forward to the pinnedLLVM19 compiler'
    bindir=actual.parent;libdir=bindir.parent/'lib';config=bindir/'llvm-config';cxx=bindir/'clang++';lto=(libdir/'libLTO.so').resolve(strict=True);llvm=(libdir/'libLLVM.so.19.1').resolve(strict=True)
    assert lto.name=='libLTO.so.19.1' and llvm.name=='libLLVM.so.19.1'
    paths=[launcher,actual,config,cxx,lto,llvm]
    return dict(llvm_major=19,recorded_compiler_launcher=str(launcher),resolved_compiler=str(actual),bin_directory=str(bindir),libLTO=str(lto),libLTO_sha256=sha(lto),libLLVM=str(llvm),libLLVM_sha256=sha(llvm),file_sha256={str(path):sha(path) for path in paths},environment_pins=dict(LLVM_CONFIG=str(config),CXX=str(cxx)),PATH_prefixes=[str(bindir)],LD_LIBRARY_PATH_prefixes=[str(libdir),str(llvm.parent)],selection_basis='Recordedcompiler is the actualLLVM19binary or exact guardedlauncher forwarding to it. LLVM19clang first onPATH selects its first compatiblelibLTO; explicitLLVM_CONFIG/CXX19 select matching helperSDK. These are declared/guarded discovery inputs, not a claim that processmaps were sampled.')
def pinned_environment(inherited,runtime):
    assert runtime==compiler_runtime(runtime['recorded_compiler_launcher'])
    env=dict(inherited,**runtime['environment_pins'])
    env['PATH']=os.pathsep.join([*runtime['PATH_prefixes'],inherited.get('PATH',os.defpath)])
    env['LD_LIBRARY_PATH']=os.pathsep.join([*runtime['LD_LIBRARY_PATH_prefixes'],*([inherited['LD_LIBRARY_PATH']] if inherited.get('LD_LIBRARY_PATH') else [])])
    return env
def environment_record(env,instrumented):
    actual={key:env.get(key) for key in KEYS};effective=dict(actual)
    if instrumented:
        effective['LD_LIBRARY_PATH']=(env.get('LD_LIBRARY_PATH','')+':' if env.get('LD_LIBRARY_PATH') else '')+'/usr/lib/debug'
        effective.update(GLIBCPP_FORCE_NEW='1',GLIBCXX_FORCE_NEW='1')
    return dict(command_environment=actual,effective_linker_environment=effective,effective_environment_basis='Commandenvironment is the actual dictionary passed to subprocess. Instrumented effectivevalues additionally apply the exact frozenValgrindwrapper assignments; no processmap sampling claim.',instrumented=instrumented)
def guard_environment(env,runtime):
    assert runtime==compiler_runtime(runtime['recorded_compiler_launcher'])
    assert all(env.get(key)==value for key,value in runtime['environment_pins'].items())
    assert env['PATH'].split(os.pathsep)[:len(runtime['PATH_prefixes'])]==runtime['PATH_prefixes']
    assert env['LD_LIBRARY_PATH'].split(os.pathsep)[:len(runtime['LD_LIBRARY_PATH_prefixes'])]==runtime['LD_LIBRARY_PATH_prefixes']
