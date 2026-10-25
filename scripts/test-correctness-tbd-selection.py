#!/usr/bin/env python3
"""F7 R14/R16/R18: target policy, document ownership and root reachability."""
import json
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho

Audit.binary=Path(sys.argv.pop(1)).resolve()


def library(name,target,symbol=None):
    value={'target_info':[{'target':target}], 'install_names':[{'name':name}]}
    if symbol:
        value['exported_symbols']=[{'data':{'global':[symbol]}}]
    return value


def document(main,children=()):
    return {'tapi_tbd_version':5,'main_library':main,'libraries':list(children)}


def selectors(arch):
    target=arch+'-macos'
    foreign=('x86_64' if arch=='arm64' else 'arm64')+'-macos'
    return [('absent',None,True),('null',None,True),('integer',17,True),
        ('boolean',False,True),('object',{},True),('scalar',target,True),
        ('empty',[],False),('integer-array',[17],True),('null-array',[None],True),
        ('object-array',[{}],True),('bare',[arch],False),('current',[target],True),
        ('foreign',[foreign],False),('mixed-current',[target,17],True),
        ('mixed-foreign',[foreign,17],True)]


class Selection(Audit):
    def setup_arch(self,arch,symbol='_foo'):
        obj=self.obj('main','.data\n.globl _root\n_root: .quad '+symbol+'\n',arch+'-apple-macos11')
        flags=['-arch',arch,'-dylib','-platform_version','macos','13','13',
            '-install_name','/consumer','-client_name','Allowed','-no_uuid']
        return obj,flags

    def dependencies(self,path):
        rows=[]
        for command,data in macho(path)['commands']:
            if command in [0xc,0x80000018,0x8000001f,0x80000023]:
                offset,_,current,compat=struct.unpack_from('<IIII',data,8)
                rows.append((data[offset:].split(b'\0',1)[0],current,compat))
        return sorted(rows)

    def check(self,text,obj,flags,success,reason=None):
        stub=self.root/'provider.tbd'
        stub.write_text(text if isinstance(text,str) else json.dumps(text))
        ref,reference=self.link('ld64.lld',[obj,stub],flags,output='reference',reference=True)
        self.assertEqual(ref.returncode==0,success,ref.stderr.decode())
        if not success and reason:
            self.assertIn(reason,ref.stderr.decode())
        image,log=self.compare('ld64.lld',[obj,stub],flags,success=success)
        if success:
            self.assertEqual(self.dependencies(image),self.dependencies(reference))
        return log

    def test_json_symbol_target_policy_full_and_retained(self):
        for arch in ['arm64','x86_64']:
            obj,flags=self.setup_arch(arch)
            for label,selector,live in selectors(arch):
                for array in ['exported_symbols','reexported_symbols']:
                    for kind in ['global','weak']:
                        with self.subTest(arch=arch,label=label,array=array,kind=kind):
                            root=library('/usr/lib/libRoot.dylib',arch+'-macos')
                            entry={'data':{kind:['_foo']}}
                            if label!='absent':entry['targets']=selector
                            root[array]=[entry]
                            self.check(document(root),obj,flags,live,'undefined symbol: _foo')

    def test_json_reexport_target_policy_before_discovery(self):
        for arch in ['arm64','x86_64']:
            obj,flags=self.setup_arch(arch)
            missing=str(self.root/'libAbsent.dylib')
            for label,selector,live in selectors(arch):
                with self.subTest(arch=arch,label=label):
                    root=library('/usr/lib/libRoot.dylib',arch+'-macos','_foo')
                    entry={'names':[missing]}
                    if label!='absent':entry['targets']=selector
                    root['reexported_libraries']=[entry]
                    log=self.check(document(root),obj,flags,not live,'re-export')
                    if live:self.assertIn(missing,log)

    def test_client_empty_targets_and_library_wide_nonempty_policy(self):
        for arch in ['arm64','x86_64']:
            obj,flags=self.setup_arch(arch)
            for label,clients,success in [
                ('absent',[],True),('other',[{'clients':['Other']}],False),
                ('allowed',[{'clients':['Allowed']}],True),
                ('inactive-other',[{'targets':[],'clients':['Other']}],True),
                ('inactive-grant',[{'clients':['Other']},{'targets':[],'clients':['Allowed']}],False),
                ('foreign-other',[{'targets':['arm64-ios'],'clients':['Other']}],False),
            ]:
                with self.subTest(arch=arch,label=label):
                    root=library('/usr/lib/libRoot.dylib',arch+'-macos','_foo')
                    root['allowable_clients']=clients
                    self.check(document(root),obj,flags,success,'not an allowed client')
            for selector in [[],['arm64-ios'],None,[17]]:
                with self.subTest(arch=arch,inlined=selector):
                    root=library('/usr/lib/libRoot.dylib',arch+'-macos')
                    root['reexported_libraries']=[{'names':['/usr/lib/libChild.dylib']}]
                    child=library('/usr/lib/libChild.dylib',arch+'-macos','_foo')
                    child['allowable_clients']=[{'targets':selector,'clients':['Other']}]
                    self.check(document(root,[child]),obj,flags,True)

    def test_json_graph_ownership_transitive_edges_cycles_and_reordering(self):
        for arch in ['arm64','x86_64']:
            target=arch+'-macos'
            missing=str(self.root/'libAbsent.dylib')
            for reachable in [False,True]:
                for reverse in [False,True]:
                    for cycle in [False,True]:
                        for external in [False,True]:
                            symbol='_bar' if not external else '_foo'
                            obj,flags=self.setup_arch(arch,symbol)
                            root=library('/usr/lib/libRoot.dylib',target,'_foo')
                            child=library('/usr/lib/libChild.dylib',target)
                            sibling=library('/usr/lib/libSibling.dylib',target,'_bar')
                            child['reexported_libraries']=[{'names':['/usr/lib/libSibling.dylib']}]
                            if reachable:root['reexported_libraries']=[{'names':['/usr/lib/libChild.dylib']}]
                            names=([missing] if external else [])+(['/usr/lib/libChild.dylib'] if cycle else [])
                            sibling['reexported_libraries']=[{'names':names}]
                            children=[child,sibling]
                            if reverse:children.reverse()
                            success=not reachable if external else reachable
                            with self.subTest(arch=arch,reachable=reachable,reverse=reverse,cycle=cycle,external=external):
                                if reachable and cycle and not external:
                                    # Pinned LLVM recursively reloads this cycle and
                                    # crashes (retained reference-control evidence).
                                    # Check Bald's bounded graph result independently.
                                    stub=self.root/'provider.tbd'
                                    stub.write_text(json.dumps(document(root,children)))
                                    self.compare('ld64.lld',[obj,stub],flags,success=True)
                                else:
                                    self.check(document(root,children),obj,flags,success,
                                        're-export' if external else 'undefined symbol: _bar')

    def test_required_malformed_dependency_edits_and_excluded_controls(self):
        for arch in ['arm64','x86_64']:
            obj,flags=self.setup_arch(arch)
            target=arch+'-macos'
            foreign=('x86_64' if arch=='arm64' else 'arm64')+'-macos'
            dependency=self.root/'libDependency.dylib'
            root=library('/usr/lib/libRoot.dylib',target,'_foo')
            good=document(library(str(dependency),target))
            bad=json.loads(json.dumps(good))
            bad['main_library']['exported_symbols']=[{'data':{'global':[17]}}]
            for label,valid,active in [('valid',True,True),('malformed',False,True),
                ('excluded-malformed',False,False),('repair',True,True),
                ('malformed-again',False,True),('restore',True,True)]:
                with self.subTest(arch=arch,label=label):
                    dependency.write_text(json.dumps(good if valid else bad))
                    root['reexported_libraries']=[{'targets':[target if active else foreign],
                        'names':[str(dependency)]}]
                    log=self.check(document(root),obj,flags,valid or not active)
                    if active and not valid:self.assertIn(str(dependency),log)

    def test_existing_binary_dylib_missing_reexport_policy_is_preserved(self):
        # The repair makes text-stub promises mandatory. Existing permissive
        # binary-dylib lookup remains an explicit policy control.
        for arch in ['arm64','x86_64']:
            obj,flags=self.setup_arch(arch)
            definitions=self.obj('definitions','.text\n.globl _foo\n_foo: ret\n',arch+'-apple-macos11')
            empty=self.obj('leaf','.text\n.globl _bar\n_bar: ret\n',arch+'-apple-macos11')
            leaf_name=str(self.root/'leaf.dylib')
            binary_name=str(self.root/'binary.dylib')
            common=['-arch',arch,'-dylib','-platform_version','macos','13','13','-no_uuid']
            result,leaf=self.link('ld64.lld',[empty],[*common,'-install_name',leaf_name],
                output='leaf.dylib',reference=True)
            self.assertEqual(result.returncode,0,result.stderr)
            result,binary=self.link('ld64.lld',[definitions],
                [*common,'-install_name',binary_name,'-reexport_library',leaf],
                output='binary.dylib',reference=True)
            self.assertEqual(result.returncode,0,result.stderr)
            leaf.unlink()
            image,_=self.compare('ld64.lld',[obj,binary],flags)
            self.assertIn(binary_name.encode(),[name for name,_,_ in self.dependencies(image)])

    def test_yaml_explicit_ends_implicit_documents_and_dependency_identity(self):
        for arch in ['arm64','x86_64']:
            obj,flags=self.setup_arch(arch)
            target=arch+'-macos'
            root=f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {target} ]\ninstall-name: /usr/lib/libRoot.dylib\ncurrent-version: 3.2.1\ncompatibility-version: 2.1\nexports:\n - targets: [ {target} ]\n   symbols: [ _foo ]\n...\n'
            for explicit in [False,True]:
                for excluded in [False,True]:
                    selected=('x86_64' if arch=='arm64' else 'arm64') if excluded else arch
                    child=('---\n' if explicit else '')+f'archs: [ {selected} ]\nplatform: macosx\ninstall-name: /usr/lib/libChild.dylib\ncurrent-version: 9.8.7\ncompatibility-version: 7.6.5\nexports:\n - archs: [ {selected} ]\n   symbols: [ _bar ]\n...\n'
                    tail=f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {target} ]\ninstall-name: /usr/lib/libTail.dylib\n...\n'
                    with self.subTest(arch=arch,explicit=explicit,excluded=excluded):
                        self.check(root+child+tail,obj,flags,True)


if __name__=='__main__':unittest.main()
