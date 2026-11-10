import argparse,pathlib,subprocess,json,hashlib,ctypes,os
ctypes.CDLL(None).prctl(36,1,0,0,0)
p=argparse.ArgumentParser();p.add_argument('--out',required=True);p.add_argument('--commons',type=int,default=64);p.add_argument('--members',type=int,default=128);p.add_argument('--symbols',type=int,default=64);a=p.parse_args()
root=pathlib.Path(a.out).resolve();root.mkdir(parents=True,exist_ok=False)
commands=[]
def run(args):
 r=subprocess.run(args,cwd=root,text=True,capture_output=True,timeout=60);commands.append({'argv':args,'exit':r.returncode,'stdout':r.stdout,'stderr':r.stderr});assert r.returncode==0,commands[-1];return r.stdout
(root/'ir.c').write_text(''.join('__attribute__((common)) long cm_%d[4];\n'%i for i in range(a.commons))+''.join('long read_%d(void){return cm_%d[0];}\n'%(i,i) for i in range(a.commons)))
(root/'provider.c').write_text(''.join('long cm_%d=%d;\n'%(i,1000+i) for i in range(a.commons)))
(root/'driver.c').write_text('#include <stdio.h>\nlong anchor(void);\n'+''.join('long read_%d(void);\n'%i for i in range(a.commons))+'int main(void){\n'+''.join('printf("%d=%%ld\\n",read_%d());\n'%(i,i) for i in range(a.commons))+'printf("anchor=%%ld\\n",anchor());return 0;}\n'.replace('%%','%'))
run(['gcc','-O2','-flto','-c','ir.c','-o','ir.o']);run(['gcc','-O2','-fPIC','-shared','provider.c','-Wl,-soname,libprovider.so','-o','libprovider.so']);run(['gcc','-O2','-c','driver.c','-o','driver.o'])
objects=[]
(root/'anchor.s').write_text('.text\n.globl anchor\n.type anchor,@function\nanchor:\nxor %eax,%eax\nret\n.size anchor,.-anchor\n.section .note.GNU-stack,"",@progbits\n');run(['as','anchor.s','-o','anchor.o']);objects.append('anchor.o')
for i in range(a.commons):
 n='collision-%03d'%i;(root/(n+'.s')).write_text('.data\n.globl cm_%d\n.type cm_%d,@object\ncm_%d: .quad %d\n.size cm_%d,8\n.globl collision_marker_%d\n.type collision_marker_%d,@object\ncollision_marker_%d: .quad 1\n.size collision_marker_%d,8\n.section .note.GNU-stack,"",@progbits\n'%(i,i,i,9000+i,i,i,i,i,i));run(['as',n+'.s','-o',n+'.o']);objects.append(n+'.o')
for i in range(a.members):
 n='unrelated-%03d'%i
 (root/(n+'.s')).write_text('.data\n'+''.join('.globl unused_%d_%d\n.type unused_%d_%d,@object\nunused_%d_%d: .quad %d\n.size unused_%d_%d,8\n'%(i,j,i,j,i,j,100+i+j,i,j) for j in range(a.symbols))+'.section .note.GNU-stack,"",@progbits\n')
 run(['as',n+'.s','-o',n+'.o']);objects.append(n+'.o')
run(['ar','rcsD','libnative.a',*objects])
args=['gcc','-O2','-flto','driver.o','ir.o','-Wl,--as-needed','libprovider.so','libnative.a','-Wl,-rpath,$ORIGIN','-Wl,--strip-debug,--discard-locals','-o','gnu.out']
run(args);stdout=run([str(root/'gnu.out')]);expected=''.join(str(i)+'='+str(1000+i)+'\n' for i in range(a.commons))+'anchor=0\n';assert stdout==expected,(stdout,expected)
files={p.name:{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in root.iterdir() if p.is_file()}
receipt={'versions':{t:subprocess.check_output([t,'--version'],text=True).splitlines()[0] for t in ['gcc','as','ld','ar']},'counts':vars(a),'expected_stdout':expected,'gnu_runtime_stdout':stdout,'link_argv':args,'commands':commands,'files':files}
(root/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps({'root':str(root),'expected':expected,'counts':vars(a)}))
while True:
 try:
  if os.waitpid(-1,os.WNOHANG)==(0,0):break
 except ChildProcessError:break
