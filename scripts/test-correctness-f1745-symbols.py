#!/usr/bin/env python3
"""F1745-F1746: indirect weak imports and default-version identity."""
import pathlib,tempfile,subprocess,os,sys
B=pathlib.Path(sys.argv[1]).resolve()
def run(a,ok=True):
 p=subprocess.run(list(map(str,a)),capture_output=True,env=dict(os.environ,BALD_CACHE='off'));assert (p.returncode==0)==ok,(a,p.stderr.decode());return p.stdout.decode()
with tempfile.TemporaryDirectory() as d:
 r=pathlib.Path(d);(r/'ld').symlink_to(B)
 def c(name,src,flags=[]):
  p=r/(name+'.c');p.write_text(src);run(['gcc',*flags,'-c',p,'-o',r/(name+'.o')]);return r/(name+'.o')
 a=c('a','int a2(void){return 2;} int f2(void){return 17;} int wdata=19;',['-fPIC']);run(['gcc','-shared',a,'-Wl,-soname=libA.so','-o',r/'libA.so'])
 b=c('b','int a2(void); int b(void){return a2()-2;}',['-fPIC']);run(['gcc','-shared',b,'-L'+str(r),'-lA','-Wl,-soname=libB.so','-Wl,-rpath,$ORIGIN','-o',r/'libB.so'])
 m=c('m','extern int f2(void) __attribute__((weak)); extern int wdata __attribute__((weak)); int b(void); int main(void){return b() || !f2 || f2()!=17 || !&wdata || wdata!=19;}',['-fno-pic']);run(['gcc','-B'+str(r)+'/', '-no-pie',m,'-L'+str(r),'-lB','-Wl,-rpath,'+str(r),'-o',r/'out']);run([r/'out']);dynamic=run(['readelf','-dW',r/'out']);assert 'Shared library: [libA.so]' not in dynamic,dynamic;print('F1745 weak function/data and indirect dependency pass')
 strong=c('strong','int f2(void); int b(void); int main(void){return b()+f2();}',['-fno-pic']);run(['gcc','-B'+str(r)+'/', '-no-pie',strong,'-L'+str(r),'-lB','-Wl,-rpath,'+str(r),'-o',r/'strong'],False)
 l=c('l','int f0(void){return 17;} void *lf0(void){return (void*)f0;}',['-fPIC']);(r/'v').write_text('VC { global: f0; lf0; local: *; };');run(['gcc','-shared',l,'-Wl,--version-script='+str(r/'v'),'-Wl,-soname=libl.so','-o',r/'libl.so'])
 for weak in ['', '__attribute__((weak))']:
  m=c('m','extern int f0_atVC(void); __asm__(".symver f0_atVC,f0@VC"); extern int f0(void) '+weak+'; void *lf0(void); int main(void){return (void*)f0_atVC!=(void*)f0 || (void*)f0!=lf0();}',['-fno-pic']);run(['gcc','-B'+str(r)+'/', '-no-pie',m,'-L'+str(r),'-ll','-Wl,-rpath,'+str(r),'-o',r/'out']);run([r/'out']);syms=run(['readelf','--dyn-syms','-W',r/'out']);assert sum(' f0@VC' in x for x in syms.splitlines())==1,syms
 print('F1746 canonical PLT equality and stronger binding pass')
