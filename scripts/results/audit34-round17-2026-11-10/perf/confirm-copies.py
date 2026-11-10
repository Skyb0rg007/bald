from pathlib import Path
import subprocess,shutil
p=Path(__file__).resolve().parent
for block in range(3):
 d=p/f'copy-block-{block}';d.mkdir(exist_ok=True)
 try:
  for name in ['baseline-ld','patched-ld']:subprocess.run(['cp','--reflink=never',str(p/name),str(d/name)],check=True)
  print('COPY BLOCK',block,flush=True);subprocess.run(['python3',str(p/'measure.py'),'--copy',str(block)],check=True)
 finally:shutil.rmtree(d)
