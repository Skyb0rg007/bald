from pathlib import Path
import subprocess,shutil,json
p=Path(__file__).parent
code=(p/'measure.py').read_text().replace("base=p/'baseline-ld'", "base=p/f'copy-block-{copy_id}'/'baseline-ld'").replace("new=p/'patched-ld'", "new=p/f'copy-block-{copy_id}'/'patched-ld'")
code=code.replace('from pathlib import Path','from pathlib import Path\nimport sys\ncopy_id=int(sys.argv[1])').replace('random.Random(34016)','random.Random(340160+copy_id)').replace("order=['AB','BA']*50", "order=['AB','BA']*20").replace("p/'results.json'", "p/f'copy-block-{copy_id}.json'")
(p/'measure-copy.py').write_text(code)
for block in range(3):
    d=p/f'copy-block-{block}'
    d.mkdir(exist_ok=True)
    try:
        for name,source in [('baseline-ld',p/'baseline-ld'),('patched-ld',p/'patched-ld')]:
            subprocess.run(['cp','--reflink=never',str(source),str(d/name)],check=True)
        print('COPY BLOCK',block,flush=True)
        subprocess.run(['python3',str(p/'measure-copy.py'),str(block)],check=True)
    finally:
        shutil.rmtree(d)
