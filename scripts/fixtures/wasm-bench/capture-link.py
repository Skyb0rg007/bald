"""Compiler-only proxy: retain ephemeral inputs and the expanded final-link argv."""
import json
import os
from pathlib import Path
import shlex
import shutil
import sys


def expand(arguments):
    for argument in arguments:
        if argument.startswith('@'):
            yield from expand(shlex.split(Path(argument[1:]).read_text()))
        else:
            yield argument


def main():
    linker = os.environ['WASM_CAPTURE_LINKER']
    folder = Path(os.environ['WASM_CAPTURE_DIRECTORY'])
    arguments = list(expand(sys.argv[1:]))
    if '-o' in arguments:
        output_index = arguments.index('-o')+1
        for index, argument in enumerate(arguments):
            path = Path(argument)
            if index != output_index and path.is_file() and path.suffix in ('.o', '.a', '.rlib'):
                destination = folder/(str(index)+'-'+path.name)
                shutil.copyfile(path, destination)
                arguments[index] = str(destination)
        (folder/'arguments.json').write_text(json.dumps(arguments, indent=2)+'\n')
    os.execv(linker, [linker, *arguments])


if __name__ == '__main__':
    main()
