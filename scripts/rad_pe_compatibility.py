"""Check the PE contract on the RAD fixtures whose expectations differ."""

import json
import shlex
import struct

from reference_lld import reference_lld
from script_support import load_script
from upstream_testsuite import run

PE = load_script("difftest-pe.py", "rad_pe_reader")

CASES = {
    "communal_var_vs_regular": 2,
    "communal_var_vs_regular_comdat": 2,
    "weak_vs_common": 2,
    "icf_comdat_symlink_chain": 1,
    "icf_reloc_target_symbol_types_do_not_fold": 1,
    "icf_unresolved_reloc_targets_do_not_fold": 1,
    "reloc_against_removed_comdat": 1,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def data_resolution(name, image):
    sections = PE.pe_sections(image)
    data_rva, size, data = sections[".data"]
    text = sections[".text"][2]
    # The fixture places ADDR32NB over the first four bytes of this input.
    require(struct.unpack_from("<I", text)[0] == 0x00C0C748 + data_rva,
            "reference does not point to the selected data definition")
    if name == "weak_vs_common":
        require(size == 2 and not any(data), "the common must supply two zero-initialized bytes")
        require(sections[".a"][2] == b"a", "the original weak fallback section was changed")
    else:
        require(data[:4] == b"test" and size in (4, 5) and not any(data[4:]),
                "the regular definition did not replace the common")


def common_block(image):
    sections = PE.pe_sections(image)
    base = PE.pe_image_base(image)
    rva, size, contents = sections[".comm"]
    # The fixture places one byte of BSS before the two commons. The two
    # objects reference A through ADDR32 and B through ADDR64 respectively.
    data = sections[".data"][2]
    require(len(data) == 15 and not any(data[4:6] + data[14:]), "unexpected common pointer layout")
    a = struct.unpack_from("<I", data)[0] - base - rva
    b = struct.unpack_from("<Q", data, 6)[0] - base - rva
    require(0 < base < 2**31 and base + rva + size <= 2**31, "common exceeds the low address space")
    require(a > 0 and a % 4 == 0 and a + 3 <= size, "A does not address three aligned bytes in .comm")
    require(b > 0 and b % 8 == 0 and b + 6 <= size, "B does not address six aligned bytes in .comm")
    require(a + 3 <= b or b + 6 <= a, "the two commons overlap")
    require(size <= 19, ".comm uses more padding than the RAD fixture")
    require(not any(contents), ".comm contains nonzero initializers")


def icf_targets(image, count):
    sections = PE.pe_sections(image)
    text_rva, text_size, _ = sections[".text"]
    text_va = PE.pe_image_base(image) + text_rva
    addresses = struct.unpack_from("<" + "Q" * count, sections[".data"][2])
    require(all(text_va <= address < text_va + text_size for address in addresses),
            "a code pointer does not name the executable section")
    return [address - text_va for address in addresses]


def check(work, bald, selected, timeout, env):
    lld = reference_lld("lld-link")
    results = {}
    for name, count in CASES.items():
        if name not in selected:
            continue
        case = work / "bald" / name
        output = work / "pe-compatibility" / name
        output.mkdir(parents=True, exist_ok=True)
        try:
            links = json.loads((case / "links.json").read_text())
            require(len(links) == count, "unexpected number of upstream link commands")
            for index, link in enumerate(links):
                args = shlex.split(link["command"][len(str(bald)):].lstrip())
                require(sum(arg.lower().startswith("/out:") for arg in args) == 1, "missing fixture output")
                args = [arg for arg in args if not arg.lower().startswith("/out:")]
                distinct = {"icf_reloc_target_symbol_types_do_not_fold": 3,
                            "icf_unresolved_reloc_targets_do_not_fold": 2}.get(name)
                # Keep the signed REL32 displacement to the absolute target
                # representable, so the fixture can check the ICF partition.
                if distinct:
                    args.append("/base:0x10000")
                targets = {}
                for side, linker in (("bald", bald), ("lld", lld)):
                    image = output / f"{side}-{index}.exe"
                    image.unlink(missing_ok=True)
                    log = output / f"{side}-{index}.log"
                    code = run([linker, *args, f"/out:{image}"], case / "artifacts" / name, log,
                               env=env, timeout=timeout)
                    if name == "reloc_against_removed_comdat":
                        diagnostic = log.read_text(errors="replace").lower()
                        require(code == 1 and "discarded section" in diagnostic
                                and "static" in diagnostic and not image.exists(),
                                f"{side} must diagnose the invalid reference into the discarded COMDAT")
                    else:
                        require(code == 0 and image.is_file(), f"{side} replay failed, see {log}")
                        if distinct:
                            require(len(set(icf_targets(image, distinct))) == distinct,
                                    f"{side} folded different target identities")
                        elif name == "icf_comdat_symlink_chain":
                            targets[side] = icf_targets(image, 2)
                        else:
                            data_resolution(name, image)
                if targets:
                    require(targets["bald"] == targets["lld"], "discarded COMDAT routes to different code")
            results[name] = {"status": "PASS"}
        except (OSError, ValueError, KeyError, struct.error) as error:
            results[name] = {"status": "FAIL", "reason": str(error)}
        print(f"PE compatibility {name}: {results[name]['status']} {results[name].get('reason', '')}", flush=True)
    (work / "pe-compatibility-results.json").write_text(json.dumps(results, indent=2) + "\n")
    return int(any(result["status"] != "PASS" for result in results.values()))
