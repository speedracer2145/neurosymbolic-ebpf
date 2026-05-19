"""
layer1/elf_parser.py — Pure-Python ELF Parser (no pyelftools needed)

Parses ELF64 little-endian eBPF object files without any external library.
Extracts program sections and map definitions.
"""
from __future__ import annotations
import hashlib
import struct
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from semantic_ir import MapInfo, MapType

BPF_MAP_TYPE_MAP = {
    0: MapType.HASH, 1: MapType.ARRAY, 2: MapType.PROG_ARRAY,
    4: MapType.PERCPU_HASH, 5: MapType.PERCPU_ARRAY, 9: MapType.LRU_HASH,
    11: MapType.LPM_TRIE, 14: MapType.DEVMAP, 16: MapType.CPUMAP,
    17: MapType.XSKMAP, 22: MapType.QUEUE, 27: MapType.RINGBUF,
}

PROGRAM_SECTION_HINTS = {
    "xdp", ".text", "tc", "kprobe", "tracepoint", "socket", "cgroup",
    "lwt", "sk_", "xdp_redirect", "xdp_pass", "xdp_drop",
}

# ELF64 constants
ELFMAG = b"\x7fELF"
ELF64_EHDR_SIZE = 64
ELF64_SHDR_SIZE = 64

def _is_program_section(name: str) -> bool:
    nl = name.lower()
    for hint in PROGRAM_SECTION_HINTS:
        if hint in nl:
            return True
    return False

def parse_elf(path: str) -> Dict:
    """Parse eBPF ELF file. Returns sections dict and maps list."""
    result = {"sections": {}, "maps": [], "path": path}

    with open(path, "rb") as f:
        data = f.read()

    if len(data) < ELF64_EHDR_SIZE or data[:4] != ELFMAG:
        raise ValueError(f"Not a valid ELF file: {path}")

    ei_class = data[4]
    if ei_class != 2:  # ELFCLASS64
        # Try to handle ELF32 gracefully
        pass

    # ELF header fields (little-endian)
    (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
     e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize,
     e_shnum, e_shstrndx) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)

    if e_shoff == 0 or e_shnum == 0:
        raise ValueError("No section header table")

    # Read section headers
    def read_shdr(idx):
        offset = e_shoff + idx * ELF64_SHDR_SIZE
        if offset + ELF64_SHDR_SIZE > len(data):
            return None
        return struct.unpack_from("<IIQQQQIIQQ", data, offset)
        # sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
        # sh_link, sh_info, sh_addralign, sh_entsize

    # Read string table
    shstrtab_hdr = read_shdr(e_shstrndx)
    if shstrtab_hdr is None:
        return result
    _, _, _, _, shstr_off, shstr_size = shstrtab_hdr[:6]
    shstrtab = data[shstr_off:shstr_off + shstr_size]

    def get_string(offset):
        end = shstrtab.index(b"\x00", offset)
        return shstrtab[offset:end].decode("utf-8", errors="replace")

    # Iterate sections
    for i in range(e_shnum):
        hdr = read_shdr(i)
        if hdr is None:
            continue
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = hdr[:6]

        if sh_type not in (1, 3):  # SHT_PROGBITS=1, SHT_STRTAB=3
            # Check for maps section (also SHT_PROGBITS)
            if sh_type != 1:
                continue

        try:
            name = get_string(sh_name)
        except (ValueError, IndexError):
            continue

        sec_data = data[sh_offset:sh_offset + sh_size]

        # Map section
        if name in ("maps", ".maps"):
            _parse_maps(sec_data, result["maps"])
            continue

        # Program section
        if sh_type == 1 and _is_program_section(name) and len(sec_data) >= 8:
            if len(sec_data) % 8 == 0:
                sha = hashlib.sha256(sec_data).hexdigest()
                result["sections"][name] = {"bytecode": sec_data, "sha256": sha}

    return result


def _parse_maps(data: bytes, maps_list: list):
    """Parse legacy bpf_map_def structs (20 bytes each)."""
    entry_size = 20
    map_id = 0
    offset = 0
    while offset + entry_size <= len(data):
        chunk = data[offset:offset + entry_size]
        try:
            map_type_int, key_size, value_size, max_entries, _flags = struct.unpack_from("<IIIII", chunk)
        except struct.error:
            break
        if map_type_int == 0 and key_size == 0 and value_size == 0:
            offset += entry_size
            continue
        map_type = BPF_MAP_TYPE_MAP.get(map_type_int, MapType.UNKNOWN)
        maps_list.append(MapInfo(
            map_id=map_id,
            map_type=map_type,
            key_size=key_size,
            value_size=value_size,
            max_entries=max_entries,
            name=f"map_{map_id}",
        ))
        map_id += 1
        offset += entry_size


def get_primary_section(parsed: Dict) -> Optional[Tuple[str, bytes, str]]:
    sections = parsed["sections"]
    if not sections:
        return None
    for preferred in ("xdp", "xdp_redirect_cpu", ".text", "tc"):
        for name, info in sections.items():
            if preferred in name.lower():
                return name, info["bytecode"], info["sha256"]
    best = max(sections.items(), key=lambda x: len(x[1]["bytecode"]))
    return best[0], best[1]["bytecode"], best[1]["sha256"]
