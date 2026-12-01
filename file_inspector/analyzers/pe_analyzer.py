"""Pure-Python PE32 / PE32+ static analyzer (headers, sections, entropy, imports)."""

from __future__ import annotations

import struct
from pathlib import Path

from file_inspector.config import SUSPICIOUS_API_GROUPS, SUSPICIOUS_SECTION_NAMES
from file_inspector.core.models import PEInfo, SectionInfo
from file_inspector.core.utils import shannon_entropy

IMAGE_FILE_MACHINE_NAMES: dict[int, str] = {
    0x014C: "x86 (i386)",
    0x8664: "x64 (AMD64)",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
}

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def analyze_pe(path: Path, data: bytes | None = None) -> PEInfo | None:
    """Parse PE headers, sections, and imports from `path` (or preloaded `data`)."""
    raw = data if data is not None else path.read_bytes()
    if len(raw) < 64 or raw[:2] != b"MZ":
        return None

    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if e_lfanew + 24 > len(raw):
        return None
    if raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None

    coff_offset = e_lfanew + 4
    machine, num_sections, timestamp, _, _, opt_header_size, _ = struct.unpack_from(
        "<HHIIIHH", raw, coff_offset
    )
    opt_offset = coff_offset + 20
    if opt_offset + 2 > len(raw) or opt_header_size < 2:
        return None

    magic = struct.unpack_from("<H", raw, opt_offset)[0]
    if magic == 0x10B:
        is_64bit = False
        dd_count_offset = opt_offset + 92
        dd_offset = opt_offset + 96
    elif magic == 0x20B:
        is_64bit = True
        dd_count_offset = opt_offset + 108
        dd_offset = opt_offset + 112
    else:
        return None

    import_rva = 0
    security_offset = 0
    security_size = 0
    if dd_count_offset + 4 <= opt_offset + opt_header_size <= len(raw):
        num_rvas = min(struct.unpack_from("<I", raw, dd_count_offset)[0], 16)
        if num_rvas > 1 and dd_offset + 16 <= len(raw):
            import_rva, _ = struct.unpack_from("<II", raw, dd_offset + 8)
        if num_rvas > 4 and dd_offset + 40 <= len(raw):
            security_offset, security_size = struct.unpack_from("<II", raw, dd_offset + 32)

    sections_offset = opt_offset + opt_header_size
    section_tuples: list[tuple[int, int, int, int]] = []
    sections: list[SectionInfo] = []
    max_section_entropy = 0.0
    rwx_sections: list[str] = []
    suspicious_section_names: list[str] = []
    max_raw_end = sections_offset

    # Guard against malformed headers claiming huge section counts
    capped_sections = min(num_sections, 96)
    for idx in range(capped_sections):
        entry_off = sections_offset + idx * 40
        if entry_off + 40 > len(raw):
            break
        (
            raw_name,
            virt_size,
            virt_addr,
            raw_size,
            raw_ptr,
            _,
            _,
            _,
            _,
            chars,
        ) = struct.unpack_from("<8sIIIIIIHHI", raw, entry_off)

        sec_name = raw_name.split(b"\x00", 1)[0].decode("latin-1", errors="replace").strip()
        sec_end = min(len(raw), raw_ptr + raw_size) if raw_ptr < len(raw) else raw_ptr
        if raw_size > 0 and raw_ptr < len(raw):
            sec_entropy = shannon_entropy(raw[raw_ptr:sec_end])
            max_raw_end = max(max_raw_end, sec_end)
        else:
            sec_entropy = 0.0

        is_exec = bool(chars & IMAGE_SCN_MEM_EXECUTE)
        is_write = bool(chars & IMAGE_SCN_MEM_WRITE)
        is_read = bool(chars & IMAGE_SCN_MEM_READ)
        is_rwx = is_exec and is_write and is_read

        if sec_entropy > max_section_entropy:
            max_section_entropy = sec_entropy
        if is_rwx:
            rwx_sections.append(sec_name or f"section_{idx}")
        if sec_name.lower() in SUSPICIOUS_SECTION_NAMES:
            suspicious_section_names.append(sec_name)

        sections.append(
            SectionInfo(
                name=sec_name,
                virtual_size=virt_size,
                raw_size=raw_size,
                entropy=sec_entropy,
                is_executable=is_exec,
                is_writable=is_write,
                is_rwx=is_rwx,
            )
        )
        section_tuples.append((virt_addr, max(virt_size, raw_size), raw_ptr, raw_size))

    has_security_dir = security_offset > 0 and security_size > 0
    trailing = len(raw) - max_raw_end
    if has_security_dir and security_offset >= max_raw_end:
        trailing = max(0, trailing - security_size)
    has_overlay = trailing > 512
    overlay_bytes = trailing if has_overlay else 0

    imported_dlls, suspicious_imports = _parse_imports(raw, import_rva, section_tuples, is_64bit)

    return PEInfo(
        is_64bit=is_64bit,
        machine=IMAGE_FILE_MACHINE_NAMES.get(machine, f"0x{machine:04X}"),
        compile_timestamp=timestamp,
        num_sections=len(sections),
        sections=sections,
        max_section_entropy=round(max_section_entropy, 4),
        rwx_sections=rwx_sections,
        suspicious_section_names=suspicious_section_names,
        imported_dlls=imported_dlls,
        suspicious_imports=suspicious_imports,
        has_security_directory=has_security_dir,
        has_overlay=has_overlay,
        overlay_bytes=overlay_bytes,
    )


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    for virt_addr, span, raw_ptr, raw_size in sections:
        effective_span = max(span, raw_size)
        if virt_addr <= rva < virt_addr + effective_span:
            offset = raw_ptr + (rva - virt_addr)
            return offset
    return None


def _read_cstr(raw: bytes, offset: int | None, max_len: int = 256) -> str | None:
    if offset is None or offset < 0 or offset >= len(raw):
        return None
    end = raw.find(b"\x00", offset, min(len(raw), offset + max_len))
    if end == -1:
        return None
    return raw[offset:end].decode("ascii", errors="replace")


def _parse_imports(
    raw: bytes,
    import_rva: int,
    sections: list[tuple[int, int, int, int]],
    is_64bit: bool,
) -> tuple[list[str], dict[str, list[str]]]:
    if import_rva == 0:
        return [], {}

    desc_offset = _rva_to_offset(import_rva, sections)
    if desc_offset is None:
        return [], {}

    imported_dlls: list[str] = []
    suspicious_hits: dict[str, set[str]] = {group: set() for group in SUSPICIOUS_API_GROUPS}

    # Reverse lookup map for O(1) suspicious API matching
    api_to_group: dict[str, str] = {}
    for group, names in SUSPICIOUS_API_GROUPS.items():
        for name in names:
            api_to_group[name] = group

    thunk_fmt = "<Q" if is_64bit else "<I"
    thunk_size = 8 if is_64bit else 4
    ordinal_flag = 1 << 63 if is_64bit else 1 << 31

    for idx in range(256):
        cur = desc_offset + idx * 20
        if cur + 20 > len(raw):
            break
        ilt_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", raw, cur)
        if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
            break

        dll_name = _read_cstr(raw, _rva_to_offset(name_rva, sections))
        if dll_name:
            imported_dlls.append(dll_name)

        lookup_rva = ilt_rva if ilt_rva != 0 else iat_rva
        lookup_off = _rva_to_offset(lookup_rva, sections)
        if lookup_off is None:
            continue

        for t_idx in range(4096):
            t_pos = lookup_off + t_idx * thunk_size
            if t_pos + thunk_size > len(raw):
                break
            entry = struct.unpack_from(thunk_fmt, raw, t_pos)[0]
            if entry == 0:
                break
            if entry & ordinal_flag:
                continue
            hint_rva = entry & 0x7FFFFFFF
            api_name = _read_cstr(raw, _rva_to_offset(hint_rva + 2, sections))
            if api_name and api_name in api_to_group:
                suspicious_hits[api_to_group[api_name]].add(api_name)

    cleaned_hits = {group: sorted(apis) for group, apis in suspicious_hits.items() if apis}
    return imported_dlls, cleaned_hits
