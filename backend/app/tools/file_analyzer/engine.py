"""Static-only file analysis engine (NEVER executes uploaded files).

Computes:
- MD5, SHA-1, SHA-256 hashes (streaming chunked read)
- Magic-byte file type identification
- Shannon entropy (0.0 – 8.0 bits/byte)
- PE structural inspection via pefile (when MZ/PE header present)
- Safe heuristic indicators (EICAR test string, packer section names, high entropy, script patterns)
"""

import hashlib
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import pefile  # type: ignore[import-untyped]
except Exception:
    pefile = None

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"MZ", "Windows PE Executable (MZ)"),
    (b"\x7fELF", "Linux ELF Binary"),
    (b"%PDF-", "PDF Document"),
    (b"PK\x03\x04", "ZIP Archive (DOCX/APK/JAR/ZIP)"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"GIF87a", "GIF Image"),
    (b"GIF89a", "GIF Image"),
    (b"\x1f\x8b\x08", "GZIP Compressed Archive"),
    (b"SQLite format 3\x00", "SQLite 3 Database"),
    (b"\xd4\xc3\xb2\xa1", "PCAP Capture (Little-Endian)"),
    (b"\xa1\xb2\xc3\xd4", "PCAP Capture (Big-Endian)"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG Capture"),
]

_EICAR_BYTES = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
_PACKER_SECTIONS = {"UPX0", "UPX1", ".aspack", ".adata", ".vmp0", ".themida"}
_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,}")
_NOTABLE_IMPORTS = {
    "VirtualAlloc",
    "VirtualProtect",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "URLDownloadToFileA",
}


def identify_magic_type(header: bytes) -> str:
    for sig, label in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return label
    if header and all(b in b"\t\n\r" or 32 <= b <= 126 for b in header[:128]):
        return "Plain Text / ASCII Script"
    return "Binary / Unknown Data"


def compute_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return round(entropy, 3)


def _analyze_pe(file_path: Path) -> dict[str, Any] | None:
    if pefile is None:
        return {"available": False, "note": "pefile not installed."}
    try:
        pe = pefile.PE(str(file_path), fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        sections = []
        packer_hits = []
        for sec in pe.sections[:20]:
            name = sec.Name.decode("utf-8", errors="ignore").rstrip("\x00")
            sec_entropy = round(sec.get_entropy(), 3)
            if name in _PACKER_SECTIONS:
                packer_hits.append(name)
            sections.append(
                {
                    "name": name,
                    "virtual_size": sec.Misc_VirtualSize,
                    "raw_size": sec.SizeOfRawData,
                    "entropy": sec_entropy,
                }
            )
        imported_dlls: list[str] = []
        notable_apis: list[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT[:30]:
                dll = entry.dll.decode("utf-8", errors="ignore")
                imported_dlls.append(dll)
                for imp in entry.imports[:100]:
                    if imp.name:
                        iname = imp.name.decode("utf-8", errors="ignore")
                        if iname in _NOTABLE_IMPORTS and iname not in notable_apis:
                            notable_apis.append(iname)
        result = {
            "available": True,
            "machine": hex(pe.FILE_HEADER.Machine),
            "number_of_sections": pe.FILE_HEADER.NumberOfSections,
            "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "sections": sections,
            "packer_section_hits": packer_hits,
            "imported_dlls": imported_dlls[:15],
            "notable_api_imports": notable_apis,
        }
        pe.close()
        return result
    except Exception as exc:
        return {"available": True, "parsed": False, "error": str(exc)}


def analyze_static_file(file_path: Path, original_name: str) -> dict[str, Any]:
    """Safely analyze an untrusted file strictly as passive byte data."""
    # MD5/SHA-1 are computed strictly for informational IOC compatibility alongside SHA-256.
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()

    size_bytes = 0
    header = b""
    sample_buf = bytearray()
    max_sample = 512 * 1024  # cap in-memory sample buffer for entropy/strings (8 GB RAM)

    with file_path.open("rb") as fh:
        while chunk := fh.read(65536):
            size_bytes += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            if len(header) < 256:
                header += chunk[: 256 - len(header)]
            if len(sample_buf) < max_sample:
                sample_buf.extend(chunk[: max_sample - len(sample_buf)])

    buf_bytes = bytes(sample_buf)
    file_type = identify_magic_type(header)
    entropy = compute_entropy(buf_bytes)
    strings_found = _PRINTABLE_RE.findall(buf_bytes)
    lower_buf = buf_bytes.lower()

    indicators: list[dict[str, Any]] = []
    if _EICAR_BYTES in buf_bytes:
        indicators.append(
            {
                "title": "EICAR Standard Antivirus Test Signature",
                "severity": "LOW",
                "category": "test_signature",
                "description": "Benign industry-standard test string detected (safe research marker).",
            }
        )
    if entropy >= 7.2:
        indicators.append(
            {
                "title": f"High File Entropy ({entropy} bits/byte)",
                "severity": "MEDIUM",
                "category": "packing_obfuscation",
                "description": "High entropy can indicate compression, encryption, or packing.",
            }
        )
    if b"powershell" in lower_buf and (b"-enc" in lower_buf or b"-encodedcommand" in lower_buf):
        indicators.append(
            {
                "title": "Encoded PowerShell Keyword Indicator",
                "severity": "MEDIUM",
                "category": "suspicious_script",
                "description": "File contains PowerShell encoded-command strings warranting manual review.",
            }
        )

    pe_info = _analyze_pe(file_path) if header.startswith(b"MZ") else None
    if pe_info and pe_info.get("packer_section_hits"):
        indicators.append(
            {
                "title": f"Packer Section Name Detected: {', '.join(pe_info['packer_section_hits'])}",
                "severity": "MEDIUM",
                "category": "pe_packer",
                "description": "Common executable packer section header found during static PE inspection.",
            }
        )
    if pe_info and pe_info.get("notable_api_imports"):
        indicators.append(
            {
                "title": f"Notable Windows API Imports ({len(pe_info['notable_api_imports'])})",
                "severity": "LOW",
                "category": "pe_imports",
                "description": f"Imported APIs observed: {', '.join(pe_info['notable_api_imports'])}",
            }
        )

    risk_score = min(
        100,
        sum(
            {"CRITICAL": 40, "HIGH": 30, "MEDIUM": 20, "LOW": 10, "INFO": 0}.get(i["severity"], 0)
            for i in indicators
        ),
    )

    return {
        "file_name": Path(original_name).name,
        "size_bytes": size_bytes,
        "file_type": file_type,
        "entropy": entropy,
        "hashes": {
            "md5": md5.hexdigest(),
            "sha1": sha1.hexdigest(),
            "sha256": sha256.hexdigest(),
        },
        "printable_string_count": len(strings_found),
        "sample_strings": [s.decode("ascii", errors="ignore")[:80] for s in strings_found[:15]],
        "pe_analysis": pe_info,
        "indicators": indicators,
        "risk_score": risk_score,
        "executed_on_host": False,
    }

