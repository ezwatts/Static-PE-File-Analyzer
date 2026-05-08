"""Static Windows PE file analyzer.

The analyzer never executes or loads the target file. It reads bytes from disk
and uses pefile to parse Portable Executable metadata.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16LE_RE = re.compile(rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00){4,}")

SUSPICIOUS_STRING_PATTERNS: dict[str, re.Pattern[str]] = {
    "network_url": re.compile(r"https?://|ftp://", re.IGNORECASE),
    "ip_address": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "registry": re.compile(r"\bHKEY_|\\Software\\Microsoft\\Windows", re.IGNORECASE),
    "powershell": re.compile(r"\bpowershell(?:\.exe)?\b|EncodedCommand", re.IGNORECASE),
    "cmd": re.compile(r"\bcmd(?:\.exe)?\b|/c\s+", re.IGNORECASE),
    "script": re.compile(r"\bwscript(?:\.exe)?\b|\bcscript(?:\.exe)?\b", re.IGNORECASE),
    "persistence": re.compile(
        r"CurrentVersion\\Run|\\Startup\\|schtasks|CreateService", re.IGNORECASE
    ),
    "credential_access": re.compile(
        r"password|credential|mimikatz|lsass|samlib", re.IGNORECASE
    ),
    "injection": re.compile(
        r"VirtualAlloc|VirtualProtect|WriteProcessMemory|CreateRemoteThread",
        re.IGNORECASE,
    ),
}

DANGEROUS_IMPORTS = {
    "CreateRemoteThread",
    "WriteProcessMemory",
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "InternetOpenA",
    "InternetOpenW",
    "InternetReadFile",
    "CryptAcquireContextA",
    "CryptAcquireContextW",
    "RegSetValueA",
    "RegSetValueW",
    "RegSetValueExA",
    "RegSetValueExW",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
}

PACKER_SECTION_NAMES = {
    "UPX0",
    "UPX1",
    "UPX2",
    "ASPACK",
    "MPRESS1",
    "MPRESS2",
    "Themida",
    ".aspack",
    ".adata",
    ".petite",
    ".packed",
}
PACKER_SECTION_NAMES_UPPER = {name.upper() for name in PACKER_SECTION_NAMES}


@dataclass
class SectionInfo:
    name: str
    virtual_address: str
    virtual_size: int
    raw_size: int
    entropy: float
    characteristics: str


@dataclass
class ImportInfo:
    dll: str
    functions: list[str]


@dataclass
class SuspiciousString:
    category: str
    value: str


@dataclass
class AnalysisReport:
    path: str
    size: int
    hashes: dict[str, str]
    architecture: str
    compile_timestamp: str
    entry_point: str
    image_base: str
    entropy: float
    sections: list[SectionInfo] = field(default_factory=list)
    imports: list[ImportInfo] = field(default_factory=list)
    suspicious_imports: list[str] = field(default_factory=list)
    suspicious_strings: list[SuspiciousString] = field(default_factory=list)
    packed_indicators: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0

    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    entropy = 0.0
    data_len = len(data)
    for count in counts:
        if count:
            probability = count / data_len
            entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def extract_strings(data: bytes, min_length: int = 4) -> list[str]:
    ascii_strings = [m.group().decode("ascii", errors="ignore") for m in ASCII_RE.finditer(data)]
    utf16_strings = [
        m.group().decode("utf-16le", errors="ignore").rstrip("\x00")
        for m in UTF16LE_RE.finditer(data)
    ]
    strings = ascii_strings + utf16_strings
    return [s for s in strings if len(s) >= min_length]


def classify_suspicious_strings(strings: Iterable[str], limit: int) -> list[SuspiciousString]:
    findings: list[SuspiciousString] = []
    seen: set[tuple[str, str]] = set()

    for value in strings:
        for category, pattern in SUSPICIOUS_STRING_PATTERNS.items():
            if pattern.search(value) and not is_likely_false_positive(category, value):
                key = (category, value)
                if key not in seen:
                    findings.append(SuspiciousString(category=category, value=value))
                    seen.add(key)
                    if len(findings) >= limit:
                        return findings
    return findings


def is_likely_false_positive(category: str, value: str) -> bool:
    lowered = value.lower()
    if category == "ip_address" and ("version=" in lowered or "version=\"" in lowered):
        return True
    return False


def decode_name(raw_name: bytes) -> str:
    return raw_name.rstrip(b"\x00").decode("utf-8", errors="replace") or "<unnamed>"


def load_pefile() -> Any:
    try:
        import pefile
    except ImportError as exc:  # pragma: no cover - exercised by users without deps.
        raise SystemExit(
            "Missing dependency: pefile. Install it with `pip install -r requirements.txt`."
        ) from exc
    return pefile


def machine_type(pe: Any) -> str:
    machine = pe.FILE_HEADER.Machine
    machine_names = {
        0x014C: "x86",
        0x8664: "x64",
        0x01C0: "ARM",
        0xAA64: "ARM64",
    }
    return machine_names.get(machine, f"unknown (0x{machine:04x})")


def compile_time(pe: Any) -> str:
    timestamp = pe.FILE_HEADER.TimeDateStamp
    if timestamp == 0:
        return "0 (not set)"
    compiled = dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc)
    return compiled.isoformat()


def collect_sections(pe: Any) -> list[SectionInfo]:
    sections: list[SectionInfo] = []
    for section in pe.sections:
        sections.append(
            SectionInfo(
                name=decode_name(section.Name),
                virtual_address=f"0x{section.VirtualAddress:08x}",
                virtual_size=int(section.Misc_VirtualSize),
                raw_size=int(section.SizeOfRawData),
                entropy=calculate_entropy(section.get_data()),
                characteristics=f"0x{section.Characteristics:08x}",
            )
        )
    return sections


def collect_imports(pe: Any) -> tuple[list[ImportInfo], list[str]]:
    imports: list[ImportInfo] = []
    suspicious: set[str] = set()

    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return imports, []

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("utf-8", errors="replace")
        functions: list[str] = []
        for imported in entry.imports:
            if imported.name:
                name = imported.name.decode("utf-8", errors="replace")
            else:
                name = f"ordinal_{imported.ordinal}"
            functions.append(name)
            if name in DANGEROUS_IMPORTS:
                suspicious.add(f"{dll}!{name}")
        imports.append(ImportInfo(dll=dll, functions=functions))

    return imports, sorted(suspicious)


def detect_packing(report: AnalysisReport) -> list[str]:
    indicators: list[str] = []

    high_entropy_sections = [s.name for s in report.sections if s.entropy >= 7.2 and s.raw_size > 0]
    if high_entropy_sections:
        indicators.append(
            "High entropy section(s), often seen in compressed or encrypted data: "
            + ", ".join(high_entropy_sections)
        )

    known_packer_sections = [s.name for s in report.sections if s.name.upper() in PACKER_SECTION_NAMES_UPPER]
    if known_packer_sections:
        indicators.append("Known packer section name(s): " + ", ".join(known_packer_sections))

    if report.entropy >= 7.2:
        indicators.append(f"Overall file entropy is high ({report.entropy})")

    if len(report.sections) <= 2:
        indicators.append("Very low section count, common in some packed executables")

    if not report.imports:
        indicators.append("No import table found")
    elif sum(len(i.functions) for i in report.imports) < 5:
        indicators.append("Very small import table")

    writable_executable = [
        s.name
        for s in report.sections
        if int(s.characteristics, 16) & 0x20000000 and int(s.characteristics, 16) & 0x80000000
    ]
    if writable_executable:
        indicators.append("Writable and executable section(s): " + ", ".join(writable_executable))

    return indicators


def file_hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),  # noqa: S324 - malware triage identifier.
        "sha1": hashlib.sha1(data).hexdigest(),  # noqa: S324 - malware triage identifier.
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def analyze_pe(path: Path, string_limit: int = 50) -> AnalysisReport:
    pefile = load_pefile()
    data = path.read_bytes()
    pe = pefile.PE(data=data, fast_load=False)

    imports, suspicious_imports = collect_imports(pe)
    report = AnalysisReport(
        path=str(path.resolve()),
        size=len(data),
        hashes=file_hashes(data),
        architecture=machine_type(pe),
        compile_timestamp=compile_time(pe),
        entry_point=f"0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:08x}",
        image_base=f"0x{pe.OPTIONAL_HEADER.ImageBase:016x}",
        entropy=calculate_entropy(data),
        sections=collect_sections(pe),
        imports=imports,
        suspicious_imports=suspicious_imports,
        suspicious_strings=classify_suspicious_strings(extract_strings(data), string_limit),
    )
    report.packed_indicators = detect_packing(report)

    pe.close()
    return report


def to_json(report: AnalysisReport) -> str:
    return json.dumps(asdict(report), indent=2)


def print_text_report(report: AnalysisReport) -> None:
    print(f"File: {report.path}")
    print(f"Size: {report.size} bytes")
    print("Hashes:")
    for name, value in report.hashes.items():
        print(f"  {name.upper()}: {value}")
    print(f"Architecture: {report.architecture}")
    print(f"Compile timestamp: {report.compile_timestamp}")
    print(f"Entry point: {report.entry_point}")
    print(f"Image base: {report.image_base}")
    print(f"Overall entropy: {report.entropy}")

    print("\nSections:")
    if report.sections:
        for section in report.sections:
            print(
                "  "
                f"{section.name:12} VA={section.virtual_address} "
                f"VSZ={section.virtual_size:<8} RAW={section.raw_size:<8} "
                f"ENT={section.entropy:<6} CHR={section.characteristics}"
            )
    else:
        print("  None found")

    print("\nImports:")
    if report.imports:
        for imported in report.imports:
            funcs = ", ".join(imported.functions[:20])
            suffix = "" if len(imported.functions) <= 20 else f" ... (+{len(imported.functions) - 20})"
            print(f"  {imported.dll}: {funcs}{suffix}")
    else:
        print("  None found")

    print("\nSuspicious imports:")
    if report.suspicious_imports:
        for item in report.suspicious_imports:
            print(f"  {item}")
    else:
        print("  None found")

    print("\nSuspicious strings:")
    if report.suspicious_strings:
        for item in report.suspicious_strings:
            print(f"  [{item.category}] {item.value}")
    else:
        print("  None found")

    print("\nPacked-file indicators:")
    if report.packed_indicators:
        for indicator in report.packed_indicators:
            print(f"  {indicator}")
    else:
        print("  None found")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Statically analyze a Windows PE executable without executing it."
    )
    parser.add_argument("file", type=Path, help="Path to a Windows .exe/.dll PE file")
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of a text report",
    )
    parser.add_argument(
        "--string-limit",
        type=int,
        default=50,
        help="Maximum suspicious strings to include in the report (default: 50)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.file.exists():
        print(f"File not found: {args.file}", file=sys.stderr)
        return 2
    if not args.file.is_file():
        print(f"Not a file: {args.file}", file=sys.stderr)
        return 2

    try:
        report = analyze_pe(args.file, string_limit=args.string_limit)
    except load_pefile().PEFormatError as exc:
        print(f"Not a valid PE file: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(to_json(report))
    else:
        print_text_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
