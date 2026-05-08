# Static PE File Analyzer

Analyze Windows `.exe` and `.dll` files without executing them.

## Features

- PE metadata: architecture, entry point, image base, compile timestamp, hashes, and file size
- Import table extraction with highlighting for suspicious Windows APIs
- Section listing with virtual size, raw size, characteristics, and entropy
- Whole-file entropy calculation
- ASCII and UTF-16LE suspicious string extraction
- Packed-file indicators such as high entropy, known packer section names, tiny import tables, and writable/executable sections
- Text and JSON output modes

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

```powershell
python pe_analyzer.py C:\path\to\sample.exe
python pe_analyzer.py C:\path\to\sample.exe --json
python pe_analyzer.py C:\path\to\sample.exe --string-limit 100
```

The analyzer only reads bytes from disk and parses PE metadata with `pefile`; it does not execute, load, or import the target executable.

## Notes

Packed-file indicators are heuristics, not proof of malware. Treat the report as triage output and combine it with other static and dynamic analysis when appropriate.
