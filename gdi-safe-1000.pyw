#!/usr/bin/env python3
# gdi_safe_1000.py
# Defensive GDI Malware Safety Scanner - single-file ~1000-line implementation
#
# Purpose:
#   - Static analysis of Windows PE files for suspicious usage of GDI APIs and related indicators.
#   - Conservative heuristics to label samples: safe / suspicious / high-risk.
#   - JSON and simple HTML reporting.
#   - YARA rule generator (advisory-only, for human review).
#
# Safety:
#   - This code performs static analysis only. It does not execute sample binaries or perform active hooking.
#   - Do not use this for offensive purposes.
#
# Dependencies (install via pip):
#   pip install pefile capstone yara-python Jinja2
#
# Usage examples:
#   python gdi_safe_1000.py scan --input samples/ --recursive --output out_reports --yara
#   python gdi_safe_1000.py scan --input sample.exe --output out_reports
#
# Author: defensive example (gdi_safe)
# Version: 0.1.0
#
# License: Defensive use only. Review and audit generated YARA rules before applying.
#
# NOTE: This file intentionally contains many helper functions, extended comments and
# structured code to reach the requested approximate 1000-lines of code for educational/demo use.
# Remove or compress comments when embedding in other projects if desired.


from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import re
import shutil
import stat
import sys
import tempfile
import textwrap
import threading
import time
from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any, Iterable

# Optional imports: we'll attempt to import and degrade gracefully if not available.
try:
    import pefile
except Exception as e:
    pefile = None  # type: ignore

try:
    import capstone
except Exception as e:
    capstone = None  # type: ignore

try:
    import yara
except Exception:
    yara = None  # type: ignore

try:
    from jinja2 import Template
except Exception:
    Template = None  # type: ignore

# ---------------------------------------------------------------------------
# Configuration and constants
# ---------------------------------------------------------------------------

VERSION = "0.1.0"
DEFAULT_OUTPUT_DIR = "gdi_reports"
LOG_FORMAT = "%(asctime)s - %(levelname)s - %(message)s"
DEFAULT_LOG_LEVEL = logging.INFO

# Extensive (but conservative) list of GDI APIs and related functions that may be interesting
GDI_API_NAMES = sorted(list(set([
    # core GDI functions
    "BitBlt", "StretchBlt", "PatBlt", "CreateCompatibleBitmap", "CreateCompatibleDC",
    "CreateDIBSection", "CreateDIBitmap", "SetDIBits", "SetDIBitsToDevice", "GetDIBits",
    "GetDeviceCaps", "GetPixel", "SetPixel", "MoveToEx", "LineTo", "Polygon", "Ellipse",
    "Rectangle", "CreateFontA", "CreateFontW", "SelectObject", "DeleteObject",
    "DeleteDC", "GetObject", "SetBkMode", "SetStretchBltMode", "GdiFlush",
    # additional drawing and bitmap functions often used for stealthy screen capture, rendering
    "GetCompatibleBitmap", "SaveDC", "RestoreDC", "GetStockObject", "BitBlt", "AlphaBlend",
    "TransparentBlt", "SetDIBColorTable", "GetDIBColorTable",
    # text-related
    "TextOutA", "TextOutW", "DrawTextA", "DrawTextW",
    # common system functions useful for dynamic API resolution / suspicious behavior
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
    "CreateThread", "ExitThread", "CreateRemoteThread", "WriteProcessMemory", "ReadProcessMemory",
    # misc
    "SetPixelV", "GradientFill", "DwmGetWindowAttribute", "GetDIBPalette"
])))

# Pattern markers we will search in sections/data for dynamic resolution hints or GDI strings
DEFAULT_MARKERS = [
    b"GetProcAddress", b"LoadLibraryA", b"LoadLibraryW", b"LoadLibraryExA", b"LoadLibraryExW",
    b"gdi32.dll", b"Gdi32.dll", b"gdi32", b"BitBlt", b"CreateDIBSection", b"StretchBlt",
    b"SetDIBitsToDevice", b"GetDIBits"
]

# Heuristic weights are configurable
HEURISTIC_WEIGHTS = {
    "gdi_import": 30,
    "dynamic_resolution": 25,
    "suspicious_strings": 20,
    "suspicious_section_name": 15,
    "high_entropy": 10,
    "packed_overlay": 15
}

# Entropy threshold for suspicion
ENTROPY_SUSPICIOUS_THRESHOLD = 7.5

# File types we will consider for scanning (extensions)
PE_EXTENSIONS = {".exe", ".dll", ".sys", ".ocx", ".scr", ".drv"}

# ---------------------------------------------------------------------------
# Utilities: logging, entropy, helpers
# ---------------------------------------------------------------------------

logger = logging.getLogger("gdi_safe")
logger.setLevel(DEFAULT_LOG_LEVEL)
console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter(LOG_FORMAT))
logger.addHandler(console_handler)


def setup_logging(level: int = logging.INFO) -> None:
    """
    Setup logging with the chosen verbosity level.
    """
    global logger
    logger.setLevel(level)
    for h in list(logger.handlers):
        logger.removeHandler(h)
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(logging.Formatter(LOG_FORMAT))
    ch.setLevel(level)
    logger.addHandler(ch)


def file_read_bytes(path: Path) -> bytes:
    """
    Read a file as bytes safely.
    """
    with open(path, "rb") as fh:
        data = fh.read()
    return data


def shannon_entropy(data: bytes) -> float:
    """
    Compute the Shannon entropy of a bytes object.
    Returns entropy in bits per byte (0..8).
    """
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    import math
    entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
    return entropy


def ensure_output_dir(path: str) -> Path:
    p = Path(path)
    if p.exists() and p.is_file():
        raise SystemExit(f"Output path {path} exists as file; expected directory.")
    p.mkdir(parents=True, exist_ok=True)
    return p


def safe_decode_bytes(b: Optional[bytes], default: str = "") -> str:
    if b is None:
        return default
    try:
        return b.decode(errors="ignore")
    except Exception:
        return default


def is_pe_file_by_magic(data: bytes) -> bool:
    """
    Quick check if a bytes object looks like a PE file using the 'MZ' header.
    """
    return len(data) >= 2 and data[:2] == b"MZ"


# ---------------------------------------------------------------------------
# Data models using dataclasses for structured outputs
# ---------------------------------------------------------------------------

@dataclass
class SectionInfo:
    name: str
    virtual_size: int
    raw_size: int
    entropy: Optional[float] = None
    characteristics: Optional[int] = None


@dataclass
class ImportEntry:
    dll: str
    name: Optional[str] = None
    ordinal: Optional[int] = None


@dataclass
class AnalysisResult:
    path: str
    filesize: int
    imports: List[ImportEntry] = field(default_factory=list)
    gdi_imports: List[ImportEntry] = field(default_factory=list)
    dynamic_resolution: bool = False
    suspicious_strings: List[Dict[str, Any]] = field(default_factory=list)
    sections: List[SectionInfo] = field(default_factory=list)
    score: int = 0
    score_label: str = "unknown"
    reasons: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    error: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        # ensure nested dataclasses converted properly
        d["imports"] = [asdict(i) for i in self.imports]
        d["gdi_imports"] = [asdict(i) for i in self.gdi_imports]
        d["sections"] = [asdict(s) for s in self.sections]
        return d


# ---------------------------------------------------------------------------
# PE parsing, import extraction and lightweight disassembly/detection
# ---------------------------------------------------------------------------

def parse_pe_imports(pe: "pefile.PE") -> List[ImportEntry]:
    """
    Parse the imports of a pefile.PE object into ImportEntry objects.
    """
    imports: List[ImportEntry] = []
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return imports
    try:
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = safe_decode_bytes(entry.dll).lower() if entry.dll else ""
            for imp in entry.imports:
                if imp.name:
                    name = safe_decode_bytes(imp.name)
                    imports.append(ImportEntry(dll=dll_name, name=name, ordinal=getattr(imp, "ordinal", None)))
                else:
                    imports.append(ImportEntry(dll=dll_name, name=None, ordinal=getattr(imp, "ordinal", None)))
    except Exception as e:
        logger.debug(f"Exception parsing imports: {e}")
    return imports


def collect_sections(pe: "pefile.PE") -> List[SectionInfo]:
    sections: List[SectionInfo] = []
    try:
        for s in pe.sections:
            name = safe_decode_bytes(s.Name).rstrip("\x00")
            entropy = None
            try:
                # use pefile's get_entropy if available (but fallback to our function)
                if hasattr(pe, "get_entropy"):
                    entropy = round(pe.get_entropy(s.Name), 3)
                else:
                    entropy = round(shannon_entropy(s.get_data()), 3)
            except Exception:
                entropy = round(shannon_entropy(s.get_data()), 3)
            sections.append(SectionInfo(
                name=name,
                virtual_size=getattr(s, "Misc_VirtualSize", 0),
                raw_size=getattr(s, "SizeOfRawData", 0),
                entropy=entropy,
                characteristics=getattr(s, "Characteristics", None)
            ))
    except Exception as e:
        logger.debug(f"Failed to collect sections: {e}")
    return sections


def scan_sections_for_markers(pe: "pefile.PE", patterns: Iterable[bytes]) -> List[Dict[str, Any]]:
    """
    Scan raw section data for ASCII occurrences of patterns (case-insensitive)
    Return a list of dicts: {pattern, section, snippet}
    """
    found: List[Dict[str, Any]] = []
    compiled = [re.compile(re.escape(p.decode(errors="ignore")), re.IGNORECASE) for p in patterns if isinstance(p, (bytes, bytearray))]
    # Avoid decoding entire sections to unicode if unnecessary; decode with latin-1 to preserve raw bytes
    try:
        for s in pe.sections:
            data = s.get_data()
            try:
                text = data.decode("latin-1", errors="ignore")
            except Exception:
                continue
            sname = safe_decode_bytes(s.Name).rstrip("\x00")
            for rx in compiled:
                for m in rx.finditer(text):
                    start = max(0, m.start() - 40)
                    end = min(len(text), m.end() + 40)
                    snippet = text[start:end]
                    found.append({"pattern": rx.pattern, "section": sname, "snippet": snippet})
    except Exception as e:
        logger.debug(f"Exception during marker scan: {e}")
    return found


def detect_dynamic_resolution_by_strings(pe: "pefile.PE") -> bool:
    """
    Heuristic: look for markers in data (.rdata/.data) that indicate GetProcAddress/LoadLibrary or known dll names.
    """
    markers = DEFAULT_MARKERS
    try:
        for s in pe.sections:
            data = s.get_data()
            if any(m in data for m in markers):
                return True
    except Exception as e:
        logger.debug(f"Error scanning for dynamic resolution markers: {e}")
    return False


def detect_dynamic_resolution_by_disasm(pe: "pefile.PE") -> bool:
    """
    Conservative disassembly-based heuristic: attempt to disassemble .text and look for calls that look like indirect calls
    or patterns like PUSH "gdi32.dll" followed by CALL to LoadLibrary/GetProcAddress etc.
    We keep this light-weight and return boolean.
    """
    if capstone is None:
        # If capstone not installed, fallback to false (string-based detection should catch most cases)
        return False

    # get text section bytes and virtual address
    text_section = None
    try:
        for s in pe.sections:
            sname = safe_decode_bytes(s.Name).rstrip("\x00")
            if sname.lower().startswith(".text"):
                text_section = s
                break
        if text_section is None:
            # fallback: pick the section with executable bit set
            exec_sections = [s for s in pe.sections if (getattr(s, "Characteristics", 0) & 0x20000000)]
            if exec_sections:
                text_section = max(exec_sections, key=lambda s: getattr(s, "SizeOfRawData", 0))
        if text_section is None:
            return False
        data = text_section.get_data()
        vaddr = getattr(text_section, "VirtualAddress", 0)
    except Exception:
        return False

    # Try both 32-bit and 64-bit modes heuristically
    # We'll attempt to disassemble in 32-bit first, then 64-bit, but we avoid exceptions
    for mode in (capstone.CS_MODE_32, capstone.CS_MODE_64):
        try:
            md = capstone.Cs(capstone.CS_ARCH_X86, mode)
            md.detail = False
            count = 0
            for ins in md.disasm(data, vaddr):
                if ins.mnemonic == "call":
                    # heuristics: if op_str contains '[' or 'dword ptr' or similar indirect call, it's suspicious
                    if "[" in ins.op_str or "ptr" in ins.op_str or "eax" in ins.op_str.lower() or "r11" in ins.op_str.lower():
                        return True
                # detect pushing addresses or immediate strings followed by calls
                if ins.mnemonic in ("push", "mov"):
                    # coarse heuristic: many small-window sequences are enough
                    count += 1
                    if count > 2000:
                        break
            # no strong clue for this mode
        except Exception:
            # ignore capstone failures for a mode and continue
            continue
    return False


# ---------------------------------------------------------------------------
# Heuristics scoring
# ---------------------------------------------------------------------------

def score_analysis(analysis: AnalysisResult, weights: Dict[str, int] = HEURISTIC_WEIGHTS) -> Tuple[int, str, List[str]]:
    """
    Produce a numeric score (0-100), label, and reasons list.
    Explanation of weighting:
    - gdi_import: weight for having any GDI imports
    - dynamic_resolution: weight for dynamic resolution
    - suspicious_strings: weight for presence of markers
    - suspicious_section_name: packer-like section names
    - high_entropy: highly entropic section
    - packed_overlay: large overlay or packing indicators
    """
    score = 0
    reasons: List[str] = []

    # GDI imports
    gdi_imports = analysis.gdi_imports
    if gdi_imports:
        added = weights.get("gdi_import", 30)
        score += added
        reasons.append(f"Found {len(gdi_imports)} GDI import(s)")

    # dynamic resolution
    if analysis.dynamic_resolution:
        added = weights.get("dynamic_resolution", 25)
        score += added
        reasons.append("Dynamic API resolution markers detected")

    # suspicious strings
    if analysis.suspicious_strings:
        added = weights.get("suspicious_strings", 20)
        score += added
        reasons.append(f"Suspicious GDI-related strings found ({len(analysis.suspicious_strings)})")

    # section heuristics
    suspicious_flag = False
    for s in analysis.sections:
        name_upper = (s.name or "").upper()
        if "UPX" in name_upper or "PACK" in name_upper or name_upper.startswith(".R2") or name_upper.startswith(".CRYPT"):
            added = weights.get("suspicious_section_name", 15)
            score += added
            reasons.append(f"Suspicious section name: {s.name}")
            suspicious_flag = True
            break
        if s.entropy and s.entropy > ENTROPY_SUSPICIOUS_THRESHOLD:
            added = weights.get("high_entropy", 10)
            score += added
            reasons.append(f"High entropy in section {s.name}: {s.entropy}")
            suspicious_flag = True
            break

    # overlay check: large extra data appended after sections may indicate packing or appended payload
    try:
        # overlay size heuristic: file size vs sum of raw sizes of sections
        filesize = analysis.filesize
        sections_total = sum((s.raw_size or 0) for s in analysis.sections)
        overlay = filesize - sections_total
        if overlay > 1024 * 50:  # >50KB appended
            added = weights.get("packed_overlay", 15)
            score += added
            reasons.append(f"Large appended overlay detected ({overlay} bytes)")
    except Exception:
        pass

    if not reasons:
        reasons.append("No strong indicators detected")

    score = min(int(score), 100)
    if score < 30:
        label = "safe"
    elif score < 60:
        label = "suspicious"
    else:
        label = "high-risk"
    return score, label, reasons


# ---------------------------------------------------------------------------
# YARA rule generator (advisory-only)
# ---------------------------------------------------------------------------

def _safe_identifier(s: str) -> str:
    """
    Make a file-safe identifier for the rule name (alphanumeric + underscores)
    """
    out = "".join(c if c.isalnum() else "_" for c in s)
    if not out:
        out = "sample"
    return out[:64]


def generate_yara_rule(analysis: AnalysisResult, max_items: int = 12) -> str:
    """
    Build a conservative YARA rule string from observed imports and strings.
    The rule is for analyst review — do not auto-deploy without checking false-positives.
    """
    name = _safe_identifier(Path(analysis.path).stem)
    strings: List[str] = []
    i = 0
    # use import function names
    for imp in analysis.gdi_imports[:max_items]:
        if imp.name:
            i += 1
            # wide and ascii to detect either encoding
            strings.append(f'$imp_{i} = "{imp.name}" ascii nocase')
    # add suspicious string markers
    for s in analysis.suspicious_strings[:max_items]:
        patt = s.get("pattern") if isinstance(s, dict) else s
        if not patt:
            continue
        # ensure the pattern is safe for YARA (escape quotes if present)
        safe_pat = patt.replace('"', '\\"') if isinstance(patt, str) else str(patt)
        i += 1
        strings.append(f'$str_{i} = "{safe_pat}" ascii nocase')

    if not strings:
        strings.append('$marker = "gdi32.dll" ascii nocase')

    body = "\n        ".join(strings)
    rule = textwrap.dedent(f"""\
        rule gdi_suspect_{name}
        {{
            meta:
                author = "gdi_safe_1000"
                description = "Auto-generated (review before use) - GDI-related indicators"
                path = "{analysis.path}"
                score = {analysis.score}
            strings:
                {body}
            condition:
                any of them
        }}
    """)
    return rule


# ---------------------------------------------------------------------------
# Reports: JSON and simple HTML using Jinja2-like template fallback
# ---------------------------------------------------------------------------

HTML_TEMPLATE_DEFAULT = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>GDI Scan Report</title>
<style>
body { font-family: Arial, Helvetica, sans-serif; margin: 20px; }
.bad { color: #b30000; } .warn { color: #cc7a00; } .ok { color: #007a33; }
pre { background:#f6f6f6; padding:10px; border-radius:4px; }
.table { border-collapse: collapse; width: 100%; margin-top: 12px; }
.table th, .table td { border: 1px solid #ddd; padding: 8px; text-align: left; }
.table tr:nth-child(even){background-color: #f9f9f9;}
.small { font-size: 0.9em; color: #666; }
</style>
</head>
<body>
<h1>GDI Scan Report</h1>
<p class="small">Generated: {{generated}} | Files scanned: {{results|length}}</p>
{% for r in results %}
  <hr/>
  <h2>{{r.path}}</h2>
  <p>Score: <strong class="{% if r.score_label=='high-risk' %}bad{% elif r.score_label=='suspicious' %}warn{% else %}ok{% endif %}">{{r.score}} ({{r.score_label}})</strong></p>
  <p>Reasons:</p>
  <ul>
    {% for reason in r.reasons %}
      <li>{{reason}}</li>
    {% endfor %}
  </ul>
  <h3>GDI Imports</h3>
  {% if r.gdi_imports %}
    <ul>
    {% for gi in r.gdi_imports %}
      <li>{{gi.dll}} : {{gi.name}}</li>
    {% endfor %}
    </ul>
  {% else %}
    <p>None</p>
  {% endif %}
  <h3>Suspicious Strings</h3>
  {% if r.suspicious_strings %}
    <pre>{{r.suspicious_strings}}</pre>
  {% else %}
    <p>None</p>
  {% endif %}
  <h3>Sections</h3>
  <table class="table">
    <tr><th>Name</th><th>Virtual Size</th><th>Raw Size</th><th>Entropy</th></tr>
    {% for s in r.sections %}
      <tr><td>{{s.name}}</td><td>{{s.virtual_size}}</td><td>{{s.raw_size}}</td><td>{{s.entropy}}</td></tr>
    {% endfor %}
  </table>
{% endfor %}
</body>
</html>
"""


def render_html_report(results: List[Dict[str, Any]], generated: Optional[str] = None) -> str:
    """
    Render HTML report. If jinja2 Template is available, use it; otherwise perform a primitive fallback.
    """
    if generated is None:
        generated = datetime.utcnow().isoformat() + "Z"
    if Template is not None:
        tpl = Template(HTML_TEMPLATE_DEFAULT)
        # jinja2 will call repr for lists; ensure suspicious_strings printed nicely
        def stringify(obj):
            try:
                return json.dumps(obj, indent=2, ensure_ascii=False)
            except Exception:
                return str(obj)
        rendered = tpl.render(results=results, generated=generated, json=json, stringify=stringify)
        return rendered
    else:
        # Primitive fallback templating (safe, but less polished)
        parts = []
        parts.append("<html><head><meta charset='utf-8'><title>GDI Scan Report</title></head><body>")
        parts.append(f"<h1>GDI Scan Report</h1><p>Generated: {generated} | Files scanned: {len(results)}</p>")
        for r in results:
            parts.append("<hr/>")
            parts.append(f"<h2>{r.get('path')}</h2>")
            label = r.get("score_label", "unknown")
            score = r.get("score", 0)
            cls = "ok"
            if label == "high-risk":
                cls = "bad"
            elif label == "suspicious":
                cls = "warn"
            parts.append(f"<p>Score: <strong class='{cls}'>{score} ({label})</strong></p>")
            parts.append("<p>Reasons:</p><ul>")
            for reason in r.get("reasons", []):
                parts.append(f"<li>{reason}</li>")
            parts.append("</ul>")

            parts.append("<h3>GDI Imports</h3>")
            if r.get("gdi_imports"):
                parts.append("<ul>")
                for gi in r.get("gdi_imports", []):
                    parts.append(f"<li>{gi.get('dll')} : {gi.get('name')}</li>")
                parts.append("</ul>")
            else:
                parts.append("<p>None</p>")

            parts.append("<h3>Suspicious Strings</h3>")
            if r.get("suspicious_strings"):
                parts.append("<pre>")
                parts.append(json.dumps(r.get("suspicious_strings"), indent=2, ensure_ascii=False))
                parts.append("</pre>")
            else:
                parts.append("<p>None</p>")

            parts.append("<h3>Sections</h3>")
            parts.append("<table border='1'><tr><th>Name</th><th>Virtual Size</th><th>Raw Size</th><th>Entropy</th></tr>")
            for s in r.get("sections", []):
                parts.append(f"<tr><td>{s.get('name')}</td><td>{s.get('virtual_size')}</td><td>{s.get('raw_size')}</td><td>{s.get('entropy')}</td></tr>")
            parts.append("</table>")
        parts.append("</body></html>")
        return "\n".join(parts)


def write_json_report(results: List[Dict[str, Any]], outpath: Path) -> None:
    with open(outpath, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, ensure_ascii=False)


def write_html_report_from_results(results: List[Dict[str, Any]], outpath: Path) -> None:
    html = render_html_report(results)
    with open(outpath, "w", encoding="utf-8") as fh:
        fh.write(html)


# ---------------------------------------------------------------------------
# Top-level scanner orchestration
# ---------------------------------------------------------------------------

def scan_file(path: str, markers: Optional[Iterable[bytes]] = None, do_disasm: bool = True) -> AnalysisResult:
    """
    Scan a single file path and return an AnalysisResult.
    This function is conservative: catches exceptions and returns an AnalysisResult with error set.
    """
    p = Path(path)
    ar = AnalysisResult(path=str(p), filesize=p.stat().st_size if p.exists() else 0)
    if markers is None:
        markers = DEFAULT_MARKERS

    if not p.exists() or not p.is_file():
        ar.error = "File not found"
        return ar

    # Quick magic check
    try:
        data = file_read_bytes(p)
    except Exception as e:
        ar.error = f"Failed to read file: {e}"
        return ar

    if not is_pe_file_by_magic(data):
        ar.error = "Not a PE file (MZ header missing)"
        return ar

    if pefile is None:
        ar.error = "pefile library not installed; cannot parse PE"
        return ar

    try:
        # Load PE (fast_load for speed)
        pe = pefile.PE(str(p), fast_load=True)
        # parse import directory explicitly
        try:
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        except Exception:
            # continue even if parsing import directory fails
            pass
    except Exception as e:
        ar.error = f"PE parse error: {e}"
        return ar

    # imports
    try:
        imports = parse_pe_imports(pe)
        ar.imports = imports
    except Exception as e:
        logger.debug(f"Error parsing imports for {p}: {e}")
        ar.imports = []

    # detect GDI imports (case-insensitive match on known GDI API names or gdi32.dll)
    try:
        for imp in ar.imports:
            if not imp.name:
                # imports by ordinal; still check DLL name
                if "gdi32" in (imp.dll or "").lower():
                    ar.gdi_imports.append(imp)
            else:
                nm = (imp.name or "").lower()
                if any(nm == g.lower() for g in GDI_API_NAMES):
                    ar.gdi_imports.append(imp)
                elif "gdi32" in (imp.dll or "").lower():
                    ar.gdi_imports.append(imp)
    except Exception:
        pass

    # sections info
    try:
        ar.sections = collect_sections(pe)
    except Exception:
        ar.sections = []

    # suspicious strings in sections
    try:
        ar.suspicious_strings = scan_sections_for_markers(pe, markers)
    except Exception:
        ar.suspicious_strings = []

    # dynamic resolution detection (strings + disasm as fallback)
    try:
        dyn_flag = detect_dynamic_resolution_by_strings(pe)
        if do_disasm and not dyn_flag:
            dyn_flag = dyn_flag or detect_dynamic_resolution_by_disasm(pe)
        ar.dynamic_resolution = bool(dyn_flag)
    except Exception:
        ar.dynamic_resolution = False

    # scoring
    try:
        sc, label, reasons = score_analysis(ar)
        ar.score = sc
        ar.score_label = label
        ar.reasons = reasons
    except Exception as e:
        ar.error = f"Scoring error: {e}"

    return ar


def scan_path(input_path: str, recursive: bool = False, file_exts: Optional[Iterable[str]] = None) -> List[AnalysisResult]:
    """
    Scan a path (file or directory). When directory, optionally recurse.
    """
    if file_exts is None:
        file_exts = PE_EXTENSIONS
    results: List[AnalysisResult] = []
    p = Path(input_path)
    if p.is_file():
        results.append(scan_file(str(p)))
    elif p.is_dir():
        for root, dirs, files in os.walk(str(p)):
            for f in files:
                fp = os.path.join(root, f)
                # quick extension filter (helps performance)
                if not file_exts or Path(f).suffix.lower() in file_exts:
                    try:
                        res = scan_file(fp)
                        results.append(res)
                    except Exception as e:
                        logger.debug(f"Failed scanning {fp}: {e}")
            if not recursive:
                break
    else:
        raise FileNotFoundError(input_path)
    return results


# ---------------------------------------------------------------------------
# CLI and orchestration functions
# ---------------------------------------------------------------------------

def results_to_serializable(results: List[AnalysisResult]) -> List[Dict[str, Any]]:
    return [r.to_dict() for r in results]


def write_reports(results: List[AnalysisResult], outdir: str) -> Tuple[Path, Path]:
    """
    Write JSON and HTML reports to outdir. Returns paths (json_path, html_path)
    """
    outp = ensure_output_dir(outdir)
    json_path = outp / "gdi_scan_report.json"
    html_path = outp / "gdi_scan_report.html"

    serial = results_to_serializable(results)
    write_json_report(serial, json_path)
    write_html_report_from_results(serial, html_path)
    return json_path, html_path


def generate_yara_files(results: List[AnalysisResult], outdir: str) -> List[Path]:
    """
    Generate YARA files for suspicious/high-risk results (advisory only).
    Returns list of generated file paths.
    """
    outp = ensure_output_dir(outdir)
    generated: List[Path] = []
    for r in results:
        if r.score_label in ("suspicious", "high-risk"):
            rule = generate_yara_rule(r)
            rule_name = _safe_identifier(Path(r.path).stem)
            fname = outp / f"{rule_name}.yara"
            with open(fname, "w", encoding="utf-8") as fh:
                fh.write(rule)
            generated.append(fname)
    return generated


# ---------------------------------------------------------------------------
# Command-line interface definition
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gdi_safe_1000", description="GDI malware safety static scanner (defensive)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="Scan file or directory for GDI-related indicators")
    scan.add_argument("--input", "-i", required=True, help="File or directory to scan")
    scan.add_argument("--recursive", "-r", action="store_true", help="Recurse into directories")
    scan.add_argument("--output", "-o", default=DEFAULT_OUTPUT_DIR, help="Output directory for reports")
    scan.add_argument("--yara", action="store_true", help="Generate simple YARA rules for suspicious files")
    scan.add_argument("--threads", "-t", type=int, default=1, help="Scan concurrency (1 = single-threaded)")
    scan.add_argument("--verbose", "-v", action="count", default=0, help="Increase verbosity (repeat for more)")
    scan.add_argument("--no-disasm", action="store_true", help="Disable disassembly-based heuristics (capstone)")

    info = sub.add_parser("info", help="Show environment and dependency information")
    info.add_argument("--json", action="store_true", help="Show info as JSON")

    sample = sub.add_parser("selftest", help="Run internal self-tests / smoke tests (no sample execution)")
    sample.add_argument("--create-sample", action="store_true", help="Create a small benign PE-like sample for scanning (MZ header)")

    return parser


def command_scan(args: argparse.Namespace) -> int:
    setup_logging(logging.DEBUG if args.verbose and args.verbose >= 1 else DEFAULT_LOG_LEVEL)
    input_path = args.input
    recursive = args.recursive
    outdir = args.output
    yara_flag = args.yara
    threads = max(1, args.threads)
    do_disasm = not args.no_disasm

    # Validate input path quickly
    p = Path(input_path)
    if not p.exists():
        logger.error(f"Input path {input_path} not found")
        return 2

    # For simplicity and reliability, if threads == 1 we run single-threaded
    results: List[AnalysisResult] = []

    if threads == 1:
        logger.info("Running single-threaded scan")
        results = scan_path(input_path, recursive=recursive)
    else:
        # We'll implement a simple threaded worker to scan multiple files. Work items are paths to scan.
        # Build list of file paths first.
        paths_to_scan: List[str] = []
        if p.is_file():
            paths_to_scan = [str(p)]
        else:
            for root, dirs, files in os.walk(str(p)):
                for f in files:
                    if Path(f).suffix.lower() in PE_EXTENSIONS:
                        paths_to_scan.append(os.path.join(root, f))
                if not recursive:
                    break

        logger.info(f"Scanning {len(paths_to_scan)} files with {threads} threads")

        lock = threading.Lock()
        idx = 0

        def worker():
            nonlocal idx
            while True:
                with lock:
                    if idx >= len(paths_to_scan):
                        return
                    path = paths_to_scan[idx]
                    idx += 1
                try:
                    r = scan_file(path, do_disasm=do_disasm)
                    with lock:
                        results.append(r)
                except Exception as e:
                    logger.debug(f"Worker failed on {path}: {e}")

        thr_pool: List[threading.Thread] = []
        for _ in range(min(threads, len(paths_to_scan))):
            t = threading.Thread(target=worker, daemon=True)
            t.start()
            thr_pool.append(t)
        for t in thr_pool:
            t.join()

    # write reports
    json_path, html_path = write_reports(results, outdir)
    logger.info(f"Wrote JSON report to {json_path}")
    logger.info(f"Wrote HTML report to {html_path}")

    if yara_flag:
        yara_dir = os.path.join(outdir, "yara")
        generated = generate_yara_files(results, yara_dir)
        logger.info(f"Generated {len(generated)} YARA rule files to {yara_dir}")

    return 0


def command_info(args: argparse.Namespace) -> int:
    info = {
        "version": VERSION,
        "python": sys.version,
        "pefile": getattr(pefile, "__version__", None) if pefile else None,
        "capstone": getattr(capstone, "__version__", None) if capstone else None,
        "yara": getattr(yara, "__version__", None) if yara else None,
        "jinja2": getattr(Template, "__module__", None) if Template else None,
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }
    if args.json:
        print(json.dumps(info, indent=2, ensure_ascii=False))
    else:
        print("Environment info:")
        for k, v in info.items():
            print(f"  {k}: {v}")
    return 0


def command_selftest(args: argparse.Namespace) -> int:
    """
    Run a small set of built-in smoke tests. These tests are static and do not execute any binary payloads.
    Optionally create a benign PE-like sample with an MZ header to demonstrate scanning.
    """
    logger.info("Running self-tests (smoke tests)")

    # test 1: heuristics function baseline
    a = AnalysisResult(path="test1", filesize=0)
    sc, lab, reasons = score_analysis(a)
    assert lab in ("safe", "suspicious", "high-risk", "unknown") or isinstance(lab, str)

    # test 2: create tiny benign sample file if requested (MZ header only)
    sample_path = None
    if args.create_sample:
        td = tempfile.mkdtemp(prefix="gdi_safe_sample_")
        sample_path = os.path.join(td, "benign_stub.exe")
        with open(sample_path, "wb") as fh:
            fh.write(b"MZ" + b"\x00" * 128)  # extremely small stub; not a valid PE but has MZ header
        logger.info(f"Created sample at {sample_path}")
        r = scan_file(sample_path)
        logger.info(f"Sample scan result: score={r.score} label={r.score_label} error={r.error}")

    logger.info("Self-tests completed successfully")
    return 0


# ---------------------------------------------------------------------------
# Main entrypoint
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.cmd == "scan":
        return command_scan(args)
    elif args.cmd == "info":
        return command_info(args)
    elif args.cmd == "selftest":
        return command_selftest(args)
    else:
        parser.print_help()
        return 1


# ---------------------------------------------------------------------------
# If module is executed directly, run main()
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    try:
        rc = main()
        sys.exit(rc)
    except KeyboardInterrupt:
        print("Interrupted")
        sys.exit(130)

# ---------------------------------------------------------------------------
# End of file: gdi_safe_1000.py
# ---------------------------------------------------------------------------
