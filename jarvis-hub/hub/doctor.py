"""Read-only hardware and setup check. Recommends a local model and can write models.yaml.

Reads: GPU name and VRAM (nvidia-smi, or Windows video controller names), system RAM,
whether Ollama answers on localhost, and whether API key environment variables exist.
It never reads or prints the value of any key. It changes nothing unless --write is given.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import urllib.request
from pathlib import Path

KEY_VARS = ("GEMINI_API_KEY", "ANTHROPIC_API_KEY")


def _run(argv: list[str]) -> str | None:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=10)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def gpus() -> list[dict]:
    out = _run(["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"])
    found = []
    if out:
        for line in out.strip().splitlines():
            name, _, mem = line.rpartition(",")
            found.append({"name": name.strip(), "vram_gb": round(float(mem) / 1024, 1)})
    if not found and os.name == "nt":                 # non-NVIDIA: names only, VRAM unknown
        out = _run(["powershell", "-NoProfile", "-Command",
                    "Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name"])
        for name in (out or "").splitlines():
            if name.strip():
                found.append({"name": name.strip(), "vram_gb": None})
    return found


def ram_gb() -> float | None:
    if os.name == "nt":
        class MEMSTAT(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        m = MEMSTAT(); m.dwLength = ctypes.sizeof(MEMSTAT)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
            return round(m.ullTotalPhys / 2**30, 1)
        return None
    try:
        kb = int(re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text()).group(1))
        return round(kb / 2**20, 1)
    except (OSError, AttributeError):
        return None


def ollama_models() -> list[str] | None:
    try:
        with urllib.request.urlopen("http://localhost:11434/api/tags", timeout=1) as r:
            return [m["name"] for m in json.load(r).get("models", [])]
    except Exception:
        return None


def recommend(vram_gb: float | None, ram: float | None) -> tuple[str, str]:
    """Rough tiers. A 4-bit model needs about 0.6 GB per billion parameters plus headroom."""
    if vram_gb:
        if vram_gb >= 12: return "qwen2.5:14b", f"{vram_gb} GB VRAM"
        if vram_gb >= 8:  return "qwen2.5:7b", f"{vram_gb} GB VRAM"
        if vram_gb >= 4:  return "qwen2.5:3b", f"{vram_gb} GB VRAM"
    if ram and ram >= 16:
        return "qwen2.5:3b", "no usable GPU memory; running on CPU with 16 GB+ RAM"
    return "qwen2.5:1.5b", "no usable GPU memory and limited RAM; small model on CPU"


def report() -> tuple[str, dict]:
    g, ram = gpus(), ram_gb()
    vram = max((x["vram_gb"] for x in g if x["vram_gb"]), default=None)
    model, why = recommend(vram, ram)
    ol = ollama_models()
    keys = {k: bool(os.environ.get(k)) for k in KEY_VARS}           # presence only
    lines = ["Jarvis hardware check (read-only)", ""]
    lines.append("GPU: " + (", ".join(f"{x['name']} ({x['vram_gb'] or 'VRAM unknown'} GB)" for x in g) or "none found"))
    lines.append(f"RAM: {ram} GB" if ram else "RAM: unknown")
    lines.append("Ollama: " + (f"running, models: {', '.join(ol) or 'none pulled'}" if ol is not None else "not running"))
    lines.append("API keys: " + ", ".join(f"{k}={'set' if v else 'missing'}" for k, v in keys.items()))
    lines.append("")
    lines.append(f"Recommended local model: {model}  ({why})")
    lines.append("Tiers are rough. If responses are slow or out of memory, switch to the next smaller model.")
    if not ol:
        lines.append(f"Next: install Ollama, then run: ollama pull {model}")
    return "\n".join(lines), {"model": model, "keys": keys}


def write_models(path: Path, model: str, force: bool = False) -> str:
    if path.exists() and not force:
        return f"{path.name} already exists; not overwritten (use --force to replace it)"
    path.write_text(
        "# Written by `python -m hub.cli doctor --write`. Keys come from environment variables.\n"
        "tiers:\n"
        "  local:\n"
        f"    model: ollama/{model}\n"
        "    api_base: http://localhost:11434\n"
        "  gemini:\n"
        "    model: gemini/gemini-2.5-flash\n"
        "  claude:\n"
        "    model: anthropic/claude-sonnet-5-5\n", encoding="utf-8")
    return f"wrote {path.name} with local model {model}"
