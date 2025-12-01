# path: sentinel-xdr/core/ingestion.py
from pathlib import Path
from typing import Iterable


def read_log_file(path: str | Path) -> Iterable[str]:
    """Simple file reader. Later you can add remote / multi-source ingestion."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Log file not found: {p}")
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if line.strip():
                yield line.rstrip("\n")
