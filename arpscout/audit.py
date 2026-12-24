import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def append_audit(path: str, event: dict) -> None:
    audit = Path(path)
    audit.parent.mkdir(parents=True, exist_ok=True)
    with audit.open("a", encoding="utf-8") as fh:
        record = {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"), **event}
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        fh.flush()
