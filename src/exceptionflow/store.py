"""File-backed registry + tamper-evident (hash-chained) audit log."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import ExceptionRequest

GENESIS = "0" * 64


def _digest(entry: Dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Store:
    def __init__(self, root: str | os.PathLike):
        self.root = Path(root)
        self.registry_path = self.root / "registry.json"
        self.audit_path = self.root / "audit.jsonl"
        self.requests: Dict[str, ExceptionRequest] = {}
        self.seq = 0
        self.root.mkdir(parents=True, exist_ok=True)
        if self.registry_path.exists():
            data = json.loads(self.registry_path.read_text(encoding="utf-8"))
            self.seq = data.get("seq", 0)
            self.requests = {k: ExceptionRequest.from_dict(v) for k, v in data["requests"].items()}

    # ---- registry -------------------------------------------------------
    def next_id(self, year: int) -> str:
        self.seq += 1
        return f"EXC-{year}-{self.seq:04d}"

    def save(self) -> None:
        payload = {"seq": self.seq, "requests": {k: v.to_dict() for k, v in self.requests.items()}}
        fd, tmp = tempfile.mkstemp(dir=self.root, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
        os.replace(tmp, self.registry_path)

    # ---- audit ----------------------------------------------------------
    def audit_entries(self) -> List[Dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        return [json.loads(l) for l in self.audit_path.read_text(encoding="utf-8").splitlines() if l.strip()]

    def audit(self, ts: str, actor: str, action: str, request_id: Optional[str],
              details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        entries = self.audit_entries()
        prev = entries[-1]["hash"] if entries else GENESIS
        entry = {"seq": len(entries) + 1, "ts": ts, "actor": actor, "action": action,
                 "request_id": request_id, "details": details or {}, "prev": prev}
        entry["hash"] = _digest(entry)
        with self.audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify_audit(self) -> Tuple[bool, str]:
        prev = GENESIS
        for i, e in enumerate(self.audit_entries(), 1):
            if e["seq"] != i:
                return False, f"sequence gap at entry {i}"
            if e["prev"] != prev:
                return False, f"broken chain at entry {i}"
            if _digest(e) != e["hash"]:
                return False, f"entry {i} was modified"
            prev = e["hash"]
        return True, f"audit chain intact ({self.seq_entries()} entries)"

    def seq_entries(self) -> int:
        return len(self.audit_entries())
