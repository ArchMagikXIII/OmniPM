"""Rolling-release model for OmniOS.

OmniOS is a rolling-release distribution: there are no versioned
releases, generations or snapshots to "upgrade" between. Every package
is continuously updated to the newest version available in the signed
repos (`omni update` / `omni upgrade` alias). This module is the single
source of truth for that model.
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Any, Dict, Optional

ROLLING_REL = Path("etc/omni/rolling.json")
REPO_NAME = "main"

def rolling_state_path(root: Path = Path("/")) -> Path:
    return Path(root) / ROLLING_REL

def load_rolling_state(root: Path = Path("/")) -> Optional[Dict[str, Any]]:
    p = rolling_state_path(root)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None

def record_rolling_update(root: Path, *, packages: int, kernel_from: str = "", kernel_to: str = "") -> Dict[str, Any]:
    """Record a completed rolling update (replaces generation state)."""
    from datetime import datetime, timezone
    import tempfile, os
    p = rolling_state_path(root)
    prev = load_rolling_state(root) or {}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    state: Dict[str, Any] = {
        "model": "rolling",
        "repo": REPO_NAME,
        "last_update": now,
        "updates_run": int(prev.get("updates_run") or 0) + 1,
        "last_packages": int(packages),
        "kernel": kernel_to or prev.get("kernel", ""),
        "kernel_from": kernel_from or prev.get("kernel", ""),
        "previous_update": prev.get("last_update"),
    }
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=p.name+".", suffix=".tmp", dir=str(p.parent))
        os.close(fd)
        Path(tmp).write_text(json.dumps(state, indent=2, sort_keys=True)+"\n", encoding="utf-8")
        os.chmod(tmp, 0o644); os.replace(tmp, p)
    except OSError:
        pass
    return state

def is_rolling(root: Path = Path("/")) -> bool:
    st = load_rolling_state(root)
    return bool(st and st.get("model") == "rolling")
