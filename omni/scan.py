"""Heuristic suspicious-code scanning for packages installed from outside source.

Almost everything OmniPM installs is converted or built from an outside
source (AUR PKGBUILDs, Debian maintainer scripts, RPM scriptlets, native
.INSTALL bodies). None of that code is signed by OmniOS, so before it runs
we scan the script text with static heuristics and show the user a risk
report. The user's proceed/abort decision is recorded in a local feedback
store; rules the user repeatedly approves become learned-benign (their
weight decays), rules the user aborts on become learned-suspicious
(their weight grows). This is training step one: a transparent, local,
inspectable loop -- no ML, no network, no telemetry.

Scoring: each finding has a base weight by severity (critical 40, high 20,
medium 8, low 3). Learned adjustments scale weights within [0.25x, 3x].
Total >= 60 -> high, >= 25 -> medium, > 0 -> low, else clean.

Files:
- feedback: ~/.local/share/omnipkg/scan-feedback.jsonl (append-only)
- tuning:   ~/.config/omnipkg/scan.json (optional rule weight overrides,
  per-rule ignore list, threshold overrides)
"""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class ScanFinding:
    rule_id: str
    severity: str
    message: str
    line_no: int = 0
    snippet: str = ""
    weight: float = 0.0


@dataclass
class ScanReport:
    target: str
    findings: List[ScanFinding] = field(default_factory=list)
    score: float = 0.0
    level: str = "clean"

    @property
    def clean(self) -> bool:
        return not self.findings


_SEVERITY_WEIGHT = {"critical": 40.0, "high": 20.0, "medium": 8.0, "low": 3.0}


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    severity: str
    message: str
    pattern: re.Pattern


_RULES: List[_Rule] = [
    _Rule("remote-shell-pipe", "critical", "pipes a remote download straight into a shell",
          re.compile(r"(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba)?sh\b")),
    _Rule("eval-dynamic", "critical", "eval on non-literal input (dynamic code execution)",
          re.compile(r"\beval\s+[\"']?\$")),
    _Rule("base64-decode-exec", "critical", "decodes base64 (obfuscated payload delivery)",
          re.compile(r"base64\s+(-d|--decode)")),
    _Rule("reverse-shell", "critical", "looks like a reverse shell (bash /dev/tcp)",
          re.compile(r"/dev/tcp/\S+/\d+")),
    _Rule("write-shadow-or-passwd", "critical", "writes to /etc/shadow or /etc/passwd",
          re.compile(r">\s*/etc/(shadow|passwd)\b|\btee\b[^\n]*/etc/(shadow|passwd)")),
    _Rule("rm-root", "critical", "recursive delete at filesystem root or home",
          re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(/|~|\$HOME)(\s|$)")),
    _Rule("sudo-shell", "high", "invokes an interactive shell through sudo",
          re.compile(r"\bsudo\s+(-[a-zA-Z]\s+)*(/bin/)?(ba)?sh\b")),
    _Rule("chmod-777", "high", "world-writable permissions (chmod 777 / a+rwx)",
          re.compile(r"\bchmod\b[^\n]*(\b777\b|a\+rwx|o\+w)")),
    _Rule("authorized-keys-write", "high", "modifies SSH authorized_keys",
          re.compile(r"authorized_keys")),
    _Rule("crontab-write", "high", "installs cron jobs (persistence mechanism)",
          re.compile(r"\bcrontab\b|/etc/cron\.")),
    _Rule("download-then-exec", "high", "downloads a file and executes it in the same script",
          re.compile(r"(curl|wget)\b[^\n]*(-o|-O|--output)\b[^\n]*(\n[^\n]*)?(chmod\s+\+?x|bash\s|sh\s)")),
    _Rule("dd-to-device", "high", "raw disk write (dd to a device)",
          re.compile(r"\bdd\b[^\n]*\bof=/dev/")),
    _Rule("history-wipe", "high", "attempts to wipe shell history / auth logs (anti-forensics)",
          re.compile(r"(history\s+-c|>|>>\s*)[^\n]*(\.bash_history|\.zsh_history|/var/log/auth\.log|/var/log/secure)")),
    _Rule("systemd-persistence", "medium", "writes systemd units (persistence mechanism)",
          re.compile(r"/etc/systemd/system/|systemctl\s+(enable|start)\s")),
    _Rule("curl-insecure", "medium", "download with TLS verification disabled (curl -k / wget --no-check-certificate)",
          re.compile(r"(curl\b[^\n]*\s-k\b|wget\b[^\n]*--no-check-certificate)")),
    _Rule("hidden-dir-write", "medium", "writes into a hidden dot-directory",
          re.compile(r">\s*~/\.")),
    _Rule("process-kill-broad", "medium", "kills processes broadly (pkill/killall by signal)",
          re.compile(r"\b(pkill|killall)\s+-[a-zA-Z0-9]+")),
    _Rule("sudo-in-scriptlet", "medium", "uses sudo inside an install scriptlet",
          re.compile(r"\bsudo\b")),
    _Rule("telnet-or-nc-raw", "medium", "raw TCP via nc/telnet",
          re.compile(r"\b(nc|netcat|telnet)\s+\S+\s+\d+")),
    _Rule("printf-redirect-etc", "medium", "writes into /etc (system configuration)",
          re.compile(r"(>|tee\b[^\n]*|cp\b[^\n]*|install\b[^\n]*)\s*/etc/")),
    _Rule("http-download", "low", "plain-http download (no TLS)",
          re.compile(r"(curl|wget)\b[^\n]*http://")),
    _Rule("network-listen", "low", "opens a listening socket / network service",
          re.compile(r"\b(nc|netcat|socat)\b[^\n]*(-l\b|--listen)")),
]


def feedback_path() -> Path:
    override = os.environ.get("OMNI_SCAN_FEEDBACK")
    if override:
        return Path(override)
    return Path(os.path.expanduser("~/.local/share/omnipkg/scan-feedback.jsonl"))


def config_path() -> Path:
    return Path(os.path.expanduser("~/.config/omnipkg/scan.json"))


def load_config() -> Dict[str, Any]:
    p = config_path()
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _load_feedback() -> List[Dict[str, Any]]:
    p = feedback_path()
    rows: List[Dict[str, Any]] = []
    try:
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return rows
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def record_decision(
    target: str,
    report: ScanReport,
    decision: str,
    *,
    path: Optional[Path] = None,
) -> None:
    """Append one feedback row (proceed|abort|bypassed). Never raises."""
    row = {
        "ts": int(time.time()),
        "target": target,
        "decision": decision,
        "score": round(report.score, 1),
        "level": report.level,
        "rules": sorted({f.rule_id for f in report.findings}),
    }
    p = path or feedback_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
    except OSError:
        pass


def learned_multipliers() -> Dict[str, float]:
    """Per-rule multipliers from recorded decisions.

    Proceed decays a rule (x0.85, floor 0.25); abort grows it (x1.35,
    cap 3.0). Bypassed (--yes, unreviewed) rows do not train.
    """
    mult: Dict[str, float] = {}
    for row in _load_feedback():
        decision = str(row.get("decision") or "")
        if decision not in ("proceed", "abort"):
            continue
        for rule_id in row.get("rules") or []:
            cur = mult.get(rule_id, 1.0)
            if decision == "proceed":
                cur *= 0.85
            else:
                cur *= 1.35
            mult[rule_id] = min(3.0, max(0.25, cur))
    return mult


def _level_for(score: float, cfg: Dict[str, Any]) -> str:
    thresholds = cfg.get("thresholds") or {}
    high = float(thresholds.get("high", 60))
    medium = float(thresholds.get("medium", 25))
    if score >= high:
        return "high"
    if score >= medium:
        return "medium"
    if score > 0:
        return "low"
    return "clean"


def scan_text(text: str, target: str = "package", *, use_learning: bool = True) -> ScanReport:
    """Scan shell-script text; findings carry learned-adjusted weights."""
    cfg = load_config()
    ignore = set(cfg.get("ignore_rules") or [])
    overrides = cfg.get("rule_weights") or {}
    mult = learned_multipliers() if use_learning else {}
    findings: List[ScanFinding] = []
    lines = (text or "").splitlines()
    for rule in _RULES:
        if rule.rule_id in ignore:
            continue
        base = float(overrides.get(rule.rule_id, _SEVERITY_WEIGHT[rule.severity]))
        weight = base * mult.get(rule.rule_id, 1.0)
        for i, line in enumerate(lines, 1):
            if rule.pattern.search(line):
                findings.append(ScanFinding(
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    message=rule.message,
                    line_no=i,
                    snippet=line.strip()[:160],
                    weight=round(weight, 2),
                ))
                break
    score = sum(f.weight for f in findings)
    return ScanReport(target=target, findings=findings, score=score, level=_level_for(score, cfg))


def scan_files(files: Dict[str, str], target: str = "package") -> ScanReport:
    """Scan several named texts (PKGBUILD + .install); merge by rule."""
    cfg = load_config()
    merged: List[ScanFinding] = []
    seen: set = set()
    for name, text in files.items():
        if not text:
            continue
        rep = scan_text(text, target=f"{target}:{name}")
        for f in rep.findings:
            if f.rule_id in seen:
                continue
            seen.add(f.rule_id)
            f.message = f"{f.message} [{name}:{f.line_no}]"
            merged.append(f)
    score = sum(f.weight for f in merged)
    return ScanReport(target=target, findings=merged, score=score, level=_level_for(score, cfg))


_LEVEL_LABEL = {"clean": "clean", "low": "LOW", "medium": "MEDIUM", "high": "HIGH"}


def format_report(report: ScanReport) -> List[str]:
    lines = [f"[omni] Scan of {report.target}: {_LEVEL_LABEL.get(report.level, report.level)} risk (score {report.score:.1f})"]
    if not report.findings:
        lines.append("[omni] No suspicious patterns found.")
        return lines
    for f in sorted(report.findings, key=lambda x: -x.weight):
        where = f" line {f.line_no}:" if f.line_no else ""
        lines.append(f"  [{f.severity}] {f.message}{where} {f.snippet}")
    lines.append("[omni] Findings are heuristics, not verdicts: legitimate packages can trip them.")
    return lines


def scan_summary() -> Dict[str, Any]:
    """Aggregate feedback stats (for tuning/inspection)."""
    rows = _load_feedback()
    by_rule: Dict[str, Dict[str, int]] = {}
    decisions = {"proceed": 0, "abort": 0, "bypassed": 0}
    for row in rows:
        d = str(row.get("decision") or "")
        if d in decisions:
            decisions[d] += 1
        for rule_id in row.get("rules") or []:
            e = by_rule.setdefault(rule_id, {"proceed": 0, "abort": 0})
            if d in e:
                e[d] += 1
    return {
        "total_decisions": len(rows),
        "decisions": decisions,
        "rules": by_rule,
        "learned_multipliers": {k: round(v, 3) for k, v in learned_multipliers().items()},
        "feedback_file": str(feedback_path()),
    }
