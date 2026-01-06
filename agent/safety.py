# -*- coding: utf-8 -*-
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Dict, Tuple, List

def _normalize_cmd(cmd: str) -> str:
    cmd = cmd.strip()
    cmd = re.sub(r"\s+", " ", cmd)
    return cmd

def _digest(text: str, limit: int = 8192) -> str:
    if text is None:
        text = ""
    text = text[:limit]
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:16]


@dataclass
class CommandAttempt:
    count: int = 0
    fail_count: int = 0
    last_exit: int = 0
    last_combined_digest: str = ""
    identical_streak: int = 0


class RepeatBlocker:
    """Blocks low-value loops: repeated failing commands or identical output streak."""
    def __init__(self) -> None:
        self._seen: Dict[str, CommandAttempt] = {}

    def precheck(self, command: str, *, max_fail_repeats: int, max_identical_streak: int,
                 semantic_dedup: bool = True) -> Tuple[bool, str]:
        norm = _normalize_cmd(command)
        a = self._seen.get(norm)

        if a:
            if a.last_exit != 0 and a.fail_count >= max_fail_repeats:
                return False, f"命令已失败 {a.fail_count} 次，请换其他方法"
            if a.identical_streak >= max_identical_streak:
                return False, f"命令输出未变化（{a.identical_streak} 次），请换其他方法"

        return True, ""

    def update(self, command: str, *, exit_code: int, stdout: str, stderr: str) -> None:
        norm = _normalize_cmd(command)
        a = self._seen.get(norm, CommandAttempt())
        a.count += 1
        if int(exit_code) != 0:
            a.fail_count += 1
        a.last_exit = int(exit_code)

        comb = f"exit={exit_code}\nOUT\n{stdout}\nERR\n{stderr}"
        d = _digest(comb)
        if a.last_combined_digest and a.last_combined_digest == d:
            a.identical_streak += 1
        else:
            a.identical_streak = 0
        a.last_combined_digest = d
        self._seen[norm] = a

    def summarize(self, max_items: int = 12) -> str:
        items = []
        for cmd, a in list(self._seen.items())[-max_items:]:
            short_cmd = cmd[:80] + "..." if len(cmd) > 80 else cmd
            status = "✓" if a.last_exit == 0 else "✗"
            items.append(f"- [{status}] {short_cmd} (执行{a.count}次)")
        return "\n".join(items)


# --- Command guard (avoid output/time explosions) ---

_TSHARK_RE = re.compile(r"\btshark\b")
_STRINGS_RE = re.compile(r"\bstrings\b")

def guard_command(command: str) -> Tuple[str, List[str]]:
    """Add safety limits to potentially dangerous commands."""
    cmd = command.strip()
    notes: List[str] = []
    if not cmd:
        return cmd, notes

    # tshark reading a file without -c tends to explode
    if _TSHARK_RE.search(cmd) and re.search(r"\s-r\s+\S+", cmd):
        has_count = bool(re.search(r"\s-c\s+\d+", cmd))
        has_stats = bool(re.search(r"\s-z\s+\S+", cmd))
        if (not has_count) and (not has_stats):
            cmd = cmd + " -c 500"
            notes.append("已为 tshark 自动添加 -c 500")

    # strings on large files
    if _STRINGS_RE.search(cmd) and "|" not in cmd:
        cmd = cmd + " | head -n 200"
        notes.append("已为 strings 自动添加 '| head -n 200'")

    return cmd, notes
