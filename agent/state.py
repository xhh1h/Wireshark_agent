# -*- coding: utf-8 -*-
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ActionType = Literal["RUN", "READ", "WRITE", "PY", "ANSWER", "THINK"]

@dataclass
class ExecResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    duration_s: float

@dataclass
class StepRecord:
    step: int
    action: ActionType
    input: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] = field(default_factory=dict)

@dataclass
class AgentConfig:
    max_steps: int = 50
    max_context_chars: int = 50000  # Increased for more pre-analysis content
    show_live_logs: bool = True

    # Auto flag extraction
    auto_flag_extract: bool = True
    max_flags: int = 30

    # Safety
    command_guard: bool = True
    max_fail_repeats: int = 2
    max_identical_streak: int = 3
    semantic_dedup: bool = True

    # Logging
    save_step_outputs: bool = True
    max_log_bytes_per_step: int = 1_000_000
    stdout_preview_chars: int = 15_000  # Increased for more output visibility
    stderr_preview_chars: int = 8_000
