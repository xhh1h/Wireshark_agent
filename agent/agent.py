# -*- coding: utf-8 -*-
from __future__ import annotations

import json
from typing import Any, Optional

from .planner import Planner
from .session import RunSession
from .state import AgentConfig, StepRecord


def _safe_json(obj: Any) -> str:
    try:
        return json.dumps(obj, ensure_ascii=False, indent=2)
    except Exception:
        return str(obj)


def _pick_best_answer(session: RunSession, llm_answer: str | None) -> str:
    if session.flags:
        return sorted(session.flags, key=lambda s: (len(s), s))[0]
    if llm_answer:
        return llm_answer.strip()
    return "(未找到答案：请检查日志并手动继续分析)"


class SandboxAgent:
    """Generic CTF agent - purely LLM-driven, no hardcoded pipelines.

    The agent follows a reasoning-based approach:
    1. Analyze task description to determine challenge type
    2. Explore the environment and files
    3. Form hypotheses about the solution
    4. Test hypotheses by running commands and writing scripts
    5. Iterate until flag is found
    """

    def __init__(self, *, sandbox, planner: Planner, config: AgentConfig) -> None:
        self.sandbox = sandbox
        self.planner = planner
        self.config = config

    def solve(self, task: str) -> str:
        session = RunSession(sandbox=self.sandbox, config=self.config)
        session.log("[agent] bootstrap...")
        session.bootstrap()

        # Pure LLM-driven loop - no hardcoded pipelines
        llm_answer: Optional[str] = None
        step_base = (max((r.step for r in session.history), default=0) + 1)

        for i in range(self.config.max_steps):
            step = step_base + i
            if session.flags:
                break

            ctx = session.build_context(task=task)
            try:
                act = self.planner.next_action(task=task, context=ctx)
            except Exception as e:
                session.note(f"planner 失败：{e}")
                break

            # Handle both Action dataclass and dict
            if hasattr(act, 'action'):
                a = str(act.action or "").upper()
                # Get the appropriate field based on action type
                if a == "RUN":
                    content = getattr(act, 'command', None)
                elif a == "READ":
                    content = getattr(act, 'path', None)
                elif a == "WRITE":
                    content = {"path": getattr(act, 'path', ''), "content": getattr(act, 'content', '')}
                elif a == "PY":
                    content = getattr(act, 'code', None)
                elif a == "ANSWER":
                    content = getattr(act, 'answer', None)
                elif a == "THINK":
                    content = getattr(act, 'content', None)
                else:
                    content = None
            else:
                a = str(act.get("action", "")).upper()
                content = act.get("command") or act.get("path") or act.get("code") or act.get("answer") or act.get("content")
                if a == "WRITE":
                    content = {"path": act.get("path", ""), "content": act.get("content", "")}

            session.log(f"\n[step {step}] action={a}")

            if a == "THINK":
                think_content = str(content or "")
                session.note(think_content)
                session.record(StepRecord(step=step, action="THINK", input={"note": think_content}, result={}))
                continue

            if a == "RUN":
                cmd = str(content or "")
                session.run(step=step, command=cmd)
                continue

            if a == "READ":
                path = str(content or "")
                session.read(step=step, path=path)
                continue

            if a == "WRITE":
                if isinstance(content, dict):
                    path = str(content.get("path", ""))
                    write_content = str(content.get("content", ""))
                    session.write(step=step, path=path, content=write_content)
                else:
                    session.note("WRITE 需要 path 和 content")
                continue

            if a == "PY":
                code = str(content or "")
                session.py(step=step, code=code, timeout_s=120)
                continue

            if a == "ANSWER":
                llm_answer = str(content or "").strip()
                break

            # unknown action
            session.note(f"未知 action: {a}")

        final = _pick_best_answer(session, llm_answer)
        session.export_logs(task=task, answer=final)
        return final + f"\n\n[log] workspace/.agent_run/{session.run_id}/history.md"
