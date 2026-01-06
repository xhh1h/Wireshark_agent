#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import argparse
import os
import sys
import shutil
from pathlib import Path

from agent.agent import SandboxAgent
from agent.docker_executor import DockerSandbox
from agent.llm import OpenAICompatibleClient, NullLLMClient
from agent.planner import LLMPlanner, RulePlanner
from agent.state import AgentConfig

def _compose_task(title: str | None, desc: str | None, task: str | None, task_file: str | None) -> str:
    # Priority: explicit --task/--task-file > positional title+desc > stdin
    if task and task_file:
        raise SystemExit("只能使用 --task 或 --task-file 之一")
    if task:
        return task.strip()
    if task_file:
        p = Path(task_file)
        if not p.exists():
            raise SystemExit(f"找不到任务文件: {p}")
        return p.read_text(encoding="utf-8").strip()

    if title and desc:
        return f"【题目】{title}\n【描述】{desc}".strip()
    # If only one positional arg is provided, treat it as description.
    if title and not desc:
        return title.strip()
    if desc and not title:
        return desc.strip()

    data = sys.stdin.read().strip()
    if data:
        return data

    raise SystemExit('请提供：python run.py 题目名 "描述" 或使用 --task/--task-file 或 stdin 输入')

def _copy_inputs(inputs: list[str], workspace: Path) -> None:
    for src in inputs:
        sp = Path(src).expanduser().resolve()
        if not sp.exists():
            raise SystemExit(f"--inputs 找不到文件/目录: {sp}")
        dst = workspace / sp.name
        if sp.is_dir():
            if dst.exists():
                raise SystemExit(f"目标已存在，无法复制目录：{dst}")
            shutil.copytree(sp, dst)
        else:
            shutil.copy2(sp, dst)

def main() -> None:
    ap = argparse.ArgumentParser(description="Wireshark CTF Agent (Docker-only)")
    ap.add_argument("title", nargs="?", help="题目名/编号")
    ap.add_argument("desc", nargs="?", help="题目描述（用引号包裹）")

    ap.add_argument("--task", type=str, default=None, help="任务描述文本（覆盖 positional）")
    ap.add_argument("--task-file", type=str, default=None, help="任务描述文件路径")
    ap.add_argument("--inputs", nargs="*", default=[], help="把输入文件/目录复制进 workspace（可多个）")
    ap.add_argument("--workspace", type=str, default="./workspace", help="宿主机工作目录（挂载到容器 /workspace）")

    ap.add_argument("--image", type=str, default=os.getenv("SANDBOX_IMAGE", "wireshark-ctf-agent:latest"), help="Docker 镜像名")
    ap.add_argument("--allow-network", action="store_true", help="允许容器联网（默认禁网）")
    ap.add_argument("--writable-root", action="store_true", help="允许写容器根文件系统（默认只写 /workspace 与 /tmp）")

    ap.add_argument("--max-steps", type=int, default=45, help="最多迭代步数")
    ap.add_argument("--timeout", type=int, default=25, help="单步命令超时（秒）")
    ap.add_argument("--cpus", type=float, default=1.0, help="CPU 限制")
    ap.add_argument("--memory", type=str, default="1g", help="内存限制，如 512m/1g")
    ap.add_argument("--pids-limit", type=int, default=256, help="进程数限制")

    # LLM config (OpenAI-compatible)
    ap.add_argument("--llm-base-url", type=str, default=os.getenv("LLM_BASE_URL"), help="OpenAI-compatible base url")
    ap.add_argument("--llm-api-key", type=str, default=os.getenv("LLM_API_KEY"), help="API key")
    ap.add_argument("--llm-model", type=str, default=os.getenv("LLM_MODEL"), help="Model name")
    ap.add_argument("--temperature", type=float, default=0.2, help="LLM temperature (lower for more focused output)")
    ap.add_argument("--max-tokens", type=int, default=4000, help="LLM max_tokens (increased for longer scripts)")

    args = ap.parse_args()
    task = _compose_task(args.title, args.desc, args.task, args.task_file)

    workspace = Path(args.workspace).resolve()
    workspace.mkdir(parents=True, exist_ok=True)

    if args.inputs:
        _copy_inputs(args.inputs, workspace)

    sandbox = DockerSandbox(
        image=args.image,
        host_workspace=workspace,
        allow_network=args.allow_network,
        writable_root=args.writable_root,
        cpus=args.cpus,
        memory=args.memory,
        pids_limit=args.pids_limit,
        default_timeout_s=args.timeout,
    )

    if args.llm_base_url and args.llm_api_key and args.llm_model:
        llm = OpenAICompatibleClient(
            base_url=args.llm_base_url,
            api_key=args.llm_api_key,
            model=args.llm_model,
            timeout_s=60,
        )
        planner = LLMPlanner(
            llm=llm,
            temperature=args.temperature,
            max_tokens=args.max_tokens,
        )
    else:
        llm = NullLLMClient()
        planner = RulePlanner()

    config = AgentConfig(
        max_steps=args.max_steps,
        show_live_logs=True,
        auto_flag_extract=True,
        command_guard=True,
    )

    agent = SandboxAgent(sandbox=sandbox, planner=planner, config=config)

    try:
        answer = agent.solve(task)
        print("\n" + "=" * 80)
        print("FINAL ANSWER")
        print("=" * 80)
        print(answer)
    finally:
        sandbox.close()

if __name__ == "__main__":
    main()
