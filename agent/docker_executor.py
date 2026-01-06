# -*- coding: utf-8 -*-
from __future__ import annotations

import shlex
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .state import ExecResult

def _run(cmd: list[str], timeout: Optional[int] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )

@dataclass
class DockerSandbox:
    image: str
    host_workspace: Path

    allow_network: bool = False
    writable_root: bool = False

    cpus: float = 1.0
    memory: str = "1g"
    pids_limit: int = 256
    default_timeout_s: int = 25

    def __post_init__(self) -> None:
        self.host_workspace = Path(self.host_workspace).resolve()
        self.host_workspace.mkdir(parents=True, exist_ok=True)
        self._name = f"wireshark-ctf-agent-{uuid.uuid4().hex[:12]}"
        self._started = False
        self._start_container()

    @property
    def name(self) -> str:
        return self._name

    def _start_container(self) -> None:
        network = [] if self.allow_network else ["--network", "none"]
        readonly = [] if self.writable_root else ["--read-only"]
        tmpfs = ["--tmpfs", "/tmp:rw,nosuid,nodev,size=256m"]
        security = [
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", str(self.pids_limit),
            "--cpus", str(self.cpus),
            "--memory", str(self.memory),
        ]
        mounts = ["-v", f"{str(self.host_workspace)}:/workspace:rw"]

        cmd = [
            "docker", "run", "-d",
            "--name", self._name,
            *network,
            *readonly,
            *tmpfs,
            *security,
            *mounts,
            "-w", "/workspace",
            self.image,
            "sleep", "infinity"
        ]
        p = _run(cmd, timeout=60)
        if p.returncode != 0:
            raise RuntimeError(
                "无法启动 Docker 沙箱容器。\n"
                f"cmd: {' '.join(cmd)}\n"
                f"stdout: {p.stdout}\n"
                f"stderr: {p.stderr}\n"
                "请确认：1) Docker 已安装并启动  2) 镜像存在（docker build -t wireshark-ctf-agent:latest .）"
            )
        self._started = True

    def exec(self, command: str, timeout_s: Optional[int] = None) -> ExecResult:
        if not self._started:
            raise RuntimeError("Sandbox is not started")
        timeout_s = int(timeout_s or self.default_timeout_s)

        wrapped = f"export PYTHONPATH=/workspace/.agent_tools:$PYTHONPATH; timeout -k 2 {timeout_s} bash -lc {shlex.quote(command)}"
        cmd = ["docker", "exec", "-w", "/workspace", self._name, "bash", "-lc", wrapped]

        t0 = time.time()
        try:
            p = _run(cmd, timeout=timeout_s + 8)
            dt = time.time() - t0
            return ExecResult(
                command=command,
                exit_code=int(p.returncode),
                stdout=p.stdout or "",
                stderr=p.stderr or "",
                duration_s=dt,
            )
        except subprocess.TimeoutExpired as e:
            dt = time.time() - t0
            return ExecResult(
                command=command,
                exit_code=124,
                stdout=(e.stdout or "") if isinstance(e.stdout, str) else "",
                stderr=(e.stderr or "") if isinstance(e.stderr, str) else "TIMEOUT",
                duration_s=dt,
            )

    def read_text(self, path: str, max_bytes: int = 300_000) -> str:
        py = (
            "python3 - <<'PY'\n"
            "import pathlib\n"
            f"p = pathlib.Path({path!r})\n"
            "data = p.read_bytes()\n"
            f"data = data[:{int(max_bytes)}]\n"
            "try:\n"
            "    print(data.decode('utf-8'))\n"
            "except UnicodeDecodeError:\n"
            "    print(data.decode('utf-8', errors='replace'))\n"
            "PY"
        )
        r = self.exec(py, timeout_s=20)
        if r.exit_code != 0:
            raise FileNotFoundError(f"读取失败: {path}\n{r.stderr}")
        return r.stdout

    def write_text(self, path: str, content: str) -> None:
        py = (
            "python3 - <<'PY'\n"
            "import pathlib\n"
            f"p = pathlib.Path({path!r})\n"
            "p.parent.mkdir(parents=True, exist_ok=True)\n"
            f"p.write_text({content!r}, encoding='utf-8')\n"
            "print('OK')\n"
            "PY"
        )
        r = self.exec(py, timeout_s=20)
        if r.exit_code != 0:
            raise RuntimeError(f"写入失败: {path}\n{r.stderr}")

    def tree(self, max_lines: int = 160) -> str:
        cmd = (
            "python3 - <<'PY'\n"
            "from pathlib import Path\n"
            "root=Path('.')\n"
            "paths=[]\n"
            "for p in root.rglob('*'):\n"
            "    if p.is_dir():\n"
            "        continue\n"
            "    s=str(p)\n"
            "    if len(s)>220: continue\n"
            "    paths.append(s)\n"
            "paths=sorted(paths)\n"
            f"for s in paths[:{int(max_lines)}]:\n"
            "    print(s)\n"
            f"if len(paths)>{int(max_lines)}: print('... (truncated)')\n"
            "PY"
        )
        r = self.exec(cmd, timeout_s=20)
        if r.exit_code != 0:
            return ""
        return r.stdout.strip()

    def close(self) -> None:
        if not self._started:
            return
        _run(["docker", "rm", "-f", self._name], timeout=30)
        self._started = False
