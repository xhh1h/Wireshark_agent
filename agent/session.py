# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import shlex
from dataclasses import dataclass
from typing import List, Optional, Set, Tuple

from .ctf_utils import extract_flags
from .docker_executor import DockerSandbox, ExecResult
from .safety import RepeatBlocker, guard_command
from .state import AgentConfig, StepRecord


def clip(text: str, limit: int) -> str:
    if not text:
        return ""
    if len(text) <= limit:
        return text
    return text[:limit] + "\n... (truncated) ..."


@dataclass
class ToolPaths:
    run_dir: str = "/workspace/.agent_run"
    work_dir: str = "/workspace/work"


class RunSession:
    """Simplified session for generic CTF agent - no hardcoded tools or pipelines."""

    def __init__(self, *, sandbox: DockerSandbox, config: AgentConfig) -> None:
        self.sandbox = sandbox
        self.config = config
        self.paths = ToolPaths()
        self.run_id = sandbox.name

        self.history: List[StepRecord] = []
        self.notes: List[str] = []
        self.flags: Set[str] = set()

        self._repeat_blocker = RepeatBlocker()

    # -------------------- misc --------------------
    def log(self, s: str) -> None:
        if self.config.show_live_logs:
            print(s, flush=True)

    def note(self, s: str) -> None:
        s = (s or "").strip()
        if not s:
            return
        self.notes.append(s)
        if len(self.notes) > 60:
            self.notes = self.notes[-60:]

    def record(self, rec: StepRecord) -> None:
        self.history.append(rec)

    def _auto_flags(self, text: str) -> None:
        if not self.config.auto_flag_extract:
            return
        for f in extract_flags(text, limit=self.config.max_flags):
            if f not in self.flags:
                self.flags.add(f)
                self.note(f"发现疑似 flag：{f}")

    def _save_step_output(self, *, step: int, action: str, stdout: str, stderr: str) -> Tuple[Optional[str], Optional[str]]:
        if not self.config.save_step_outputs:
            return None, None
        base = f"{self.paths.run_dir}/{self.run_id}/steps"
        self.sandbox.exec(f"mkdir -p {shlex.quote(base)}", timeout_s=15)

        out_b = (stdout or "").encode("utf-8", errors="replace")[: self.config.max_log_bytes_per_step]
        err_b = (stderr or "").encode("utf-8", errors="replace")[: self.config.max_log_bytes_per_step]
        out_path = f"{base}/step_{step:02d}_{action.lower()}_stdout.txt"
        err_path = f"{base}/step_{step:02d}_{action.lower()}_stderr.txt"
        self._write_text_chunked(out_path, out_b.decode("utf-8", errors="replace"))
        self._write_text_chunked(err_path, err_b.decode("utf-8", errors="replace"))
        return out_path, err_path

    def _write_text_chunked(self, path: str, content: str, *, chunk_chars: int = 50_000) -> None:
        """Write possibly-large text to container in chunks."""
        p = (path or "").strip()
        if not p:
            return
        text = content or ""
        if len(text) <= chunk_chars:
            self.sandbox.write_text(p, text)
            return

        # init empty
        init_py = (
            "python3 - <<'PY'\n"
            "import pathlib\n"
            f"pp = pathlib.Path({p!r})\n"
            "pp.parent.mkdir(parents=True, exist_ok=True)\n"
            "pp.write_text('', encoding='utf-8')\n"
            "print('OK')\n"
            "PY"
        )
        self.sandbox.exec(init_py, timeout_s=20)

        for i in range(0, len(text), chunk_chars):
            chunk = text[i : i + chunk_chars]
            append_py = (
                "python3 - <<'PY'\n"
                "import pathlib\n"
                f"pp = pathlib.Path({p!r})\n"
                "with pp.open('a', encoding='utf-8') as f:\n"
                f"    f.write({chunk!r})\n"
                "print('OK')\n"
                "PY"
            )
            self.sandbox.exec(append_py, timeout_s=25)

    # -------------------- setup --------------------
    def bootstrap(self) -> None:
        """Enhanced bootstrap - create directories, list files, and perform deep PCAP analysis."""
        self.sandbox.exec(
            f"mkdir -p {shlex.quote(self.paths.run_dir)} {shlex.quote(self.paths.work_dir)}",
            timeout_s=20,
        )

        # List workspace contents
        r = self.sandbox.exec("ls -la /workspace 2>/dev/null | head -50", timeout_s=15)
        self.record(
            StepRecord(
                step=0,
                action="RUN",
                input={"command": "ls -la /workspace (bootstrap)"},
                result={
                    "exit_code": r.exit_code,
                    "stdout": clip(r.stdout, 3000),
                    "stderr": clip(r.stderr, 1000),
                    "duration_s": r.duration_s,
                },
            )
        )

        # Detect file types
        r2 = self.sandbox.exec("file /workspace/* 2>/dev/null | head -30", timeout_s=20)
        self.record(
            StepRecord(
                step=0,
                action="RUN",
                input={"command": "file /workspace/* (bootstrap)"},
                result={
                    "exit_code": r2.exit_code,
                    "stdout": clip(r2.stdout, 3000),
                    "stderr": clip(r2.stderr, 1000),
                    "duration_s": r2.duration_s,
                },
            )
        )

        # Auto-detect PCAP files and perform deep analysis
        pcap_files = self._find_pcap_files()
        if pcap_files:
            self.note(f"发现 PCAP 文件: {', '.join(pcap_files)}")
            for pcap in pcap_files[:2]:  # Analyze up to 2 PCAP files
                self._deep_pcap_analysis(pcap)

        self.note("Bootstrap 完成：已列出 workspace 文件并完成流量预分析")

    def _find_pcap_files(self) -> List[str]:
        """Find PCAP/PCAPNG files in workspace."""
        r = self.sandbox.exec(
            "find /workspace -maxdepth 2 -type f \\( -name '*.pcap' -o -name '*.pcapng' -o -name '*.cap' \\) 2>/dev/null | head -10",
            timeout_s=15
        )
        if r.exit_code == 0 and r.stdout.strip():
            return [f.strip() for f in r.stdout.strip().split('\n') if f.strip()]
        return []

    def _deep_pcap_analysis(self, pcap_path: str) -> None:
        """Perform deep PCAP analysis to give LLM rich context."""
        self.note(f"开始深度分析: {pcap_path}")

        # 1. Basic stats
        r1 = self.sandbox.exec(f"capinfos {shlex.quote(pcap_path)} 2>/dev/null | head -20", timeout_s=30)
        self.record(StepRecord(
            step=0, action="RUN",
            input={"command": f"capinfos {pcap_path} (流量概况)"},
            result={"exit_code": r1.exit_code, "stdout": clip(r1.stdout, 2000), "stderr": clip(r1.stderr, 500), "duration_s": r1.duration_s}
        ))

        # 2. Protocol hierarchy - understand what protocols are in the capture
        r2 = self.sandbox.exec(f"tshark -r {shlex.quote(pcap_path)} -q -z io,phs 2>/dev/null | head -60", timeout_s=30)
        self.record(StepRecord(
            step=0, action="RUN",
            input={"command": f"tshark -z io,phs (协议分层统计)"},
            result={"exit_code": r2.exit_code, "stdout": clip(r2.stdout, 3000), "stderr": clip(r2.stderr, 500), "duration_s": r2.duration_s}
        ))

        # 3. HTTP requests overview - method, host, uri
        r3 = self.sandbox.exec(
            f"tshark -r {shlex.quote(pcap_path)} -Y 'http.request' -T fields -e frame.number -e http.request.method -e http.host -e http.request.uri -e http.content_length -E header=y -E separator='|' 2>/dev/null | head -50",
            timeout_s=30
        )
        self.record(StepRecord(
            step=0, action="RUN",
            input={"command": "tshark HTTP请求列表 (帧号|方法|主机|URI|长度)"},
            result={"exit_code": r3.exit_code, "stdout": clip(r3.stdout, 4000), "stderr": clip(r3.stderr, 500), "duration_s": r3.duration_s}
        ))
        self._auto_flags(r3.stdout)

        # 4. Export HTTP objects
        export_dir = f"{self.paths.work_dir}/http_export"
        self.sandbox.exec(f"mkdir -p {shlex.quote(export_dir)}", timeout_s=10)
        r4 = self.sandbox.exec(
            f"tshark -r {shlex.quote(pcap_path)} --export-objects http,{shlex.quote(export_dir)} 2>/dev/null",
            timeout_s=60
        )
        r4_list = self.sandbox.exec(f"ls -la {shlex.quote(export_dir)} 2>/dev/null | head -30", timeout_s=15)
        self.record(StepRecord(
            step=0, action="RUN",
            input={"command": f"导出HTTP对象到 {export_dir}"},
            result={"exit_code": r4.exit_code, "stdout": clip(r4_list.stdout, 2000), "stderr": clip(r4.stderr, 500), "duration_s": r4.duration_s}
        ))

        # 5. Check for script files (PHP, ASP, JSP, etc.) in exported objects
        r5 = self.sandbox.exec(
            f"find {shlex.quote(export_dir)} -type f \\( -name '*.php*' -o -name '*.asp*' -o -name '*.jsp*' -o -name '*.cgi' \\) -exec echo '=== {{}} ===' \\; -exec head -100 {{}} \\; 2>/dev/null | head -200",
            timeout_s=30
        )
        if r5.stdout.strip():
            self.record(StepRecord(
                step=0, action="RUN",
                input={"command": "检查导出的脚本文件内容 (PHP/ASP/JSP)"},
                result={"exit_code": r5.exit_code, "stdout": clip(r5.stdout, 5000), "stderr": clip(r5.stderr, 500), "duration_s": r5.duration_s}
            ))
            self.note("发现脚本文件，可能是webshell，需要分析其加密逻辑")

        # 6. Extract POST request bodies - key for webshell analysis
        r6 = self.sandbox.exec(
            f"tshark -r {shlex.quote(pcap_path)} -Y 'http.request.method==POST' -T fields -e frame.number -e tcp.stream -e http.request.uri -e urlencoded-form.key -e urlencoded-form.value -E header=y -E separator='|' 2>/dev/null | head -30",
            timeout_s=30
        )
        self.record(StepRecord(
            step=0, action="RUN",
            input={"command": "提取POST请求参数 (帧号|流|URI|参数名|参数值)"},
            result={"exit_code": r6.exit_code, "stdout": clip(r6.stdout, 4000), "stderr": clip(r6.stderr, 500), "duration_s": r6.duration_s}
        ))
        self._auto_flags(r6.stdout)

        # 7. If there are POST requests, get raw POST data for first few
        r7 = self.sandbox.exec(
            f"tshark -r {shlex.quote(pcap_path)} -Y 'http.request.method==POST' -T fields -e tcp.stream -e http.file_data -E separator='|||' 2>/dev/null | head -10",
            timeout_s=30
        )
        if r7.stdout.strip():
            self.record(StepRecord(
                step=0, action="RUN",
                input={"command": "提取POST原始数据 (流ID|||数据)"},
                result={"exit_code": r7.exit_code, "stdout": clip(r7.stdout, 5000), "stderr": clip(r7.stderr, 500), "duration_s": r7.duration_s}
            ))
            self._auto_flags(r7.stdout)

        # 8. Follow first few interesting TCP streams (those with POST)
        streams = self._extract_stream_ids(r7.stdout)
        for stream_id in streams[:3]:
            r_stream = self.sandbox.exec(
                f"tshark -r {shlex.quote(pcap_path)} -q -z 'follow,tcp,ascii,{stream_id}' 2>/dev/null | head -200",
                timeout_s=30
            )
            self.record(StepRecord(
                step=0, action="RUN",
                input={"command": f"跟踪TCP流 {stream_id} 完整内容 (请求+响应)"},
                result={"exit_code": r_stream.exit_code, "stdout": clip(r_stream.stdout, 5000), "stderr": clip(r_stream.stderr, 500), "duration_s": r_stream.duration_s}
            ))
            self._auto_flags(r_stream.stdout)

        # 9. Extract HTTP response bodies (important for webshell responses)
        r_resp = self.sandbox.exec(
            f"tshark -r {shlex.quote(pcap_path)} -Y 'http.response' -T fields -e tcp.stream -e http.response.code -e http.content_type -e http.file_data -E separator='|||' 2>/dev/null | head -20",
            timeout_s=30
        )
        if r_resp.stdout.strip():
            self.record(StepRecord(
                step=0, action="RUN",
                input={"command": "提取HTTP响应体 (流ID|状态码|类型|数据)"},
                result={"exit_code": r_resp.exit_code, "stdout": clip(r_resp.stdout, 4000), "stderr": clip(r_resp.stderr, 500), "duration_s": r_resp.duration_s}
            ))
            self._auto_flags(r_resp.stdout)

        # 10. Check for other interesting protocols
        r9 = self.sandbox.exec(
            f"tshark -r {shlex.quote(pcap_path)} -Y 'ftp || smtp || dns.qry.name contains \"flag\" || icmp.data' -T fields -e frame.number -e _ws.col.Protocol -e _ws.col.Info -E header=y 2>/dev/null | head -30",
            timeout_s=30
        )
        if r9.stdout.strip() and 'frame.number' in r9.stdout:
            self.record(StepRecord(
                step=0, action="RUN",
                input={"command": "检查其他协议 (FTP/SMTP/DNS/ICMP)"},
                result={"exit_code": r9.exit_code, "stdout": clip(r9.stdout, 2000), "stderr": clip(r9.stderr, 500), "duration_s": r9.duration_s}
            ))
            self._auto_flags(r9.stdout)

        # 11. Quick string search for flag patterns in raw data
        r_strings = self.sandbox.exec(
            f"tshark -r {shlex.quote(pcap_path)} -T fields -e data.text 2>/dev/null | grep -iE 'flag|ctf|key|password|secret' | head -20",
            timeout_s=30
        )
        if r_strings.stdout.strip():
            self.record(StepRecord(
                step=0, action="RUN",
                input={"command": "搜索可疑关键词 (flag/ctf/key/password/secret)"},
                result={"exit_code": r_strings.exit_code, "stdout": clip(r_strings.stdout, 2000), "stderr": clip(r_strings.stderr, 500), "duration_s": r_strings.duration_s}
            ))
            self._auto_flags(r_strings.stdout)

    def _extract_stream_ids(self, output: str) -> List[int]:
        """Extract unique TCP stream IDs from tshark output."""
        import re
        stream_ids = []
        for line in output.split('\n'):
            if '|||' in line:
                parts = line.split('|||')
                if parts[0].strip().isdigit():
                    sid = int(parts[0].strip())
                    if sid not in stream_ids:
                        stream_ids.append(sid)
        return stream_ids

    # -------------------- core actions --------------------
    def run(self, *, step: int, command: str, timeout_s: Optional[int] = None) -> ExecResult:
        raw_cmd = (command or "").strip()
        if not raw_cmd:
            r = ExecResult(command="", exit_code=199, stdout="", stderr="empty command", duration_s=0.0)
            self.record(StepRecord(step=step, action="RUN", input={"command": ""}, result={"error": "empty command"}))
            return r

        cmd = raw_cmd
        if self.config.command_guard:
            cmd2, notes = guard_command(cmd)
            if cmd2 != cmd:
                for n in notes:
                    self.note(n)
            cmd = cmd2

        allowed, reason = self._repeat_blocker.precheck(
            cmd,
            max_fail_repeats=self.config.max_fail_repeats,
            max_identical_streak=self.config.max_identical_streak,
            semantic_dedup=self.config.semantic_dedup,
        )
        if not allowed:
            self.record(
                StepRecord(
                    step=step,
                    action="RUN",
                    input={"command": cmd},
                    result={"exit_code": 199, "stdout": "", "stderr": reason, "duration_s": 0.0},
                )
            )
            self.note(f"命令被阻断：{reason}")
            return ExecResult(command=cmd, exit_code=199, stdout="", stderr=reason, duration_s=0.0)

        r = self.sandbox.exec(cmd, timeout_s=timeout_s)
        self._repeat_blocker.update(cmd, exit_code=r.exit_code, stdout=r.stdout, stderr=r.stderr)

        out_file, err_file = self._save_step_output(step=step, action="RUN", stdout=r.stdout, stderr=r.stderr)
        out_preview = clip(r.stdout, self.config.stdout_preview_chars)
        err_preview = clip(r.stderr, self.config.stderr_preview_chars)

        self.record(
            StepRecord(
                step=step,
                action="RUN",
                input={"command": cmd},
                result={
                    "exit_code": r.exit_code,
                    "stdout": out_preview,
                    "stderr": err_preview,
                    "stdout_file": out_file,
                    "stderr_file": err_file,
                    "duration_s": r.duration_s,
                },
            )
        )

        self._auto_flags((r.stdout or "") + "\n" + (r.stderr or ""))
        return r

    def read(self, *, step: int, path: str, max_bytes: int = 300_000) -> str:
        p = (path or "").strip()
        if not p:
            self.record(StepRecord(step=step, action="READ", input={}, result={"error": "empty path"}))
            return ""
        try:
            data = self.sandbox.read_text(p, max_bytes=max_bytes)
            out_file, _ = self._save_step_output(step=step, action="READ", stdout=data, stderr="")
            self.record(
                StepRecord(
                    step=step,
                    action="READ",
                    input={"path": p},
                    result={"content": clip(data, 10_000), "content_file": out_file},
                )
            )
            self._auto_flags(data)
            return data
        except Exception as e:
            self.record(StepRecord(step=step, action="READ", input={"path": p}, result={"error": str(e)}))
            return ""

    def write(self, *, step: int, path: str, content: str) -> None:
        p = (path or "").strip()
        if not p:
            self.record(StepRecord(step=step, action="WRITE", input={}, result={"error": "empty path"}))
            return
        try:
            self._write_text_chunked(p, content or "")
            self.record(
                StepRecord(
                    step=step,
                    action="WRITE",
                    input={"path": p, "bytes": len((content or "").encode("utf-8", errors="ignore"))},
                    result={"status": "ok"},
                )
            )
        except Exception as e:
            self.record(StepRecord(step=step, action="WRITE", input={"path": p}, result={"error": str(e)}))

    def py(self, *, step: int, code: str, timeout_s: int = 120) -> ExecResult:
        script_path = f"/tmp/agent_step_{step}.py"
        self.sandbox.write_text(script_path, code or "")
        r = self.sandbox.exec(f"python3 {shlex.quote(script_path)}", timeout_s=timeout_s)

        out_file, err_file = self._save_step_output(step=step, action="PY", stdout=r.stdout, stderr=r.stderr)
        self.record(
            StepRecord(
                step=step,
                action="PY",
                input={"code": clip(code, 2000)},
                result={
                    "exit_code": r.exit_code,
                    "stdout": clip(r.stdout, self.config.stdout_preview_chars),
                    "stderr": clip(r.stderr, self.config.stderr_preview_chars),
                    "stdout_file": out_file,
                    "stderr_file": err_file,
                    "duration_s": r.duration_s,
                },
            )
        )
        self._auto_flags((r.stdout or "") + "\n" + (r.stderr or ""))
        return r

    def build_context(self, *, task: str) -> str:
        """Build context for LLM - shows current state and history with emphasis on pre-analysis."""
        tree = self.sandbox.tree(max_lines=100)

        # Separate bootstrap analysis from regular steps
        bootstrap_steps = [r for r in self.history if r.step == 0]
        regular_steps = [r for r in self.history if r.step > 0]
        recent_regular = regular_steps[-8:] if regular_steps else []

        parts: List[str] = []
        parts.append(f"## Workspace 文件\n{tree or '(empty)'}\n")

        if self.flags:
            parts.append("## 发现的 Flag\n" + ", ".join(sorted(self.flags)[: self.config.max_flags]))

        # Show bootstrap pre-analysis prominently
        if bootstrap_steps:
            parts.append("\n## 流量预分析结果 (Bootstrap)")
            parts.append("以下是系统自动执行的深度流量分析，请仔细阅读：\n")
            for r in bootstrap_steps:
                cmd_desc = r.input.get('command', '')
                if '(bootstrap)' in cmd_desc:
                    continue  # Skip basic ls/file commands
                parts.append(f"### {cmd_desc}")
                res = r.result or {}
                if isinstance(res, dict):
                    out = str(res.get("stdout", ""))
                    if out.strip():
                        # Show more content for pre-analysis
                        parts.append(f"```\n{clip(out, 4000)}\n```")
                    err = str(res.get("stderr", ""))
                    if err.strip() and "error" not in err.lower():
                        parts.append(f"stderr: {clip(err, 500)}")

        if self.notes:
            parts.append("\n## 笔记")
            for n in self.notes[-15:][::-1]:
                parts.append(f"- {n}")

        if recent_regular:
            parts.append("\n## 最近执行的步骤")
            for r in recent_regular:
                parts.append(f"\n### Step {r.step} [{r.action}]")
                if r.input:
                    # Show input concisely
                    if r.action == "RUN":
                        parts.append(f"命令: {r.input.get('command', '')}")
                    elif r.action == "READ":
                        parts.append(f"读取: {r.input.get('path', '')}")
                    elif r.action == "WRITE":
                        parts.append(f"写入: {r.input.get('path', '')} ({r.input.get('bytes', 0)} bytes)")
                    elif r.action == "PY":
                        code_preview = clip(r.input.get('code', ''), 800)
                        parts.append(f"Python:\n```python\n{code_preview}\n```")
                    elif r.action == "THINK":
                        parts.append(f"思考: {r.input.get('note', '')}")

                res = r.result or {}
                if isinstance(res, dict):
                    if "error" in res:
                        parts.append(f"错误: {res['error']}")
                    elif "stdout" in res or "stderr" in res:
                        out = clip(str(res.get("stdout", "")), 3000)
                        err = clip(str(res.get("stderr", "")), 1000)
                        exit_code = res.get('exit_code', '?')
                        parts.append(f"退出码: {exit_code}")
                        if out.strip():
                            parts.append(f"输出:\n```\n{out}\n```")
                        if err.strip():
                            parts.append(f"错误输出:\n{err}")
                    elif "content" in res:
                        content = clip(str(res.get("content", "")), 3000)
                        parts.append(f"内容:\n```\n{content}\n```")

        # Command summary
        cmd_summary = self._repeat_blocker.summarize(max_items=10)
        if cmd_summary:
            parts.append(f"\n## 已执行命令统计\n{cmd_summary}")

        ctx = "\n".join(parts)
        return clip(ctx, self.config.max_context_chars)

    def export_logs(self, *, task: str, answer: str) -> None:
        """Write solve log to workspace."""
        try:
            base = f"{self.paths.run_dir}/{self.run_id}"
            self.sandbox.exec(f"mkdir -p {shlex.quote(base)}", timeout_s=20)

            md_lines: List[str] = []
            md_lines.append("# CTF Agent Run\n")
            md_lines.append(f"- container: {self.sandbox.name}\n")
            md_lines.append(f"- task: {task}\n")
            if answer:
                md_lines.append(f"- answer: {answer}\n")

            if self.notes:
                md_lines.append("\n## Notes\n")
                for n in self.notes[-60:]:
                    md_lines.append(f"- {n}\n")

            if self.flags:
                md_lines.append("\n## Candidate flags\n")
                for f in sorted(self.flags)[: self.config.max_flags]:
                    md_lines.append(f"- {f}\n")

            md_lines.append("\n## Steps\n")
            for rec in self.history:
                md_lines.append(f"### Step {rec.step} [{rec.action}]\n")
                if rec.input:
                    md_lines.append("**input**\n\n```json\n" + json.dumps(rec.input, ensure_ascii=False, indent=2) + "\n```\n")
                if rec.result:
                    md_lines.append("**result**\n\n```json\n" + json.dumps(rec.result, ensure_ascii=False, indent=2) + "\n```\n")
                md_lines.append("\n")

            self.sandbox.write_text(f"{base}/history.md", "".join(md_lines))
            self.sandbox.write_text(
                f"{base}/history.json",
                json.dumps([rec.__dict__ for rec in self.history], ensure_ascii=False, indent=2),
            )
            self.sandbox.write_text(f"{base}/context.txt", self.build_context(task=task))
        except Exception as e:
            self.note(f"导出日志失败：{e}")
