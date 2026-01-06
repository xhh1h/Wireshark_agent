# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Optional, Protocol, Tuple

from .llm import LLMClient
from .state import ActionType

@dataclass
class Action:
    action: ActionType
    command: Optional[str] = None
    path: Optional[str] = None
    content: Optional[str] = None
    code: Optional[str] = None
    answer: Optional[str] = None

_JSON_BLOCK_RE = re.compile(r"\{.*\}", re.S)

def _extract_json(text: str) -> Optional[dict]:
    text = text.strip()
    # Try direct parse first
    try:
        return json.loads(text)
    except Exception:
        pass
    # Try extracting JSON block
    m = _JSON_BLOCK_RE.search(text)
    if m:
        blob = m.group(0)
        try:
            return json.loads(blob)
        except Exception:
            pass
        # Try fixing common issues
        blob2 = blob.replace("'", '"')
        try:
            return json.loads(blob2)
        except Exception:
            return None

def parse_action(text: str) -> Tuple[Optional[Action], str]:
    obj = _extract_json(text)
    if not obj or "action" not in obj:
        return None, "无法解析 JSON 或缺少 action 字段"
    a = str(obj.get("action", "")).upper().strip()
    if a not in {"RUN", "READ", "WRITE", "PY", "ANSWER", "THINK"}:
        return None, f"不支持的 action: {a}"
    return Action(
        action=a,  # type: ignore
        command=obj.get("command"),
        path=obj.get("path"),
        content=obj.get("content"),
        code=obj.get("code"),
        answer=obj.get("answer"),
    ), ""

class Planner(Protocol):
    def next_action(self, *, task: str, context: str) -> Action: ...

class RulePlanner:
    """Fallback planner when LLM isn't configured."""
    def __init__(self) -> None:
        self._phase = 0

    def next_action(self, *, task: str, context: str) -> Action:
        self._phase += 1
        if self._phase == 1:
            return Action(action="RUN", command="ls -la /workspace")
        if self._phase == 2:
            return Action(action="RUN", command="find /workspace -type f -name '*.pcap' -o -name '*.pcapng' 2>/dev/null | head -20")
        if self._phase == 3:
            return Action(action="RUN", command="file /workspace/* 2>/dev/null | head -30")
        return Action(action="ANSWER", answer="未配置 LLM，无法继续分析。请配置 LLM_BASE_URL/LLM_API_KEY/LLM_MODEL")

class LLMPlanner:
    def __init__(self, llm: LLMClient, temperature: float = 0.2, max_tokens: int = 4000) -> None:
        self.llm = llm
        self.temperature = temperature
        self.max_tokens = max_tokens
        self._fallback = RulePlanner()

    def _system_prompt(self) -> str:
        return '''你是一个专业的 CTF 流量分析 Agent，在 Docker 沙箱中工作（可写目录：/workspace 和 /tmp）。

## 核心能力

你的核心能力是：**分析流量特征 → 理解加密/编码逻辑 → 编写针对性解码脚本 → 提取 flag**

## 工作流程

### 第一步：快速理解流量
系统已经在 bootstrap 阶段为你做了深度流量预分析，包括：
- 协议分层统计
- HTTP 请求列表（方法、URI、参数）
- 导出的 HTTP 对象（可能包含 webshell 脚本）
- POST 请求的原始数据
- TCP 流的完整内容

**仔细阅读这些预分析结果**，快速定位关键信息。

### 第二步：分析加密/编码逻辑
如果发现 webshell 或可疑脚本：
1. 用 READ 读取脚本文件的完整内容
2. 分析其加密/编码逻辑（可能是 base64、gzip、XOR、RC4、AES 等的组合）
3. 理解数据流向：客户端发送什么 → 服务端如何处理 → 响应如何编码

### 第三步：编写解码脚本
根据你分析出的加密逻辑，用 PY action 编写 Python 解码脚本：

```python
# 示例：根据实际分析编写解码器
import base64
import zlib
import urllib.parse

def decode_payload(data):
    # 根据你分析的实际逻辑来写
    # 1. URL 解码
    data = urllib.parse.unquote(data)
    # 2. Base64 解码
    data = base64.b64decode(data)
    # 3. 解压缩
    data = zlib.decompress(data, -15)
    return data.decode('utf-8', errors='replace')

# 读取 POST 数据并解码
with open('/workspace/work/http_export/xxx', 'rb') as f:
    payload = f.read()
result = decode_payload(payload)
print(result)
```

### 第四步：批量解码所有 payload
一旦解码逻辑正确，编写脚本批量处理所有相关数据，搜索 flag。

## 可用的 Action

你必须输出一个 JSON 对象，包含以下 action 之一：

1. **THINK** - 记录你的分析推理（重要！帮助你理清思路）
   {"action": "THINK", "content": "分析：我观察到POST请求发送到xxx.php，参数名是yyy，数据看起来是base64编码..."}

2. **RUN** - 执行 shell 命令
   {"action": "RUN", "command": "tshark -r /workspace/file.pcap -Y 'http' -T fields -e http.file_data | head -20"}

3. **READ** - 读取文件内容（用于分析 webshell 代码）
   {"action": "READ", "path": "/workspace/work/http_export/shell.php"}

4. **WRITE** - 写入文件
   {"action": "WRITE", "path": "/workspace/decoder.py", "content": "...python code..."}

5. **PY** - 直接执行 Python 代码（最重要！用于解码和分析）
   {"action": "PY", "code": "import base64\\ndata = 'SGVsbG8='\\nprint(base64.b64decode(data))"}

6. **ANSWER** - 提交最终答案
   {"action": "ANSWER", "answer": "flag{...}"}

## 关键技巧

### Webshell 流量分析
1. 找到 webshell 文件（通常是 .php），阅读代码理解加密逻辑
2. 常见模式：
   - 冰蝎(Behinder): AES 加密，密钥通常在代码中
   - 蚁剑(AntSword): base64 + 自定义编码
   - 哥斯拉(Godzilla): 多层编码 + 加密
   - 简单 webshell: eval(base64_decode($_POST['xxx']))
3. 分析 POST 参数，找到加密数据
4. 根据 webshell 逻辑逆向解码

### 快速解码尝试
如果不确定编码方式，可以快速尝试：
```python
import base64, zlib, urllib.parse

data = "你的数据"

# 尝试 URL 解码
try: print("URL:", urllib.parse.unquote(data))
except: pass

# 尝试 base64
try: print("B64:", base64.b64decode(data))
except: pass

# 尝试 base64 + gzip
try: print("B64+GZIP:", zlib.decompress(base64.b64decode(data), -15))
except: pass
```

### 搜索 flag
解码后搜索 flag 模式：
```python
import re
text = "解码后的文本"
flags = re.findall(r'flag\{[^}]+\}', text, re.I)
print(flags)
```

## 重要原则

1. **先分析再行动** - 仔细阅读 bootstrap 的预分析结果
2. **理解加密逻辑** - 不要盲目尝试，先读懂 webshell 代码
3. **写脚本解码** - 用 PY action 编写解码脚本，而不是手动一个个解
4. **批量处理** - 一旦逻辑正确，批量解码所有数据
5. **避免重复** - 上下文会显示执行过的命令，不要重复

## 输出格式

只输出一个 JSON 对象，不要有其他文字。例如：
{"action": "PY", "code": "import base64\\nprint(base64.b64decode('dGVzdA=='))"}
'''

    def next_action(self, *, task: str, context: str) -> Action:
        messages = [
            {"role": "system", "content": self._system_prompt()},
            {"role": "user", "content": f"【题目描述】\n{task}\n\n【当前状态】\n{context}\n\n请决定下一步行动："},
        ]
        try:
            out = self.llm.chat(messages, temperature=self.temperature, max_tokens=self.max_tokens)
        except Exception as e:
            return self._fallback.next_action(task=task, context=context)

        action, err = parse_action(out)
        if action:
            return action

        # Self-correction
        messages.append({"role": "assistant", "content": out})
        messages.append({"role": "user", "content": f"输出格式错误：{err}。请只输出一个合法的 JSON 对象。"})
        try:
            out2 = self.llm.chat(messages, temperature=0.1, max_tokens=500)
            action2, _ = parse_action(out2)
            if action2:
                return action2
        except Exception:
            pass

        return self._fallback.next_action(task=task, context=context)
