# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import ssl
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Dict, List, Protocol, Optional

class LLMClient(Protocol):
    def chat(self, messages: List[Dict[str, str]], *, temperature: float, max_tokens: int) -> str: ...

@dataclass
class NullLLMClient:
    def chat(self, messages: List[Dict[str, str]], *, temperature: float = 0.0, max_tokens: int = 0) -> str:
        raise RuntimeError("LLM 未配置。请设置 LLM_BASE_URL / LLM_API_KEY / LLM_MODEL 或使用命令行参数。")

@dataclass
class OpenAICompatibleClient:
    """
    Minimal OpenAI-compatible Chat Completions client.

    Many providers differ on path:
    - OpenAI:   {base_url}/v1/chat/completions
    - DeepSeek: {base_url}/chat/completions   (also supports base_url ending with /v1)
    """
    base_url: str
    api_key: str
    model: str
    timeout_s: int = 60
    chat_path: Optional[str] = None  # if provided, use this absolute path (e.g. "/chat/completions")

    def _candidate_urls(self) -> List[str]:
        b = self.base_url.rstrip("/")
        urls: List[str] = []

        if self.chat_path:
            cp = self.chat_path if self.chat_path.startswith("/") else ("/" + self.chat_path)
            urls.append(b + cp)
            return urls

        # Auto-detect: try common OpenAI-style and DeepSeek-style paths
        if b.endswith("/v1"):
            urls.append(b + "/chat/completions")          # base already has /v1
        else:
            urls.append(b + "/v1/chat/completions")       # OpenAI-style
            urls.append(b + "/chat/completions")          # DeepSeek-style

        # Deduplicate
        out: List[str] = []
        seen = set()
        for u in urls:
            if u in seen:
                continue
            seen.add(u)
            out.append(u)
        return out

    def chat(self, messages: List[Dict[str, str]], *, temperature: float, max_tokens: int) -> str:
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }
        data = json.dumps(payload).encode("utf-8")
        ctx = ssl.create_default_context()

        last_404: Optional[Exception] = None
        for url in self._candidate_urls():
            req = urllib.request.Request(
                url,
                data=data,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.api_key}",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s, context=ctx) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                obj = json.loads(raw)
                try:
                    return obj["choices"][0]["message"]["content"]
                except Exception:
                    return raw
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    last_404 = e
                    continue
                body = ""
                try:
                    body = e.read().decode("utf-8", errors="replace")
                except Exception:
                    body = "<no body>"
                raise RuntimeError(f"LLM HTTPError {e.code} {e.reason}. URL={url}. Response body:\n{body}") from e
            except urllib.error.URLError as e:
                raise RuntimeError(f"LLM URLError: {e}. URL={url}. 请检查网络、域名、代理、证书等。") from e

        if last_404:
            raise RuntimeError(
                f"LLM endpoint 404: base_url={self.base_url!r}. "
                "可尝试：1) base_url 设为 https://api.deepseek.com 或 https://api.deepseek.com/v1 "
                "2) 或设置 OpenAI-compatible 网关的 base_url。"
            ) from last_404
        raise RuntimeError("LLM call failed for unknown reasons.")
