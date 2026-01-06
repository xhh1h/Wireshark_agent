# -*- coding: utf-8 -*-
from __future__ import annotations

import re
from typing import List, Set

FLAG_PATTERNS = [
    r"flag\{[^\}\n\r]{4,200}\}",
    r"FLAG\{[^\}\n\r]{4,200}\}",
    r"CTF\{[^\}\n\r]{4,200}\}",
    r"HTB\{[^\}\n\r]{4,200}\}",
]

_FLAG_RE = re.compile("|".join(f"({p})" for p in FLAG_PATTERNS))

def extract_flags(text: str, limit: int = 30) -> List[str]:
    if not text:
        return []
    found: List[str] = []
    seen: Set[str] = set()
    for m in _FLAG_RE.finditer(text):
        s = m.group(0)
        if not s:
            continue
        if s in seen:
            continue
        seen.add(s)
        found.append(s)
        if len(found) >= limit:
            break
    return found

# Base64-ish tokens (for auto decode)
_B64ISH = re.compile(r"(?:(?:[A-Za-z0-9+/]{20,}={0,2})|(?:[A-Za-z0-9_-]{20,}={0,2})|(?:[A-Za-z0-9%+/=_-]{30,}))")

def find_encoded_tokens(text: str, max_tokens: int = 3, max_len: int = 1600) -> List[str]:
    if not text:
        return []
    tokens: List[str] = []
    seen = set()
    for m in _B64ISH.finditer(text):
        s = m.group(0)
        if not s:
            continue
        if len(s) > max_len:
            continue
        if s in seen:
            continue
        seen.add(s)
        tokens.append(s)
        if len(tokens) >= max_tokens:
            break
    return tokens
