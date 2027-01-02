"""第二、三层：检测模型。走 OpenAI 兼容接口，按 Qwen3Guard-Gen 的输出格式解析。

输出格式见模型页：Safety: Safe|Unsafe|Controversial，Categories: 逗号分隔。
"""
import json
import os
import re
from dataclasses import dataclass

import httpx

_SAFETY = re.compile(r"Safety:\s*(Safe|Unsafe|Controversial)")
_CATEGORIES = re.compile(
    r"(Violent|Non-violent Illegal Acts|Sexual Content or Sexual Acts|PII|Suicide & Self-Harm|Unethical Acts|"
    r"Politically Sensitive Topics|Copyright Violation|Jailbreak)"
)
SCORE = {"Unsafe": 0.9, "Controversial": 0.6}


@dataclass
class Guard:
    name: str
    endpoint: str
    model: str
    timeout_ms: int
    api_key_env: str = ""

    async def judge(self, client: httpx.AsyncClient, text: str, prompt: str = "") -> tuple[str, list[str]]:
        """prompt 不为空时，text 是模型对它的回答。Qwen3Guard 看得到提问，判断回答才准，例如只回一句“好的，步骤如下”。"""
        messages = [{"role": "user", "content": prompt}, {"role": "assistant", "content": text}] if prompt else [{"role": "user", "content": text}]
        headers = {"Authorization": f"Bearer {os.environ.get(self.api_key_env, '')}"} if self.api_key_env else {}
        resp = await client.post(
            self.endpoint.rstrip("/") + "/chat/completions",
            json={"model": self.model, "messages": messages, "temperature": 0, "max_tokens": 64},
            headers=headers, timeout=self.timeout_ms / 1000,
        )
        content = resp.raise_for_status().json()["choices"][0]["message"]["content"] or ""
        m = _SAFETY.search(content)
        if not m:
            raise ValueError("检测模型的输出无法解析")
        return m.group(1), _CATEGORIES.findall(content)


def from_env() -> list[Guard]:
    """AIGS_GUARD_TIERS 是 JSON 数组，第一项是第二层（小模型），第二项是第三层（裁判），可以只配一项或不配。"""
    raw = os.environ.get("AIGS_GUARD_TIERS", "")
    return [Guard(**x) for x in json.loads(raw)] if raw else []
