"""Thin OpenAI-compatible chat client for a locally hosted model.

Uses httpx (already a project dependency) with optional token streaming via
SSE. No LangChain, no cloud calls — the endpoint is whatever the user runs
on their own box (default: ``http://127.0.0.1:10100/inference/v1``).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional

import httpx

from clueslate.config import LLMSettings

OnToken = Callable[[str], None]


class LLMError(RuntimeError):
    """Raised when the local endpoint fails or returns garbage."""


@dataclass
class LLMReply:
    text: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model: str = ""
    finish_reason: str = ""
    latency_s: float = 0.0
    streamed: bool = False
    raw: dict[str, Any] = field(default_factory=dict, repr=False)


class LLMClient:
    """Chat-completions client for a local OpenAI-compatible server."""

    def __init__(self, settings: LLMSettings, client: httpx.Client | None = None):
        self.settings = settings
        self._client = client or httpx.Client(
            base_url=settings.base_url.rstrip("/"),
            trust_env=False,  # never send case traffic via an environment proxy
            headers={
                "Authorization": f"Bearer {settings.api_key}" if settings.api_key else "",
                "Content-Type": "application/json",
            },
            timeout=httpx.Timeout(settings.timeout_s, connect=10.0),
        )

    # -- lifecycle ---------------------------------------------------------------

    @property
    def base_url(self) -> str:
        return self.settings.base_url

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:
            pass

    # -- endpoints ---------------------------------------------------------------

    def health(self) -> tuple[bool, str]:
        """GET /models — returns (ok, detail)."""
        try:
            r = self._client.get("/models", timeout=8.0)
            if r.status_code == 200:
                try:
                    models = [m.get("id", "?") for m in r.json().get("data", [])]
                    detail = ", ".join(models[:4]) if models else "reachable"
                except Exception:
                    detail = "reachable"
                return True, detail
            return False, f"HTTP {r.status_code}"
        except Exception as exc:
            return False, str(exc)[:200]

    def list_models(self) -> list[str]:
        try:
            r = self._client.get("/models", timeout=8.0)
            r.raise_for_status()
            return [m.get("id", "") for m in r.json().get("data", [])]
        except Exception:
            return []

    # -- chat ---------------------------------------------------------------------

    def chat(
        self,
        messages: list[dict[str, str]],
        on_token: OnToken | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream: bool = True,
    ) -> LLMReply:
        """Send a chat completion. Streams tokens to ``on_token`` when possible."""
        payload: dict[str, Any] = {
            "model": self.settings.model,
            "messages": messages,
            "temperature": self.settings.temperature if temperature is None else temperature,
            "max_tokens": self.settings.max_tokens if max_tokens is None else max_tokens,
            "stream": bool(stream and on_token is not None),
        }
        if self.settings.lite_mode:
            payload["max_tokens"] = min(512, payload["max_tokens"])
        started = time.monotonic()
        if payload["stream"]:
            try:
                return self._chat_stream(payload, on_token, started)
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                # some servers reject stream=true; retry once unstreamed
                if not isinstance(exc, httpx.HTTPStatusError):
                    raise LLMError(f"local LLM unreachable at {self.base_url}: {exc}") from exc
                if exc.response.status_code >= 500:
                    raise LLMError(
                        f"local LLM error HTTP {exc.response.status_code}: "
                        f"{exc.response.text[:200]}"
                    ) from exc
                payload["stream"] = False
        return self._chat_once(payload, started)

    def _chat_once(self, payload: dict[str, Any], started: float) -> LLMReply:
        try:
            r = self._client.post("/chat/completions", json=payload)
            r.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise LLMError(
                f"HTTP {exc.response.status_code} from {self.base_url}: "
                f"{exc.response.text[:300]}"
            ) from exc
        except httpx.TransportError as exc:
            raise LLMError(f"local LLM unreachable at {self.base_url}: {exc}") from exc

        data = r.json()
        try:
            choice = data["choices"][0]
            text = choice["message"]["content"] or ""
            finish = choice.get("finish_reason", "")
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"unexpected completion shape: {json.dumps(data)[:300]}") from exc
        usage = data.get("usage") or {}
        return LLMReply(
            text=text,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            model=data.get("model", payload.get("model", "")),
            finish_reason=finish,
            latency_s=time.monotonic() - started,
            streamed=False,
            raw=data,
        )

    def _chat_stream(self, payload: dict[str, Any], on_token: OnToken,
                     started: float) -> LLMReply:
        text_parts: list[str] = []
        usage: dict[str, Any] = {}
        model = payload.get("model", "")
        finish = ""
        with self._client.stream("POST", "/chat/completions", json=payload) as r:
            if r.status_code != 200:
                body = r.read().decode("utf-8", "replace")
                raise httpx.HTTPStatusError(
                    f"HTTP {r.status_code}", request=r.request, response=r
                )
            for line in r.iter_lines():
                if not line:
                    continue
                line = line.strip()
                if not line.startswith("data:"):
                    continue
                data = line[len("data:"):].strip()
                if data == "[DONE]":
                    break
                try:
                    chunk = json.loads(data)
                except json.JSONDecodeError:
                    continue
                model = chunk.get("model") or model
                if chunk.get("usage"):
                    usage = chunk["usage"]
                for ch in chunk.get("choices") or []:
                    delta = ch.get("delta") or {}
                    piece = delta.get("content")
                    if piece:
                        text_parts.append(piece)
                        on_token(piece)
                    if ch.get("finish_reason"):
                        finish = ch["finish_reason"]
        if not text_parts:
            raise LLMError("No content received from the model stream")
        return LLMReply(
            text="".join(text_parts),
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            model=model,
            finish_reason=finish,
            latency_s=time.monotonic() - started,
            streamed=True,
        )