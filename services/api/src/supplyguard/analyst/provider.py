"""Language model providers behind one small interface.

Most hosted and local servers speak the OpenAI chat format, so one adapter covers Groq and
the rest; anything else only needs another class with a `complete` method."""

import json
import re
import time
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from supplyguard.config import Settings, get_settings

_MAX_BYTES = 1024 * 1024
_LONGEST_WAIT = 10  # seconds, when the provider asks to wait
PRESETS = {
    # name: (label, base URL, default model)
    "groq": ("Groq", "https://api.groq.com/openai/v1", "openai/gpt-oss-120b"),
    "openai_compatible": ("OpenAI-compatible server", None, None),
}


class NotConfigured(Exception):
    """No provider is set up. The message says what is missing."""


class ProviderError(Exception):
    """The provider did not answer usefully. The message is safe to show."""


@dataclass
class Reply:
    text: str
    model: str
    truncated: bool
    tokens: int | None = None


class Provider(Protocol):
    label: str
    host: str
    model: str

    def complete(self, messages: list[dict[str, str]], max_tokens: int) -> Reply: ...


class OpenAICompatible:
    def __init__(
        self,
        label: str,
        base_url: str,
        model: str,
        api_key: str | None,
        timeout: float = 60,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.label = label
        self.model = model
        self.host = httpx.URL(base_url).host
        self._url = f"{base_url.rstrip('/')}/chat/completions"
        self._key = api_key
        self._timeout = timeout
        self._transport = transport

    def complete(self, messages: list[dict[str, str]], max_tokens: int) -> Reply:
        """Waits once if the usage limit is over in a moment, as is common with free plans."""
        status, raw, retry_after = self._send(messages, max_tokens)
        if status == 429 and retry_after.isdigit() and int(retry_after) <= _LONGEST_WAIT:
            time.sleep(int(retry_after) + 1)
            status, raw, retry_after = self._send(messages, max_tokens)
        if status != 200:
            raise ProviderError(self._explain(status, retry_after))
        return self._read(raw)

    def _send(self, messages: list[dict[str, str]], max_tokens: int) -> tuple[int, bytes, str]:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "max_completion_tokens": max_tokens,
            "temperature": 0.2,
        }
        if "gpt-oss" in self.model:
            body["reasoning_effort"] = "low"  # leaves the token limit to the answer
        headers = {"Authorization": f"Bearer {self._key}"} if self._key else {}
        try:
            with (
                httpx.Client(
                    timeout=self._timeout, transport=self._transport, follow_redirects=False
                ) as http,
                http.stream("POST", self._url, json=body, headers=headers) as resp,
            ):
                raw = b""
                for chunk in resp.iter_bytes():
                    raw += chunk
                    if len(raw) > _MAX_BYTES:
                        raise ProviderError(f"{self.label} sent too large an answer")
                return resp.status_code, raw, resp.headers.get("retry-after", "")
        except httpx.TimeoutException as exc:
            raise ProviderError(f"{self.label} took too long to answer. Try again.") from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"{self.label} could not be reached") from exc

    def _read(self, raw: bytes) -> Reply:
        try:
            data = json.loads(raw)
            choice = data["choices"][0]
            text = choice["message"]["content"]
        except (ValueError, LookupError, TypeError) as exc:
            raise ProviderError(f"{self.label} sent an unreadable answer") from exc
        if not isinstance(text, str) or not text.strip():
            raise ProviderError(f"{self.label} sent an empty answer. Try again.")
        # Some models put their reasoning into the answer itself.
        text = re.sub(r"(?s)^\s*<think>.*?</think>", "", text).strip()
        usage = data.get("usage") or {}
        return Reply(
            text=text,
            model=str(data.get("model") or self.model)[:128],
            truncated=choice.get("finish_reason") == "length",
            tokens=usage.get("total_tokens") if isinstance(usage, dict) else None,
        )

    def _explain(self, status: int, retry_after: str) -> str:
        """Provider messages are not passed on: some repeat part of the key."""
        if status in (401, 403):
            return f"{self.label} rejected the API key. Check SG_LLM_API_KEY."
        if status == 404:
            return f"{self.label} does not offer the model {self.model}. Check SG_LLM_MODEL."
        if status == 413:
            return f"The request was too large for {self.label}. Lower SG_LLM_EVIDENCE_CHARS."
        if status == 429:
            wait = f" Try again in {retry_after} seconds." if retry_after.isdigit() else ""
            return f"The usage limit at {self.label} is reached.{wait}"
        return f"{self.label} answered with an error ({status}). Try again later."


def get_provider(settings: Settings | None = None) -> Provider:
    s = settings or get_settings()
    if not s.llm_provider:
        raise NotConfigured("No language model is set up")
    if s.llm_provider not in PRESETS:
        raise NotConfigured(f"SG_LLM_PROVIDER must be one of: {', '.join(PRESETS)}")
    label, base_url, model = PRESETS[s.llm_provider]
    base_url, model = s.llm_base_url or base_url, s.llm_model or model
    if not base_url or not model:
        raise NotConfigured("SG_LLM_BASE_URL and SG_LLM_MODEL are needed for this provider")
    key = s.llm_api_key.get_secret_value() if s.llm_api_key else ""
    if s.llm_provider == "groq" and not key:
        raise NotConfigured("SG_LLM_API_KEY is not set")
    return OpenAICompatible(label, base_url, model, key or None, s.llm_timeout_seconds)
