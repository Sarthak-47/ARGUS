"""Unified LLM interface across Ollama (local) and cloud providers (BYOK).

One ``complete(system, user)`` method, four cloud backends plus local Ollama, all
spoken over httpx so we avoid heavy per-vendor SDKs. The factory ``get_provider``
reads Settings, resolves the active provider via the priority chain, and returns
``None`` when nothing is configured (raw-scan-only mode).
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import httpx

from argus.config.defaults import PROVIDER_ENDPOINTS
from argus.config.settings import Settings


class LLMError(RuntimeError):
    """Raised when an LLM call fails in a way the caller should know about."""

    used: tuple[int, int] | None = None  # tokens billed even though it failed


# Rate limits (429) and brief overloads (503) are normal on free tiers (Groq's
# free plan allows a handful of requests a minute), so a cloud call waits as
# told and retries a few times before failing. Waits are capped so a scan never
# stalls for minutes on one call.
RETRY_STATUSES = (429, 503)
MAX_ATTEMPTS = 3
MAX_WAIT_SECONDS = 30.0
_sleep = time.sleep


def _retry_wait(resp: httpx.Response, attempt: int) -> float:
    raw = resp.headers.get("retry-after", "")
    try:
        wait = float(raw)
    except ValueError:
        wait = 2.0 * (2 ** attempt)  # no usable header (or an HTTP date): back off
    return max(0.0, min(wait, MAX_WAIT_SECONDS))


def _post(url: str, **kwargs) -> httpx.Response:
    """``httpx.post`` that honours 429/503 ``retry-after`` for a few attempts."""
    for attempt in range(MAX_ATTEMPTS):
        r = httpx.post(url, **kwargs)
        if r.status_code not in RETRY_STATUSES or attempt == MAX_ATTEMPTS - 1:
            return r
        _sleep(_retry_wait(r, attempt))
    return r  # pragma: no cover - loop always returns


@dataclass
class LLMResult:
    text: str
    provider: str
    model: str
    tokens_in: int | None = None  # as the provider counted them
    tokens_out: int | None = None


def _count(usage: object, *keys: str) -> int | None:
    """Add up token counts, or None when the answer carries none."""
    found = [usage[k] for k in keys if isinstance(usage.get(k), int)] if isinstance(usage, dict) else []
    return sum(found) if found else None


MAX_ANSWER = 16_000  # tokens: far above any answer Argus asks for, thinking included


class BaseProvider:
    name = "base"
    most_written = MAX_ANSWER  # the longest answer that can come back, for the spending limit

    def __init__(self, model: str, timeout: float = 90.0):
        self.model = model
        self.timeout = timeout

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResult:  # pragma: no cover
        raise NotImplementedError

    def available(self) -> bool:
        return True


class OllamaProvider(BaseProvider):
    name = "local"

    def __init__(self, model: str, host: str | None = None, timeout: float = 180.0):
        super().__init__(model, timeout)
        self.url = host or PROVIDER_ENDPOINTS["ollama"]

    def available(self) -> bool:
        base = self.url.replace("/api/chat", "")
        try:
            r = httpx.get(f"{base}/api/tags", timeout=3.0)
            return r.status_code == 200
        except httpx.HTTPError:
            return False

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResult:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            # Ollama's default context is 4096 tokens, which silently cut off
            # the 8,000-character file excerpts deep review and taint tracing send.
            "options": {"temperature": 0.1, "num_ctx": 8192},
        }
        if json_mode:
            payload["format"] = "json"
        try:
            r = httpx.post(self.url, json=payload, timeout=self.timeout)
            r.raise_for_status()
            data = r.json()
        except httpx.HTTPError as exc:
            raise LLMError(f"Ollama request failed: {exc}") from exc
        return LLMResult(data.get("message", {}).get("content", ""), self.name, self.model)


class OpenAICompatProvider(BaseProvider):
    """Groq and OpenRouter both speak the OpenAI chat-completions schema."""

    def __init__(self, name: str, api_key: str, model: str, endpoint: str, timeout: float = 90.0):
        super().__init__(model, timeout)
        self.name = name
        self.api_key = api_key
        self.endpoint = endpoint
        if name == "groq":
            self.most_written = 65_536  # no cap is sent, see complete()

    def available(self) -> bool:
        # Not just "is a key set" — verify the *model* is actually served. A
        # provider can decommission a model while the key stays valid (Groq
        # dropped llama-3.1-70b-versatile), which used to report a misleading
        # "reachable" in `argus status` while every real call failed. If the
        # model list can't be fetched (offline/transient), fall back to the
        # key check rather than falsely reporting unavailable.
        if not self.api_key:
            return False
        models_url = self.endpoint.replace("/chat/completions", "/models")
        try:
            r = httpx.get(models_url, headers={"Authorization": f"Bearer {self.api_key}"}, timeout=5.0)
            if r.status_code != 200:
                return True
            ids = {m.get("id") for m in r.json().get("data", [])}
            return self.model in ids if ids else True
        except httpx.HTTPError:
            return True

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResult:
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        if self.name == "openrouter":
            headers["HTTP-Referer"] = "https://github.com/Sarthak-47/ARGUS"
            headers["X-Title"] = "Argus"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.1,
        }
        # Not for Groq: its free plan allows 8,000 tokens a minute, and its docs
        # don't say whether a requested length counts against that.
        if self.name != "groq":
            payload["max_tokens"] = MAX_ANSWER
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        try:
            r = _post(self.endpoint, json=payload, headers=headers, timeout=self.timeout)
            r.raise_for_status()
            data = r.json()
        except httpx.HTTPError as exc:
            raise LLMError(f"{self.name} request failed: {exc}") from exc
        usage = data.get("usage")
        return LLMResult(data["choices"][0]["message"]["content"], self.name, self.model,
                         _count(usage, "prompt_tokens"), _count(usage, "completion_tokens"))


class ClaudeProvider(BaseProvider):
    name = "claude"

    def __init__(self, api_key: str, model: str, timeout: float = 180.0):
        super().__init__(model, timeout)
        self.api_key = api_key
        self.endpoint = PROVIDER_ENDPOINTS["claude"]

    def available(self) -> bool:
        return bool(self.api_key)

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResult:
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        # Current Claude models (4.7+) reject non-default sampling parameters
        # with HTTP 400, so no ``temperature`` is sent. Thinking is adaptive and
        # counts toward ``max_tokens``, so the cap leaves room for it — 4096 used
        # to truncate the JSON answer. ``fallbacks: "default"`` lets the API
        # re-run a request its safety classifiers decline on a suitable model
        # (a security reviewer reads a lot of exploit-shaped code).
        headers["anthropic-beta"] = "server-side-fallback-2026-07-01"
        payload = {
            "model": self.model,
            "max_tokens": MAX_ANSWER,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "fallbacks": "default",
        }
        try:
            r = _post(self.endpoint, json=payload, headers=headers, timeout=self.timeout)
            r.raise_for_status()
            data = r.json()
        except httpx.HTTPError as exc:
            raise LLMError(f"Claude request failed: {exc}") from exc
        usage = data.get("usage")
        used_in = _count(usage, "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
        used_out = _count(usage, "output_tokens")
        if data.get("stop_reason") == "refusal":
            # Surface as a failure so the provider chain can move on, instead
            # of parsing an empty answer as "no opinion".
            refused = LLMError("Claude declined the request (stop_reason=refusal)")
            refused.used = (used_in or 0, used_out or 0)
            raise refused
        parts = data.get("content", [])
        text = "".join(p.get("text", "") for p in parts if p.get("type") == "text")
        return LLMResult(text, self.name, self.model, used_in, used_out)


class GeminiProvider(BaseProvider):
    name = "gemini"

    def __init__(self, api_key: str, model: str, timeout: float = 90.0):
        super().__init__(model, timeout)
        self.api_key = api_key

    def available(self) -> bool:
        return bool(self.api_key)

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResult:
        base = PROVIDER_ENDPOINTS["gemini"]
        # Key in a header, not the query string — URLs end up in proxy and
        # error logs (httpx includes the URL in its exception text).
        url = f"{base}/{self.model}:generateContent"
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": MAX_ANSWER},
        }
        if json_mode:
            payload["generationConfig"]["responseMimeType"] = "application/json"
        try:
            r = _post(url, json=payload, headers={"x-goog-api-key": self.api_key}, timeout=self.timeout)
            r.raise_for_status()
            data = r.json()
        except httpx.HTTPError as exc:
            raise LLMError(f"Gemini request failed: {exc}") from exc
        usage = data.get("usageMetadata")
        used = (_count(usage, "promptTokenCount"), _count(usage, "candidatesTokenCount", "thoughtsTokenCount"))
        cands = data.get("candidates", [])
        if not cands:
            return LLMResult("", self.name, self.model, *used)
        parts = cands[0].get("content", {}).get("parts", [])
        text = "".join(p.get("text", "") for p in parts)
        return LLMResult(text, self.name, self.model, *used)


def build_provider(name: str, settings: Settings) -> BaseProvider | None:
    """Instantiate a provider by name from settings (no availability check)."""
    if name == "local":
        model = settings.local_model or "qwen2.5-coder:7b"
        return OllamaProvider(model)
    if name in ("groq", "openrouter"):
        key = settings.cloud_key(name)
        if not key:
            return None
        return OpenAICompatProvider(name, key, settings.cloud_model(name), PROVIDER_ENDPOINTS[name])
    if name == "claude":
        key = settings.cloud_key("claude")
        return ClaudeProvider(key, settings.cloud_model("claude")) if key else None
    if name == "gemini":
        key = settings.cloud_key("gemini")
        return GeminiProvider(key, settings.cloud_model("gemini")) if key else None
    return None


class FallbackProvider(BaseProvider):
    """Try an ordered list of providers, moving on when one fails.

    Cloud models get rotated out (Groq decommissioned its default; Anthropic
    retired Claude 3.5 Sonnet) and free tiers rate-limit, and before this a
    single failing provider meant every finding silently skipped AI review.
    Now a failed call is retried on the next provider in the chain, and a
    provider that fails :attr:`DEMOTE_AFTER` calls in a row is dropped for the
    rest of the run so later calls don't each pay for a doomed request first.

    ``name``/``model`` always report the provider currently in use, so reports
    and the live feed show who actually answered.
    """

    DEMOTE_AFTER = 2

    def __init__(self, providers: list[BaseProvider], on_switch=None):
        if not providers:
            raise ValueError("FallbackProvider needs at least one provider")
        self.providers = list(providers)
        self._active = 0
        self._fails = [0] * len(self.providers)
        self._on_switch = on_switch
        self.timeout = self.providers[0].timeout

    @property
    def current(self) -> BaseProvider:
        return self.providers[self._active]

    @property
    def name(self) -> str:  # type: ignore[override]
        return self.current.name

    @property
    def model(self) -> str:  # type: ignore[override]
        return self.current.model

    def available(self) -> bool:
        return self.current.available()

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResult:
        last: LLMError | None = None
        for idx in range(self._active, len(self.providers)):
            prov = self.providers[idx]
            try:
                res = prov.complete(system, user, json_mode=json_mode)
            except LLMError as exc:
                last = exc
                self._fails[idx] += 1
                if idx == self._active and self._fails[idx] >= self.DEMOTE_AFTER and idx + 1 < len(self.providers):
                    self._active = idx + 1
                    if self._on_switch:
                        nxt = self.providers[self._active]
                        self._on_switch(prov, nxt, exc)
                continue
            self._fails[idx] = 0
            return res
        raise last or LLMError("no provider could answer")


def _build_candidates(settings: Settings) -> list[BaseProvider]:
    """Usable providers in fallback order, honouring the privacy boundary.

    Argus's local mode exists so source code never leaves the machine — so if
    the user's primary provider is local, the chain stops there: a failing
    Ollama must never quietly spill code to a cloud API. A cloud primary may
    fall back to the user's other configured cloud keys and then to local.
    """
    names = settings.provider_order()
    if not names:
        return []
    if names[0] == "local":
        names = ["local"]
    else:
        # Other cloud keys first (comparable speed), local last — a local
        # model can be an order of magnitude slower on a large scan.
        names = [n for n in names if n != "local"] + (["local"] if "local" in names else [])
    out: list[BaseProvider] = []
    for name in names:
        prov = build_provider(name, settings)
        if prov is None:
            continue
        # Only include Ollama if it's actually running — otherwise every
        # fallback attempt would wait on a dead socket.
        if prov.name == "local" and not prov.available():
            continue
        out.append(prov)
    return out


def get_provider(settings: Settings, on_switch=None) -> BaseProvider | None:
    """Resolve the active provider (with runtime fallback), or None for raw-scan-only mode.

    ``on_switch(old, new, error)`` is called when the chain gives up on a
    provider mid-run, so callers can tell the user who is answering now.
    """
    from argus.llm.spend import Metered, budget

    candidates = [p if p.name == "local" else Metered(p, budget(settings.ai_limit))
                  for p in _build_candidates(settings)]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]
    return FallbackProvider(candidates, on_switch=on_switch)
