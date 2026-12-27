"""A minimal OpenAI-compatible client, stdlib only (urllib).

It talks to the endpoint directly: proxy settings are ignored, because the
endpoint is the site's own engine and a probe has no reason to leave the
node. SOCAIR_PROBE_API_KEY, when set, is sent as a bearer token.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .protocol import Decoding

_MAX_BODY = 4 << 20
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,255}$")


class EngineError(Exception):
    """The endpoint did not answer as an OpenAI-compatible engine."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects so a hostile endpoint cannot trigger SSRF or
    exfiltrate SOCAIR_PROBE_API_KEY to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise EngineError(f"endpoint attempted HTTP {code} redirect, which is refused")


def validate_model_id(model_id: str) -> str:
    """Validate a model id returned by /v1/models or SOCAIR_PROBE_MODEL before
    passing it to external CLI wrappers (prevents --model_args kwarg injection
    or leading-flag argument confusion)."""
    mid = (model_id or "").strip()
    if not _MODEL_ID_RE.match(mid):
        raise EngineError(
            f"invalid model id {mid!r}: must start with alphanumeric and contain only [A-Za-z0-9_./:@-] (no commas, whitespace, '=', or leading '-')"
        )
    return mid


@dataclass(frozen=True)
class Completion:
    text: str
    tokens: list[str] | None
    token_logprobs: list[float] | None
    top_logprobs: list[dict[str, float]] | None = None


class Engine:
    def __init__(self, base_url: str, timeout: float = 120.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.api_key = os.environ.get("SOCAIR_PROBE_API_KEY") or None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        self._logprobs = True
        self._chat_logprobs = True
        self._models: list[dict[str, Any]] | None = None

    def _call(self, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base_url + path, data=data, method="GET" if body is None else "POST")
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.api_key:
            req.add_header("Authorization", "Bearer " + self.api_key)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(_MAX_BODY + 1)
        except urllib.error.HTTPError as e:
            e.close()
            raise EngineError(f"{path}: HTTP {e.code}") from e
        except (urllib.error.URLError, OSError) as e:
            raise EngineError(f"{path}: {e}") from e
        if len(raw) > _MAX_BODY:
            raise EngineError(f"{path}: answer over {_MAX_BODY} bytes")
        try:
            out = json.loads(raw)
        except ValueError as e:
            raise EngineError(f"{path}: not JSON") from e
        if not isinstance(out, dict):
            raise EngineError(f"{path}: not a JSON object")
        return out

    def models(self) -> list[dict[str, Any]]:
        if self._models is None:
            data = self._call("/v1/models").get("data")
            if not isinstance(data, list) or not data or not all(isinstance(m, dict) for m in data):
                raise EngineError("/v1/models lists no model")
            self._models = data
        return self._models

    def model_id(self) -> str:
        """The model to probe: SOCAIR_PROBE_MODEL, else the first one listed."""
        wanted = os.environ.get("SOCAIR_PROBE_MODEL")
        if wanted:
            return wanted
        return str(self.models()[0].get("id", ""))

    def owned_by(self) -> str:
        return str(self.models()[0].get("owned_by", ""))

    def complete(self, prompt: str, decoding: Decoding) -> Completion:
        """A completion with the given decoding, with token logprobs when the
        engine gives them. An engine that refuses the logprobs parameter is
        asked again without it, and not asked for them again."""
        body: dict[str, Any] = {"model": self.model_id(), "prompt": prompt, **decoding.as_json()}
        if self._logprobs:
            try:
                return _completion(self._call("/v1/completions", {**body, "logprobs": 1}))
            except EngineError as e:
                if "HTTP 400" not in str(e):
                    raise
                self._logprobs = False
        return _completion(self._call("/v1/completions", body))


    def chat(
        self,
        messages: list[dict[str, str]],
        decoding: Decoding,
        top_logprobs: int | None = None,
    ) -> Completion:
        """A chat completion with the given decoding: the engine applies the
        model's own chat template, as it does when it serves the model.

        When top_logprobs is set, asks for per-token top-k logprobs and falls
        back cleanly without them if the engine refuses the parameter.
        """
        body: dict[str, Any] = {"model": self.model_id(), "messages": messages, **decoding.as_json()}
        if top_logprobs and self._chat_logprobs:
            try:
                resp = self._call(
                    "/v1/chat/completions",
                    {**body, "logprobs": True, "top_logprobs": int(top_logprobs)},
                )
                return _chat_completion(resp)
            except EngineError as e:
                if "HTTP 400" not in str(e) and "HTTP 422" not in str(e):
                    raise
                self._chat_logprobs = False
        return _chat_completion(self._call("/v1/chat/completions", body))


def _chat_completion(resp: dict[str, Any]) -> Completion:
    choices = resp.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise EngineError("/v1/chat/completions: want exactly one choice")
    message = choices[0].get("message")
    text = message.get("content") if isinstance(message, dict) else None
    if not isinstance(text, str):
        raise EngineError("/v1/chat/completions: the choice has no message content")
    tokens, token_lps, top_lps = _parse_chat_logprobs(choices[0].get("logprobs"))
    return Completion(text=text, tokens=tokens, token_logprobs=token_lps, top_logprobs=top_lps)


def _parse_chat_logprobs(lp: Any) -> tuple[list[str] | None, list[float] | None, list[dict[str, float]] | None]:
    if not isinstance(lp, dict):
        return None, None, None
    content = lp.get("content")
    if not isinstance(content, list) or not content:
        return None, None, None
    tokens: list[str] = []
    token_lps: list[float] = []
    top_lps: list[dict[str, float]] = []
    for item in content:
        if not isinstance(item, dict):
            return None, None, None
        tok = item.get("token")
        val = item.get("logprob")
        if not isinstance(tok, str) or not isinstance(val, (int, float)):
            return None, None, None
        tokens.append(tok)
        token_lps.append(float(val))
        step_top: dict[str, float] = {}
        raw_top = item.get("top_logprobs")
        if isinstance(raw_top, list):
            for entry in raw_top:
                if isinstance(entry, dict) and isinstance(entry.get("token"), str) and isinstance(entry.get("logprob"), (int, float)):
                    step_top[entry["token"]] = float(entry["logprob"])
        if not step_top:
            step_top[tok] = float(val)
        top_lps.append(step_top)
    return tokens, token_lps, top_lps


def _completion(resp: dict[str, Any]) -> Completion:
    choices = resp.get("choices")
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise EngineError("/v1/completions: want exactly one choice")
    text = choices[0].get("text")
    if not isinstance(text, str):
        raise EngineError("/v1/completions: the choice has no text")
    tokens = logprobs = None
    lp = choices[0].get("logprobs")
    if isinstance(lp, dict):
        t, p = lp.get("tokens"), lp.get("token_logprobs")
        if isinstance(t, list) and isinstance(p, list) and len(t) == len(p):
            if all(isinstance(x, str) for x in t) and all(isinstance(x, (int, float)) for x in p):
                tokens, logprobs = t, [float(x) for x in p]
    return Completion(text=text, tokens=tokens, token_logprobs=logprobs)
