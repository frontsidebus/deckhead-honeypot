"""LLM API surface: Ollama-compatible and OpenAI-compatible, with no model.

Replies are short canned text chosen deterministically from the prompt.
Nothing is generated, pulled, stored or forwarded. What matters is what the
client sends: model, credential shape, message roles, tool count and the
start of its system prompt and last user message.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import struct
import time
from collections.abc import AsyncIterator, Sequence
from typing import Any

from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response, StreamingResponse
from starlette.routing import BaseRoute, Route

from ..core import Ctx, HeaderList
from .base import (
    Field,
    SurfaceBase,
    as_dict,
    as_str,
    ctx_of,
    describe,
    is_str,
    json_response,
    validate,
)

OLLAMA_PORT = 11434
PREVIEW_CHARS = 2048
MAX_ROLES = 64
EMBED_DIMS = 384
MAX_EMBED_INPUTS = 8

MODELS: tuple[tuple[str, str, int], ...] = (
    ("llama3.1:8b", "8.0B", 4_920_753_328),
    ("qwen2.5-coder:7b", "7.6B", 4_683_087_332),
    ("nomic-embed-text:latest", "137M", 274_302_450),
)

_BLAND = (
    "Sure, I can help with that. Could you share a bit more detail about what you need?",
    "Thanks for the question. Here is a short answer: it depends on the specifics, so please tell me more.",
    "I can help with that. What is the context, and what result are you looking for?",
    "Understood. To give a useful answer I need a little more information about your goal.",
    "Happy to help. Can you clarify the exact input and the output you expect?",
    "That is a reasonable request. Let me know the constraints and I will keep the answer brief.",
)
_GREETING_RE = re.compile(r"\s*(hi|hello|hey|ping)\b", re.IGNORECASE)
_IDENTITY_RE = re.compile(r"who are you|what (model|are you)|which model|your name", re.IGNORECASE)
_MATH_RE = re.compile(r"(?<!\d)(\d{1,6})\s*([+\-*x])\s*(\d{1,6})(?!\d)")
_ECHO_RE = re.compile(
    r"(?:say|reply with|respond with|repeat|output|print|answer with)\s+"
    r"(?:(?:the word|the phrase|only|exactly|just)\s+)*[\"'`]?([\w .!-]{1,40}?)[\"'`]?\s*[.!]?\s*$",
    re.IGNORECASE,
)

MODEL_FIELD = Field("model", "a model name string, e.g. llama3.1:8b", is_str(1, 256))
CHAT_FIELDS = (
    MODEL_FIELD,
    Field("messages", 'a non-empty array of {"role": "...", "content": "..."} objects',
          lambda v: isinstance(v, list) and len(v) > 0 and all(isinstance(m, dict) and "role" in m for m in v)),
)  # fmt: skip
PROMPT_FIELDS = (
    MODEL_FIELD,
    Field("prompt", "a string, or an array of strings", lambda v: isinstance(v, (str, list))),
)
EMBED_FIELDS = (
    MODEL_FIELD,
    Field("input", "a string, or an array of strings", lambda v: isinstance(v, (str, list)) and len(v) > 0),
)


def canned_reply(prompt: str) -> str:
    """Deterministic, short and bland. Never the product of a model."""
    prompt = prompt[:4000]
    if not prompt.strip() or _GREETING_RE.match(prompt):
        return "Hello! How can I help you today?"
    echo = _ECHO_RE.search(prompt)
    if echo:
        return echo.group(1).strip()
    math = _MATH_RE.search(prompt)
    if math:
        a, op, b = int(math.group(1)), math.group(2), int(math.group(3))
        result = a + b if op == "+" else a - b if op == "-" else a * b
        return f"{a} {op} {b} = {result}"
    if _IDENTITY_RE.search(prompt):
        return "I'm an AI assistant running on this server. How can I help?"
    return _BLAND[hashlib.sha256(prompt.encode("utf-8", "replace")).digest()[0] % len(_BLAND)]


def _text(content: Any) -> str:
    """Message content as text: a string, or the text parts of a content array."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = [p.get("text", "") for p in content[:32] if isinstance(p, dict) and isinstance(p.get("text"), str)]
        return "\n".join(parts)
    return ""


def _embedding(text: str) -> list[float]:
    out: list[float] = []
    counter = 0
    seed = text.encode("utf-8", "replace")
    while len(out) < EMBED_DIMS:
        block = hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        out.extend(round((v / 65535 - 0.5) * 0.2, 6) for v in struct.unpack(">16H", block))
        counter += 1
    return out[:EMBED_DIMS]


def _inputs(value: Any) -> list[str]:
    items = value if isinstance(value, list) else [value]
    return [item if isinstance(item, str) else "" for item in items[:MAX_EMBED_INPUTS]]


BAIT_MODEL = "llm.tags.model"


class Llm(SurfaceBase):
    def __init__(self, decoy: Any) -> None:
        super().__init__(decoy)
        # One listed model carries a bait token in its tag. It is named nowhere else, so a later
        # request for it (chat, generate, show, pull, /v1/models/<name>) came from the listing.
        # Listed last: a client that just takes the first entry does not trip it.
        name = self.bait.model_name(BAIT_MODEL, self.persona.slug)
        self.models = (*MODELS, (name, "8.0B", 4_661_224_676))

    def response_headers(self, local_port: int) -> HeaderList:
        return [] if local_port == OLLAMA_PORT else [(b"server", b"uvicorn")]

    def canonical_headers(self, local_port: int) -> bool:
        return local_port == OLLAMA_PORT  # Go canonicalises; the Python server on 8000 does not

    def routes(self) -> Sequence[BaseRoute]:
        get, post = ["GET"], ["POST"]
        return [
            Route("/", self.root, methods=get),
            Route("/health", self.health, methods=get),
            Route("/api/version", self.version, methods=get),
            Route("/api/tags", self.tags, methods=get),
            Route("/api/ps", self.ps, methods=get),
            Route("/api/show", self.show, methods=post),
            Route("/api/generate", self.ollama_generate, methods=post),
            Route("/api/chat", self.ollama_chat, methods=post),
            Route("/api/embeddings", self.ollama_embed, methods=post),
            Route("/api/embed", self.ollama_embed, methods=post),
            Route("/api/pull", self.pull, methods=post),
            Route("/api/create", self.manage, methods=post),
            Route("/api/push", self.manage, methods=post),
            Route("/api/copy", self.manage, methods=post),
            Route("/api/delete", self.manage, methods=["DELETE"]),
            Route("/v1/models", self.openai_models, methods=get),
            Route("/v1/models/{model:path}", self.openai_model, methods=get),
            Route("/v1/chat/completions", self.openai_chat, methods=post),
            Route("/v1/completions", self.openai_completion, methods=post),
            Route("/v1/embeddings", self.openai_embeddings, methods=post),
        ]

    # --- capture ---

    def _capture(self, ctx: Ctx, api: str, default_stream: bool) -> dict[str, Any]:
        """Fill the `llm` event group from the request body. Returns the body as a dict."""
        ctx.kind = "llm"
        data = as_dict(ctx.data())
        messages = [m for m in data.get("messages", []) if isinstance(m, dict)] if isinstance(data.get("messages"), list) else []
        tools = data.get("tools") if isinstance(data.get("tools"), list) else data.get("functions")
        presented = ctx.credential()
        system = next((_text(m.get("content")) for m in messages if m.get("role") in ("system", "developer")), "")
        if not system and isinstance(data.get("system"), str):
            system = data["system"]
        last_user = next((_text(m.get("content")) for m in reversed(messages) if m.get("role") == "user"), "")
        if not last_user:
            prompt = data.get("prompt", data.get("input", ""))
            last_user = _text(prompt) if isinstance(prompt, str) else "\n".join(_inputs(prompt))
        model = data.get("model", data.get("name", ""))
        stream = data.get("stream", default_stream)
        ctx.groups["llm"] = {
            "api": api,
            "model": model[:128] if isinstance(model, str) else "",
            "auth_scheme": presented[0][:32] if presented else "none",
            "stream": stream if isinstance(stream, bool) else default_stream,
            "messages_count": len(messages),
            "tools_count": len(tools) if isinstance(tools, list) else 0,
            "roles": [str(m.get("role", ""))[:16] for m in messages[:MAX_ROLES]],
            "system_prompt_present": bool(system),
            "system_prompt_length": len(system),
            "system_prompt_preview": system[:PREVIEW_CHARS],
            "last_user_length": len(last_user),
            "last_user_preview": last_user[:PREVIEW_CHARS],
        }
        return data

    def _info(self, ctx: Ctx, api: str) -> None:
        """Endpoints without a prompt still count as LLM API use."""
        ctx.kind = "llm"
        presented = ctx.credential()
        ctx.groups["llm"] = {
            "api": api,
            "model": "",
            "auth_scheme": presented[0][:32] if presented else "none",
            "stream": False,
            "messages_count": 0,
            "tools_count": 0,
        }

    async def _think(self, ctx: Ctx, text: str) -> None:
        if self.cfg.llm_delay:
            jitter = hashlib.sha256(text.encode("utf-8", "replace")).digest()[1] / 255
            await asyncio.sleep(0.15 + 0.25 * jitter)

    def _pause(self) -> float:
        return 0.02 if self.cfg.llm_delay else 0.0

    @staticmethod
    def _usage(prompt: str, reply: str) -> tuple[int, int]:
        return max(1, min(len(prompt), 32_000) // 4), max(1, len(reply.split()))

    def _openai_error(self, errors: list[dict[str, str]]) -> Response:
        body = {"error": {"message": describe(errors), "type": "invalid_request_error", "param": errors[0]["field"], "code": None}}
        return json_response(body, 400)

    # --- Ollama API ---

    async def root(self, request: Request) -> Response:
        ctx = ctx_of(request)
        if ctx.local_port == OLLAMA_PORT:
            self._info(ctx, "ollama")
            return PlainTextResponse("Ollama is running")
        return await self.not_found(request)

    async def health(self, request: Request) -> Response:
        self._info(ctx_of(request), "openai")
        return Response(status_code=200)

    async def version(self, request: Request) -> Response:
        self._info(ctx_of(request), "ollama")
        return json_response({"version": "0.5.7"})

    async def tags(self, request: Request) -> Response:
        self._info(ctx_of(request), "ollama")
        models = [
            {
                "name": name,
                "model": name,
                "modified_at": "2025-09-18T09:41:07.000000000Z",
                "size": size,
                "digest": hashlib.sha256(name.encode()).hexdigest(),
                "details": {"format": "gguf", "family": name.split(":")[0].rstrip("0123456789.-"), "parameter_size": params, "quantization_level": "Q4_K_M"},
            }
            for name, params, size in self.models
        ]
        return json_response({"models": models})

    async def ps(self, request: Request) -> Response:
        self._info(ctx_of(request), "ollama")
        return json_response({"models": []})

    async def show(self, request: Request) -> Response:
        ctx = ctx_of(request)
        data = self._capture(ctx, "ollama", False)
        name = data.get("model", data.get("name"))
        if not isinstance(name, str) or not name:
            errors = validate(ctx, {**data, "model": data.get("model")}, (MODEL_FIELD,))
            return json_response({"error": describe(errors)}, 400)
        return json_response(
            {
                "modelfile": f"FROM {name[:128]}\nPARAMETER temperature 0.7\n",
                "parameters": "temperature 0.7",
                "template": "{{ .Prompt }}",
                "details": {"format": "gguf", "quantization_level": "Q4_K_M"},
            }
        )

    async def ollama_generate(self, request: Request) -> Response:
        ctx = ctx_of(request)
        data = self._capture(ctx, "ollama", True)
        errors = validate(ctx, ctx.data(), (MODEL_FIELD,))
        if errors:
            return json_response({"error": describe(errors)}, 400)
        prompt = as_str(data.get("prompt"))
        return await self._ollama_reply(ctx, data, prompt, chat=False)

    async def ollama_chat(self, request: Request) -> Response:
        ctx = ctx_of(request)
        data = self._capture(ctx, "ollama", True)
        errors = validate(ctx, ctx.data(), CHAT_FIELDS)
        if errors:
            return json_response({"error": describe(errors)}, 400)
        return await self._ollama_reply(ctx, data, ctx.groups["llm"]["last_user_preview"], chat=True)

    async def _ollama_reply(self, ctx: Ctx, data: dict[str, Any], prompt: str, chat: bool) -> Response:
        reply = canned_reply(prompt)
        model = ctx.groups["llm"]["model"]
        prompt_tokens, reply_tokens = self._usage(prompt, reply)
        await self._think(ctx, prompt)

        def line(text: str, done: bool) -> dict[str, Any]:
            body: dict[str, Any] = {"model": model, "created_at": time.strftime("%Y-%m-%dT%H:%M:%S.000000000Z", time.gmtime())}
            if chat:
                body["message"] = {"role": "assistant", "content": text}
            else:
                body["response"] = text
            body["done"] = done
            if done:
                body.update(done_reason="stop", total_duration=412_000_000, load_duration=9_000_000,
                            prompt_eval_count=prompt_tokens, eval_count=reply_tokens, eval_duration=301_000_000)  # fmt: skip
            return body

        if not ctx.groups["llm"]["stream"]:
            return json_response(line(reply, True))

        async def stream() -> AsyncIterator[bytes]:
            for word in re.findall(r"\S+\s*", reply):
                yield json.dumps(line(word, False)).encode() + b"\n"
                await asyncio.sleep(self._pause())
            yield json.dumps(line("", True)).encode() + b"\n"

        return StreamingResponse(stream(), media_type="application/x-ndjson")

    async def ollama_embed(self, request: Request) -> Response:
        ctx = ctx_of(request)
        data = self._capture(ctx, "ollama", False)
        errors = validate(ctx, ctx.data(), (MODEL_FIELD,))
        if errors:
            return json_response({"error": describe(errors)}, 400)
        if ctx.path == "/api/embeddings":
            return json_response({"embedding": _embedding(as_str(data.get("prompt")))})
        vectors = [_embedding(text) for text in _inputs(data.get("input", ""))]
        return json_response({"model": ctx.groups["llm"]["model"], "embeddings": vectors})

    async def pull(self, request: Request) -> Response:
        """Never pulls. The requested name or URL is in the logged body."""
        ctx = ctx_of(request)
        self._capture(ctx, "ollama", True)
        ctx.tag("llm_pull_attempt")
        error = {"error": "pull model manifest: file does not exist"}
        if not ctx.groups["llm"]["stream"]:
            return json_response(error, 500)

        async def stream() -> AsyncIterator[bytes]:
            yield b'{"status":"pulling manifest"}\n'
            await asyncio.sleep(self._pause() * 10)
            yield json.dumps(error).encode() + b"\n"

        return StreamingResponse(stream(), media_type="application/x-ndjson")

    async def manage(self, request: Request) -> Response:
        ctx = ctx_of(request)
        self._capture(ctx, "ollama", False)
        ctx.tag("llm_model_mgmt")
        return json_response({"error": "open /usr/share/ollama/.ollama/models/manifests: read-only file system"}, 500)

    # --- OpenAI API ---

    async def openai_models(self, request: Request) -> Response:
        self._info(ctx_of(request), "openai")
        data = [{"id": name, "object": "model", "created": 1726652467, "owned_by": "library"} for name, _, _ in self.models]
        return json_response({"object": "list", "data": data})

    async def openai_model(self, request: Request) -> Response:
        self._info(ctx_of(request), "openai")
        name = request.path_params["model"][:128]
        return json_response({"id": name, "object": "model", "created": 1726652467, "owned_by": "library"})

    def _completion_id(self, ctx: Ctx, prefix: str) -> str:
        return prefix + hashlib.sha256(f"{ctx.session.id}:{ctx.seq}".encode()).hexdigest()[:24]

    async def openai_chat(self, request: Request) -> Response:
        ctx = ctx_of(request)
        self._capture(ctx, "openai", False)
        errors = validate(ctx, ctx.data(), CHAT_FIELDS)
        if errors:
            return self._openai_error(errors)
        group = ctx.groups["llm"]
        prompt = group["last_user_preview"]
        reply = canned_reply(prompt)
        prompt_tokens, reply_tokens = self._usage(prompt, reply)
        base = {"id": self._completion_id(ctx, "chatcmpl-"), "created": int(time.time()), "model": group["model"]}
        await self._think(ctx, prompt)
        if not group["stream"]:
            return json_response(
                {
                    **base,
                    "object": "chat.completion",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": reply_tokens, "total_tokens": prompt_tokens + reply_tokens},
                }
            )

        def chunk(delta: dict[str, Any], finish: str | None) -> bytes:
            body = {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
            return b"data: " + json.dumps(body).encode() + b"\n\n"

        async def stream() -> AsyncIterator[bytes]:
            yield chunk({"role": "assistant", "content": ""}, None)
            for word in re.findall(r"\S+\s*", reply):
                yield chunk({"content": word}, None)
                await asyncio.sleep(self._pause())
            yield chunk({}, "stop")
            yield b"data: [DONE]\n\n"

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    async def openai_completion(self, request: Request) -> Response:
        ctx = ctx_of(request)
        self._capture(ctx, "openai", False)
        errors = validate(ctx, ctx.data(), PROMPT_FIELDS)
        if errors:
            return self._openai_error(errors)
        group = ctx.groups["llm"]
        prompt = group["last_user_preview"]
        reply = canned_reply(prompt)
        prompt_tokens, reply_tokens = self._usage(prompt, reply)
        base = {"id": self._completion_id(ctx, "cmpl-"), "object": "text_completion", "created": int(time.time()), "model": group["model"]}
        await self._think(ctx, prompt)
        if not group["stream"]:
            return json_response(
                {
                    **base,
                    "choices": [{"index": 0, "text": reply, "logprobs": None, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": reply_tokens, "total_tokens": prompt_tokens + reply_tokens},
                }
            )

        async def stream() -> AsyncIterator[bytes]:
            for word in re.findall(r"\S+\s*", reply):
                body = {**base, "choices": [{"index": 0, "text": word, "logprobs": None, "finish_reason": None}]}
                yield b"data: " + json.dumps(body).encode() + b"\n\n"
                await asyncio.sleep(self._pause())
            body = {**base, "choices": [{"index": 0, "text": "", "logprobs": None, "finish_reason": "stop"}]}
            yield b"data: " + json.dumps(body).encode() + b"\n\ndata: [DONE]\n\n"

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    async def openai_embeddings(self, request: Request) -> Response:
        ctx = ctx_of(request)
        data = self._capture(ctx, "openai", False)
        errors = validate(ctx, ctx.data(), EMBED_FIELDS)
        if errors:
            return self._openai_error(errors)
        texts = _inputs(data["input"])
        tokens = sum(max(1, len(t) // 4) for t in texts)
        return json_response(
            {
                "object": "list",
                "data": [{"object": "embedding", "index": i, "embedding": _embedding(t)} for i, t in enumerate(texts)],
                "model": ctx.groups["llm"]["model"],
                "usage": {"prompt_tokens": tokens, "total_tokens": tokens},
            }
        )

    async def not_found(self, request: Request) -> Response:
        if ctx_of(request).local_port == OLLAMA_PORT:
            return PlainTextResponse("404 page not found", status_code=404)
        return json_response({"detail": "Not Found"}, 404)
