"""A small web server that plays the model for Claude Code, Codex and Gemini CLI.

It speaks as much of Anthropic Messages, OpenAI Responses and Gemini generateContent as these programs
need. It follows a script: first it asks for the search tool of Beehaus, then it answers with a piece of
text that it cut out of the result. It writes down every request.
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator

QUERY = "login cookie shop"
THOUGHT = "A thought about marmalade that nobody said."
BEFORE = "I will look in your old chats."
LOOKING = "I will see which tools there are."
FIND_TOOLS = {
    "tool_search": "beehaus search read timeline status",
    "ToolSearch": "select:" + ",".join(f"mcp__beehaus__{name}" for name in ("search", "read", "timeline", "status")),
}
NOTHING_FOUND = "The search gave me nothing to quote."
SMALL_ANSWER = "Fine."


def _texts(value: Any) -> Iterator[str]:
    """Return every string that is anywhere in value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for inner in value.values():
            yield from _texts(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _texts(inner)


def _joined(value: Any) -> str:
    return "\n".join(_texts(value))


class Seen:
    """What one request had in it, in the same form for all three interfaces."""

    def __init__(self, path: str, body: dict[str, Any]) -> None:
        self.path = path
        self.body = body
        self.tools: dict[str, dict[str, Any]] = {}
        self.instructions = ""
        self.messages: list[Any] = []
        self.results: list[Any] = []
        self.finder = ""  # Codex and Claude Code can show a tool only after the model looked for it


def _read_anthropic(seen: Seen) -> None:
    body = seen.body
    seen.tools = {tool["name"]: tool for tool in body.get("tools") or [] if "name" in tool}
    seen.instructions = _joined(body.get("system"))
    seen.messages = body.get("messages") or []
    looked = set()
    for message in seen.messages:
        content = message.get("content")
        for part in content if isinstance(content, list) else []:
            if part.get("type") == "tool_use" and part.get("name") == "ToolSearch":
                looked.add(part.get("id"))
            elif part.get("type") == "tool_result" and part.get("tool_use_id") not in looked:
                seen.results.append(part.get("content"))
    if "ToolSearch" in seen.tools and not looked:
        seen.finder = "ToolSearch"


def _read_openai(seen: Seen) -> None:
    body = seen.body
    given = body.get("input")
    seen.messages = given if isinstance(given, list) else [given]
    late = [item for item in seen.messages if isinstance(item, dict) and item.get("type") == "tool_search_output"]
    for tool in [*(body.get("tools") or []), *(tool for item in late for tool in item.get("tools") or [])]:
        if tool.get("type") == "tool_search" and not late:
            seen.finder = "tool_search"
        elif tool.get("type") == "namespace":
            for inner in tool.get("tools") or []:
                seen.tools[f"{tool['name']}/{inner['name']}"] = inner
        elif "name" in tool:
            seen.tools[tool["name"]] = tool
    seen.instructions = body.get("instructions") or ""
    for item in seen.messages:
        if isinstance(item, dict) and item.get("type") == "function_call_output":
            seen.results.append(item.get("output"))


def _read_gemini(seen: Seen) -> None:
    body = seen.body
    for group in body.get("tools") or []:
        for tool in group.get("functionDeclarations") or []:
            seen.tools[tool["name"]] = tool
    seen.instructions = _joined(body.get("systemInstruction"))
    seen.messages = body.get("contents") or []
    for message in seen.messages:
        for part in message.get("parts") or []:
            if "functionResponse" in part:
                seen.results.append(part["functionResponse"].get("response"))


class Reply:
    def __init__(self, text: str, thought: str = "", tool: str = "", arguments: dict[str, Any] | None = None) -> None:
        self.text = text
        self.thought = thought
        self.tool = tool
        self.arguments = arguments or {}


def _events(events: list[dict[str, Any]]) -> bytes:
    return "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events).encode()


def _write_anthropic(reply: Reply, number: int, model: str) -> tuple[dict[str, Any], bytes]:
    blocks: list[tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]] = []
    if reply.thought:
        blocks.append((
            {"type": "thinking", "thinking": reply.thought, "signature": "none"},
            {"type": "thinking", "thinking": "", "signature": ""},
            [{"type": "thinking_delta", "thinking": reply.thought}, {"type": "signature_delta", "signature": "none"}],
        ))
    text = {"type": "text", "text": reply.text}
    blocks.append((text, {"type": "text", "text": ""}, [{"type": "text_delta", "text": reply.text}]))
    if reply.tool:
        call = {"type": "tool_use", "id": f"toolu_{number}", "name": reply.tool}
        delta = {"type": "input_json_delta", "partial_json": json.dumps(reply.arguments)}
        blocks.append(({**call, "input": reply.arguments}, {**call, "input": {}}, [delta]))
    stop = "tool_use" if reply.tool else "end_turn"
    usage = {"input_tokens": 10, "output_tokens": 10}
    message = {"id": f"msg_{number}", "type": "message", "role": "assistant", "model": model, "usage": usage}
    whole = {**message, "content": [block for block, _, _ in blocks], "stop_reason": stop, "stop_sequence": None}
    start = {**message, "content": [], "stop_reason": None, "stop_sequence": None}
    events: list[dict[str, Any]] = [{"type": "message_start", "message": start}]
    for index, (_, empty, deltas) in enumerate(blocks):
        events.append({"type": "content_block_start", "index": index, "content_block": empty})
        events += [{"type": "content_block_delta", "index": index, "delta": delta} for delta in deltas]
        events.append({"type": "content_block_stop", "index": index})
    ended = {"stop_reason": stop, "stop_sequence": None}
    events.append({"type": "message_delta", "delta": ended, "usage": {"output_tokens": 10}})
    events.append({"type": "message_stop"})
    return whole, _events(events)


def _write_openai(reply: Reply, number: int, model: str) -> tuple[dict[str, Any], bytes]:
    items: list[dict[str, Any]] = []
    if reply.thought:
        summary = [{"type": "summary_text", "text": reply.thought}]
        items.append({"type": "reasoning", "id": f"rs_{number}", "summary": summary, "encrypted_content": "none"})
    content = [{"type": "output_text", "text": reply.text, "annotations": []}]
    message = {"type": "message", "id": f"msg_{number}", "role": "assistant", "status": "completed"}
    items.append({**message, "content": content, "phase": "commentary" if reply.tool else "final_answer"})
    if reply.tool == "tool_search":
        call = {"type": "tool_search_call", "id": f"ts_{number}", "call_id": f"call_{number}", "execution": "client"}
        items.append({**call, "arguments": reply.arguments, "status": "completed"})
    elif reply.tool:
        space, _, name = reply.tool.rpartition("/")
        call = {"type": "function_call", "id": f"fc_{number}", "call_id": f"call_{number}", "name": name}
        if space:
            call["namespace"] = space
        items.append({**call, "arguments": json.dumps(reply.arguments), "status": "completed"})
    usage = {
        "input_tokens": 10,
        "input_tokens_details": {"cached_tokens": 0},
        "output_tokens": 10,
        "output_tokens_details": {"reasoning_tokens": 0},
        "total_tokens": 20,
    }
    response = {"id": f"resp_{number}", "object": "response", "created_at": 0, "model": model}
    whole = {**response, "status": "completed", "output": items, "usage": usage}
    events = [{"type": "response.created", "response": {**response, "status": "in_progress", "output": []}}]
    for index, item in enumerate(items):
        events.append({"type": "response.output_item.added", "output_index": index, "item": item})
        events.append({"type": "response.output_item.done", "output_index": index, "item": item})
    events.append({"type": "response.completed", "response": whole})
    return whole, _events(events)


def _write_gemini(reply: Reply, number: int, model: str) -> tuple[dict[str, Any], bytes]:
    parts: list[dict[str, Any]] = []
    if reply.thought:
        parts.append({"text": reply.thought, "thought": True})
    parts.append({"text": reply.text})
    if reply.tool:
        parts.append({"functionCall": {"id": f"call_{number}", "name": reply.tool, "args": reply.arguments}})
    answer = {
        "candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP", "index": 0}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 10, "totalTokenCount": 20},
        "modelVersion": model,
        "responseId": f"r{number}",
    }
    return answer, f"data: {json.dumps(answer)}\r\n\r\n".encode()


class FakeModel:
    """The server. piece is a pattern: the text that the model cuts out of the result of the search."""

    def __init__(self, piece: str, tool: str = "search") -> None:
        self.piece = re.compile(piece)
        self.tool = re.compile(rf"beehaus.*[_/]{re.escape(tool)}")
        self.requests: list[Seen] = []
        self.other: list[str] = []
        self._lock = threading.Lock()
        model = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def _send(self, status: int, data: bytes, kind: str = "application/json") -> None:
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            def do_HEAD(self) -> None:
                self._send(200, b"")

            def do_GET(self) -> None:
                model.other.append(f"GET {self.path}")
                self._send(404, b'{"error": {"message": "not here"}}')

            def do_POST(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = None
                status, data, kind = model.answer(self.path, body if isinstance(body, dict) else {})
                self._send(status, data, kind)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def answer(self, address: str, body: dict[str, Any]) -> tuple[int, bytes, str]:
        path = address.partition("?")[0]
        if path.endswith("count_tokens"):
            return 200, b'{"input_tokens": 10}', "application/json"
        if path.endswith(":countTokens"):
            return 200, b'{"totalTokens": 10}', "application/json"
        if path.endswith("/messages"):
            read, write, stream = _read_anthropic, _write_anthropic, bool(body.get("stream"))
        elif path.endswith("/responses"):
            read, write, stream = _read_openai, _write_openai, bool(body.get("stream"))
        elif path.endswith((":generateContent", ":streamGenerateContent")):
            read, write, stream = _read_gemini, _write_gemini, path.endswith(":streamGenerateContent")
        else:
            with self._lock:
                self.other.append(f"POST {path}")
            return 404, b'{"error": {"message": "not here"}}', "application/json"
        seen = Seen(path, body)
        read(seen)
        with self._lock:
            self.requests.append(seen)
            number = len(self.requests)
        whole, events = write(self._reply(seen), number, str(body.get("model") or "fake"))
        if stream:
            return 200, events, "text/event-stream"
        return 200, json.dumps(whole).encode(), "application/json"

    def _reply(self, seen: Seen) -> Reply:
        if seen.results:
            found = self.piece.search(_joined(seen.results))
            return Reply(self.final_answer(found.group(0)) if found else NOTHING_FOUND, THOUGHT)
        name = next((name for name in seen.tools if self.tool.fullmatch(name.replace("mcp__", "").replace("mcp_", ""))), "")
        if name:
            return Reply(BEFORE, THOUGHT, name, {"query": QUERY})
        if seen.finder and "beehaus" in json.dumps(seen.body):
            return Reply(LOOKING, "", seen.finder, {"query": FIND_TOOLS[seen.finder]})
        return Reply(SMALL_ANSWER)

    @staticmethod
    def final_answer(piece: str) -> str:
        return f"Your old chat says {piece}, so set SameSite to Lax."
