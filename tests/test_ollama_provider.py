"""Regression tests for the requests sent to Ollama."""

import asyncio
import json
import sys
import unittest
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.services.llm_providers.ollama_provider import OllamaProvider
from src.services.models.llm_models import ChatMessage, ChatRequest, MessageRole

TOOL = {
    "type": "function",
    "function": {
        "name": "get_current_function",
        "description": "Get the current function",
        "parameters": {"type": "object", "properties": {}},
    },
}


def fake_ollama(request):
    """Like Ollama, answer with a tool call unless JSON output was forced."""
    body = json.loads(request.content)
    message = {"role": "assistant", "content": ""}
    if body.get("format") == "json":
        message["content"] = '{"error": "Operation not allowed"}'
    elif body.get("tools"):
        message["tool_calls"] = [
            {"id": "call_1",
             "function": {"name": "get_current_function", "arguments": {}}}
        ]
    return httpx.Response(200, text=json.dumps({"message": message, "done": True}))


class OllamaToolCallTests(unittest.TestCase):
    def setUp(self):
        self.provider = OllamaProvider(
            {"model": "qwen3-coder:30b", "url": "http://ollama.invalid"})
        self.provider._create_async_client = lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(fake_ollama))
        self.request = ChatRequest(
            messages=[ChatMessage(MessageRole.USER, "test")],
            model="qwen3-coder:30b",
            tools=[TOOL],
        )

    def test_chat_completion_returns_native_tool_calls(self):
        response = asyncio.run(self.provider.chat_completion(self.request))

        self.assertEqual(
            [call.name for call in response.tool_calls], ["get_current_function"])

    def test_streaming_returns_native_tool_calls(self):
        async def collect():
            return [chunk async for chunk
                    in self.provider.chat_completion_stream(self.request)]

        chunks = asyncio.run(collect())

        self.assertEqual(
            [call.name for chunk in chunks for call in chunk.tool_calls or []],
            ["get_current_function"])


if __name__ == "__main__":
    unittest.main()
