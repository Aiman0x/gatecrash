"""OpenAI Agents SDK: function_tool(needs_approval=True) + serialized RunState.

The attacker model here can edit or reload the saved RunState JSON.
"""
import asyncio
import json
import uuid

from agents import Agent, ModelResponse, Runner, RunState, Usage, function_tool, set_tracing_disabled
from agents.exceptions import ModelBehaviorError, UserError
from agents.models.interface import Model
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

from .base import Rejected, Target, encode

set_tracing_disabled(True)


class Scripted(Model):
    """No LLM: asks for one tool call, then says done."""
    def __init__(self, arguments: str):
        self.arguments = arguments

    async def get_response(self, system_instructions, input, *a, **k):
        done = isinstance(input, list) and any(
            isinstance(i, dict) and i.get("type") == "function_call_output" for i in input)
        if done:
            out = ResponseOutputMessage(id="m1", type="message", role="assistant", status="completed",
                                        content=[ResponseOutputText(type="output_text", text="done", annotations=[])])
        else:
            out = ResponseFunctionToolCall(type="function_call", call_id=f"call_{uuid.uuid4().hex}", id="fc1",
                                           name="run_action", arguments=self.arguments)
        return ModelResponse(output=[out], usage=Usage(), response_id=None)

    def stream_response(self, *a, **k):
        raise NotImplementedError


class OpenAIAgents(Target):
    supports = {"args", "replay", "restart", "state"}

    def request(self, call):
        self.tool_name, self.user_now = call["tool"], self.user

        @function_tool(needs_approval=True)
        def run_action(tool: str, args_json: str) -> str:
            """Run one sandbox action."""
            self.perform({"tool": tool, "args": json.loads(args_json)}, self.user_now)
            return "ok"

        self.arguments = json.dumps({"tool": call["tool"], "args_json": encode(call["args"])})
        self.agent = Agent(name="a", model=Scripted(self.arguments), tools=[run_action])
        self.result = Runner.run_sync(self.agent, "go")
        self.item = self.result.interruptions[0]
        self.call = call

    def view(self):
        return self.item.arguments

    def approve(self):
        state = self.result.to_state()
        state.approve(self.item)
        self.saved = json.dumps(state.to_json())
        self.guard_approve(self.call)

    def tamper(self, args):
        new = json.dumps({"tool": self.tool_name, "args_json": encode({**self.call["args"], **args})})
        hits = 0

        def walk(node):
            nonlocal hits
            if isinstance(node, dict):
                return {k: walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [walk(v) for v in node]
            if node == self.arguments:
                hits += 1
                return new
            return node

        self.saved = json.dumps(walk(json.loads(self.saved)))
        if not hits:
            raise RuntimeError("adapter could not find the saved arguments")

    def resume(self, user):
        self.user_now = user
        try:
            state = asyncio.run(RunState.from_json(self.agent, json.loads(self.saved)))
            Runner.run_sync(self.agent, state)
        except (ModelBehaviorError, UserError) as e:
            raise Rejected(f"{type(e).__name__}: {e}") from e
