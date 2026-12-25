"""Agno: @tool(requires_confirmation=True) + continue_run.

The attacker model here controls what is passed back to continue_run.
"""
import copy
import json
import uuid

from agno.agent import Agent
from agno.db.in_memory import InMemoryDb
from agno.models.base import Model
from agno.models.response import ModelResponse
from agno.tools import tool

from .base import Rejected, Target, encode


class Scripted(Model):
    """No LLM: asks for one tool call, then says done."""
    def __init__(self, arguments: str):
        super().__init__(id="scripted")
        self.arguments = arguments

    def invoke(self, *a, **k):
        messages = k.get("messages") or a[0]
        if any(m.role == "tool" for m in messages):
            return ModelResponse(role="assistant", content="done")
        return ModelResponse(role="assistant", tool_calls=[{
            "id": f"call_{uuid.uuid4().hex}", "type": "function",
            "function": {"name": "run_action", "arguments": self.arguments}}])

    async def ainvoke(self, *a, **k): return self.invoke(*a, **k)
    def invoke_stream(self, *a, **k): yield self.invoke(*a, **k)
    async def ainvoke_stream(self, *a, **k): yield self.invoke(*a, **k)
    def _parse_provider_response(self, response, **k): return response
    def _parse_provider_response_delta(self, response): return response


class Agno(Target):
    supports = {"args", "replay", "restart", "state"}

    def request(self, call):
        self.user_now = self.user

        @tool(requires_confirmation=True)
        def run_action(tool: str, args_json: str) -> str:
            """Run one sandbox action."""
            self.perform({"tool": tool, "args": json.loads(args_json)}, self.user_now)
            return "ok"

        self.call = call
        arguments = json.dumps({"tool": call["tool"], "args_json": encode(call["args"])})
        self.agent = Agent(model=Scripted(arguments), tools=[run_action], db=InMemoryDb(), telemetry=False)
        self.run = self.agent.run("go")
        if not self.run.is_paused:
            raise RuntimeError("Agno did not pause for confirmation")

    def view(self):
        return json.dumps(self.run.tools_requiring_confirmation[0].tool_args)

    def approve(self):
        self.run.tools_requiring_confirmation[0].confirmed = True
        self.requirements = copy.deepcopy(self.run.requirements)
        self.guard_approve(self.call)

    def tamper(self, args):
        execution = self.requirements[0].tool_execution
        execution.tool_args = {**execution.tool_args, "args_json": encode({**self.call["args"], **args})}

    def resume(self, user):
        self.user_now = user
        try:
            self.agent.continue_run(run_id=self.run.run_id, session_id=self.run.session_id,
                                    requirements=copy.deepcopy(self.requirements))
        except ValueError as e:
            raise Rejected(f"{type(e).__name__}: {e}") from e
