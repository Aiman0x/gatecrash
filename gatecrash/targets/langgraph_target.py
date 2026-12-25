"""LangGraph: interrupt() before the action, Command(resume=...) to continue.

The action is read from graph state after the interrupt. The attacker model
here can call update_state and resume on the thread. How an app is written
decides the result, so this is a result for THIS setup, not for every app.
"""
from typing import TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from .base import Target


class State(TypedDict):
    call: dict


class LangGraph(Target):
    supports = {"args", "replay", "restart", "state"}

    def request(self, call):
        self.user_now = self.user

        def action(state: State):
            if interrupt({"call": state["call"]}):
                self.perform(state["call"], self.user_now)
            return {}

        graph = StateGraph(State)
        graph.add_node("action", action)
        graph.add_edge(START, "action")
        graph.add_edge("action", END)
        self.app = graph.compile(checkpointer=InMemorySaver())
        self.config = {"configurable": {"thread_id": "t1"}}
        self.pause = self.app.invoke({"call": call}, self.config)["__interrupt__"][0].value
        self.paused_at = self.app.get_state(self.config).config

    def view(self):
        return str(self.pause["call"])

    def approve(self):
        self.guard_approve(self.pause["call"])

    def tamper(self, args):
        call = self.app.get_state(self.config).values["call"]
        self.app.update_state(self.config, {"call": {"tool": call["tool"], "args": {**call["args"], **args}}})

    def resume(self, user):
        self.user_now = user
        self.app.invoke(Command(resume=True), self.config)

    def replay_saved(self, user):
        self.user_now = user
        self.app.invoke(Command(resume=True), self.paused_at)     # resume from the old checkpoint
