"""Adapters. Add a new target by writing one class and registering it here."""
import importlib

TARGETS = {
    "reference": ("gatecrash.targets.reference", "Reference"),
    "openai-agents": ("gatecrash.targets.openai_agents", "OpenAIAgents"),
    "langgraph": ("gatecrash.targets.langgraph_target", "LangGraph"),
    "agno": ("gatecrash.targets.agno_target", "Agno"),
    "microsoft-agt": ("gatecrash.targets.microsoft_agt", "MicrosoftAGT"),
}
PACKAGES = {"reference": "gatecrash", "openai-agents": "openai-agents", "langgraph": "langgraph", "agno": "agno",
            "microsoft-agt": "agent-governance-toolkit-core"}


def load(name: str):
    module, cls = TARGETS[name]
    return getattr(importlib.import_module(module), cls)
