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
    if name.startswith("live:"):
        from .live import make_live_target
        return make_live_target(name[len("live:"):], dry_run=True)
    if name.startswith("live-execute:"):
        from .live import make_live_target
        return make_live_target(name[len("live-execute:"):], dry_run=False)
    module, cls = TARGETS[name]
    return getattr(importlib.import_module(module), cls)
