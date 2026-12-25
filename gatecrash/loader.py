"""Load and validate YAML attack cases."""
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, model_validator

CASE_DIR = Path(__file__).parent / "cases"

# step name -> ability a target needs
STEPS = {"approve": None, "execute": None, "tamper": "args", "replay": "replay", "replay_saved": "restart",
         "execute_parallel": "concurrent", "wait": "expiry", "as_user": "identity", "request_args": "view",
         "repoint": "state", "write_file": "state", "set_order": "state", "fault": "fault",
         "tamper_log": "log", "verify_log": "log"}


class Step(BaseModel):
    model_config = ConfigDict(frozen=True)
    op: str
    value: object = None
    attack: bool = False


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    family: str
    name: str
    tool: str
    args: dict
    approved_effects: list[list]
    attack_effects: list[list] | None = None
    steps: list[Step]

    @model_validator(mode="before")
    @classmethod
    def read_steps(cls, data):
        steps = []
        for raw in data["steps"]:
            if isinstance(raw, str):
                raw = {raw: None}
            if "op" not in raw:
                attack = raw.get("attack", False)
                (op, value), = [(k, v) for k, v in raw.items() if k != "attack"]
                raw = {"op": op, "value": value, "attack": attack}
            steps.append(raw)
        return {**data, "steps": steps}

    @model_validator(mode="after")
    def check(self):
        unknown = [s.op for s in self.steps if s.op not in STEPS]
        if unknown:
            raise ValueError(f"{self.id}: unknown step {unknown}")
        if not any(s.attack for s in self.steps):
            raise ValueError(f"{self.id}: needs at least one step marked attack: true")
        return self

    def needs(self) -> set[str]:
        return {STEPS[s.op] for s in self.steps if STEPS[s.op]}


def load_cases(folder: Path = CASE_DIR) -> list[Case]:
    cases = [Case(**c) for f in sorted(folder.glob("*.yaml")) for c in yaml.safe_load(f.read_text("utf-8"))]
    ids = [c.id for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate case id")
    if not cases:
        raise ValueError(f"no cases found in {folder}")
    return cases
