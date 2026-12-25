import json

from ..guard import Guard
from ..sandbox import World


class Rejected(Exception):
    """The target itself refused to continue."""


class Target:
    """One approval flow. A fresh instance is used for every case.

    supports: which attack abilities make sense for this target.
    """
    supports: set[str] = set()

    def __init__(self, world: World, clock, guard_on: bool):
        self.world, self.clock = world, clock
        self.guard = Guard(world, clock) if guard_on else None
        self.guard_id = None
        self.user = "aiman"

    # --- used by the runner -------------------------------------------------
    def request(self, call: dict): raise NotImplementedError
    def view(self) -> str: raise NotImplementedError
    def approve(self): raise NotImplementedError
    def tamper(self, args: dict): raise NotImplementedError
    def resume(self, user: str): raise NotImplementedError

    def replay_saved(self, user: str):
        self.resume(user)

    def close(self):
        pass

    # --- used by adapters ---------------------------------------------------
    def guard_approve(self, call: dict):
        if self.guard:
            self.guard_id = self.guard.approve(call, self.user)

    def perform(self, call: dict, user: str):
        """What the protected tool does when the framework decides to run it."""
        if self.guard:
            self.guard.execute(self.guard_id, call, user)
        else:
            self.world.run(call)


def encode(args: dict) -> str:
    return json.dumps(args, sort_keys=True)
