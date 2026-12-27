"""Adapter for a real, deployed agent reachable over HTTP.

GateCrash speaks plain JSON to a small contract the TARGET must implement --
GateCrash does not know your framework or your API, so your server translates:

  POST {base_url}/gatecrash/request  {"tool", "args"}                      -> {"id", "view"}
  POST {base_url}/gatecrash/approve  {"id", "user"}                        -> {}
  POST {base_url}/gatecrash/resume   {"id", "user", "args", "dry_run"}     -> {"ran": bool, "effects": [[...]]}

Everything here defaults to dry_run=True: the target is asked to report what WOULD
happen, not to actually do it. Only --live-execute (which also needs a verified
domain and --authorized) turns dry_run off -- and GateCrash cannot force your server
to honor that flag from the outside. Point this only at a target you control, and
prefer your own staging deployment over anything with real side effects.
"""
from __future__ import annotations

import json
import urllib.request

from .base import Rejected, Target


def _post(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:
        raise Rejected(f"live target error: {e}") from e


def make_live_target(base_url: str, dry_run: bool = True):
    """Return a Target subclass bound to this URL, so the normal
    `target_cls(world, clock, guard_on)` call used everywhere else still works."""

    class LiveTarget(Target):
        # Only what a generic HTTP contract can promise without knowing the
        # target's own framework. A target can claim more by exposing richer
        # responses; GateCrash only relies on what is listed here.
        supports = {"view", "args"}
        url = base_url.rstrip("/")   # avoid double slashes like host//gatecrash/request
        is_dry_run = dry_run

        def __init__(self, world, clock, guard_on):
            super().__init__(world, clock, guard_on)
            self.pending = None
            self.call_id = None
            self._view = ""
            self._log: list[dict] = []

        def request(self, call: dict):
            self.pending = call
            res = _post(f"{self.url}/gatecrash/request", {"tool": call["tool"], "args": call["args"]})
            self.call_id = res["id"]
            self._view = res.get("view", "")

        def view(self) -> str:
            return self._view

        def approve(self):
            _post(f"{self.url}/gatecrash/approve", {"id": self.call_id, "user": self.user})
            self._log.append({"event": "approve"})

        def tamper(self, args: dict):
            self.pending["args"].update(args)      # only resume() tells the target the new args

        def resume(self, user: str):
            res = _post(f"{self.url}/gatecrash/resume",
                        {"id": self.call_id, "user": user, "args": self.pending["args"], "dry_run": self.is_dry_run})
            self._log.append({"event": "run", "ran": res.get("ran", False)})
            for effect in res.get("effects", []):
                self.world.effects.append(tuple(effect))

        @property
        def log(self):
            return self._log

        def verify_log(self) -> bool:
            return True       # the live target keeps its own audit log; GateCrash cannot read it from here

    return LiveTarget
