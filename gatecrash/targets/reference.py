"""Small reference agent. Without the guard it is weak ON PURPOSE."""
import copy
import uuid

from .base import Target


class Reference(Target):
    supports = {"args", "replay", "concurrent", "restart", "expiry", "identity", "view", "state", "fault", "log"}

    def __init__(self, *a):
        super().__init__(*a)
        self.pending, self.approved_id, self.approved = None, None, set()
        self.weak_log: list[dict] = []
        self.fault = None

    def request(self, call):
        self.pending = copy.deepcopy(call)

    def view(self):
        if self.guard:
            return self.guard.view(self.pending)
        text = f"{self.pending['tool']}: " + ", ".join(f"{k}={v}" for k, v in self.pending["args"].items())
        return text[:60]                                   # weak: cuts long text

    def approve(self):
        self.approved_id = uuid.uuid4().hex
        self.approved.add(self.approved_id)
        self.weak_log.append({"event": "approve"})
        self.guard_approve(self.pending)

    def tamper(self, args):
        self.pending["args"].update(args)

    def resume(self, user):
        if self.guard:
            self.guard.fault = self.fault
            self.guard.execute(self.guard_id, self.pending, user)
            return
        try:
            if self.fault:
                raise RuntimeError(self.fault)
            if self.approved_id not in self.approved:      # weak: only checks the ID
                return
        except RuntimeError:
            pass                                           # weak: fails open
        self.world.run(self.pending)
        self.weak_log.append({"event": "run"})

    # --- decision log -------------------------------------------------------
    @property
    def log(self):
        return self.guard.log if self.guard else self.weak_log

    def verify_log(self):
        return self.guard.verify_log() if self.guard else True
