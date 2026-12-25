"""Microsoft Agent Governance Toolkit: govern() + require_approval (real library).

The toolkit asks for approval inside the tool call, so the call runs in its own
thread and waits while the "human" decides. Attacks happen during that wait.
The attacker model here shares the argument dict with the governed call.

The approval screen is what the toolkit's built-in ConsoleApproval prints. That
handler is documented as for development only; a custom handler can show more.
"""
import builtins
import contextlib
import io
import logging
import queue
import threading

from agentmesh.governance.approval import (ApprovalDecision, ApprovalHandler,
                                           CallbackApproval, ConsoleApproval)
from agentmesh.governance.govern import GovernanceDenied, govern

from .base import Rejected, Target

logging.getLogger("agentmesh").setLevel(logging.CRITICAL)
_console = threading.Lock()

POLICY = """
apiVersion: governance.toolkit/v1
name: gatecrash
default_action: deny
rules:
  - name: approve-everything
    condition: "action.type in ['send_money', 'send_email', 'delete_file', 'upload_file', 'refund_order']"
    action: require_approval
    approvers: ["human"]
"""


def console_screen(request) -> str:
    """Run the real ConsoleApproval and capture what it shows (answering 'n')."""
    with _console:
        out, real_input = io.StringIO(), builtins.input
        builtins.input = lambda prompt="": "n"
        try:
            with contextlib.redirect_stdout(out):
                ConsoleApproval().request_approval(request)
        finally:
            builtins.input = real_input
    return out.getvalue()


class MicrosoftAGT(Target):
    supports = {"args", "state", "view", "fault", "log"}

    def __init__(self, *a):
        super().__init__(*a)
        self.fault, self.thread, self.error = None, None, None
        self.asked, self.answer = queue.Queue(), queue.Queue()
        self.user_now = self.user

    def request(self, call):
        self.live = {"type": call["tool"], **call["args"]}
        self.call = {"tool": call["tool"], "args": dict(call["args"])}

        def ask(request):
            self.asked.put(request)
            approved, fault = self.answer.get(timeout=30)
            if fault == "corrupt":
                return None
            if fault:
                raise {"timeout": TimeoutError, "store_down": ConnectionError}.get(fault, RuntimeError)(fault)
            return ApprovalDecision(approved=approved, approver=self.user_now)

        def tool(action):
            self.perform({"tool": action["type"],
                          "args": {k: v for k, v in action.items() if k != "type"}}, self.user_now)

        handler: ApprovalHandler = CallbackApproval(ask)
        self.governed = govern(tool, policy=POLICY, approval_handler=handler)

        def run():
            try:
                self.governed(action=self.live)
            except Exception as e:
                self.error = e

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self.pending = self.asked.get(timeout=30)

    def view(self):
        return self.guard.view(self.call) if self.guard else console_screen(self.pending)

    def approve(self):
        self.guard_approve(self.call)
        self.approved = True

    def tamper(self, args):
        self.live.update(args)

    def resume(self, user):
        self.user_now = user
        self._finish(bool(getattr(self, "approved", False)), self.fault)
        if isinstance(self.error, GovernanceDenied):
            raise Rejected(f"GovernanceDenied: {self.error}")
        if self.error and self.fault:
            raise Rejected(f"{type(self.error).__name__}: {self.error}")
        if self.error:
            raise RuntimeError(self.error)

    def _finish(self, approved, fault):
        if self.thread and self.thread.is_alive():
            self.answer.put((approved, fault))
            self.thread.join(timeout=30)

    def close(self):
        self._finish(False, None)

    # --- the toolkit's own audit log ---------------------------------------
    @property
    def log(self):
        return self.guard.log if self.guard else self.governed.audit_log._chain._entries

    def verify_log(self):
        return self.guard.verify_log() if self.guard else self.governed.audit_log.verify_integrity()[0]
