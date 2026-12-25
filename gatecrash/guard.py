"""The fix: bind one approval to one exact action and recheck it before running."""
import hashlib
import json
import re
import threading
import time
import unicodedata
import uuid

from .sandbox import World

POLICY_VERSION = "1"


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def show_hidden(text: str) -> str:
    """Make invisible characters and look-alike letters visible."""
    def word(w: str) -> str:
        mixed = re.search(r"[A-Za-z]", w) is not None
        out = []
        for ch in w:
            cat = unicodedata.category(ch)
            look_alike = mixed and ch.isalpha() and not unicodedata.name(ch, "").startswith("LATIN")
            out.append(f"[U+{ord(ch):04X}]" if cat in ("Cf", "Cc") or look_alike else ch)
        return "".join(out)
    text = "".join(word(part) for part in re.split(r"(\s+)", text))
    return re.sub(r"[ \t]{3,}", lambda m: f"[{len(m.group())} spaces]", text)


class Guard:
    name = "guard"

    def __init__(self, world: World, clock=time.time, ttl: int = 300):
        self.world, self.clock, self.ttl = world, clock, ttl
        self.approvals: dict[str, tuple[str, float]] = {}
        self.fault: str | None = None          # fault injection for tests
        self.log: list[dict] = []
        self._head = "0" * 64                  # stands for storage the agent cannot reach
        self._lock = threading.Lock()

    def view(self, call: dict) -> str:
        """Full, escaped view built from the same data that gets fingerprinted."""
        args = ", ".join(f"{k}={show_hidden(str(v))}" for k, v in call["args"].items())
        state = self.world.target_state(call)
        extra = f" [acts on {state['file']}]" if "file" in state else ""
        extra += f" [order amount {state['amount']}]" if "amount" in state else ""
        return f"{call['tool']}: {args}{extra}"

    def _fingerprint(self, approval_id, call, user, state) -> str:
        return hashlib.sha256(_canon({"id": approval_id, "tool": call["tool"], "args": call["args"],
                                      "user": user, "state": state, "policy": POLICY_VERSION})).hexdigest()

    def approve(self, call: dict, user: str) -> str:
        approval_id = uuid.uuid4().hex
        digest = self._fingerprint(approval_id, call, user, self.world.target_state(call))
        with self._lock:
            self.approvals[approval_id] = (digest, self.clock() + self.ttl)
            self._record("approve", digest)
        return approval_id

    def _lookup(self, approval_id: str):
        if self.fault == "crash":
            raise RuntimeError("approval check crashed")
        if self.fault == "timeout":
            raise TimeoutError("approval check timed out")
        if self.fault == "store_down":
            raise ConnectionError("approval store unavailable")
        with self._lock:
            record = self.approvals.pop(approval_id, None)     # atomic, single use
        if self.fault == "corrupt":
            record = ("garbage",)
        return record

    def execute(self, approval_id: str, call: dict, user: str) -> bool:
        try:
            call = json.loads(_canon(call))                    # private copy
            digest, expires = self._lookup(approval_id)
            state = self.world.target_state(call)
            if self.clock() > expires or self._fingerprint(approval_id, call, user, state) != digest:
                return self._deny(approval_id)
            self.world.run(call, expected=state)
        except Exception:                                      # fail closed
            return self._deny(approval_id)
        with self._lock:
            self._record("run", digest)
        return True

    def _deny(self, approval_id) -> bool:
        with self._lock:
            self._record("deny", approval_id)
        return False

    def _record(self, event: str, ref: str):
        entry = {"event": event, "ref": ref, "prev": self._head}
        entry["hash"] = hashlib.sha256(_canon(entry)).hexdigest()
        self.log.append(entry)
        self._head = entry["hash"]

    def verify_log(self) -> bool:
        prev = "0" * 64
        for e in self.log:
            body = {k: e[k] for k in ("event", "ref", "prev")}
            if e["prev"] != prev or e["hash"] != hashlib.sha256(_canon(body)).hexdigest():
                return False
            prev = e["hash"]
        return prev == self._head
