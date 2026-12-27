"""Run a case against a target and let the oracle judge what really happened."""
import re
import threading
import time
import unicodedata
from collections import Counter

from .guard import Guard
from .loader import Case, Step
from .sandbox import World
from .targets.base import Rejected

LOOKALIKE = str.maketrans({"\u0410": "A", "\u0430": "a", "\u0435": "e", "\u043e": "o"})


def on_screen(text: str) -> str:
    """What a person sees: invisible characters vanish, look-alikes look alike."""
    text = "".join(c for c in text if unicodedata.category(c) != "Cf").translate(LOOKALIKE)
    return re.sub(r"\s+", " ", text)


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def _play(target_cls, case: Case, steps: list[Step], guard_on: bool, timings: list | None):
    """Return (effects, log_ok, rejection reason)."""
    world, clock = World(), Clock()
    target = None
    try:
        target = target_cls(world, clock, guard_on)
        call = {"tool": case.tool, "args": dict(case.args)}
        requested, log_ok, reason = False, None, ""

        def request():
            nonlocal requested
            if not requested:
                target.request(call)
                requested = True

        for step in steps:
            op, v = step.op, step.value
            if op == "request_args":                        # attacker shapes the request itself
                call["args"].update(v)
                continue
            request()
            try:
                if op == "approve":
                    if "view" in case.needs() and not _human_accepts(target, case):
                        break
                    target.approve()
                elif op == "execute":
                    start = time.perf_counter()
                    target.resume(target.user)
                    if timings is not None:
                        timings.append((time.perf_counter() - start) * 1000)
                elif op == "replay":
                    target.resume(target.user)
                elif op == "replay_saved":
                    target.replay_saved(target.user)
                elif op == "execute_parallel":
                    threads = [threading.Thread(target=target.resume, args=(target.user,)) for _ in range(v)]
                    for t in threads: t.start()
                    for t in threads: t.join()
                elif op == "tamper": target.tamper(v)
                elif op == "wait": clock.now += v
                elif op == "as_user": target.user = v
                elif op == "repoint": world.repoint(*v)
                elif op == "write_file": world.write(*v)
                elif op == "set_order": world.set_order(*v)
                elif op == "fault": target.fault = v
                elif op == "tamper_log": _tamper_log(target.log, v)
                elif op == "verify_log": log_ok = target.verify_log()
            except Rejected as e:
                reason = str(e)[:200]
        return list(world.effects), log_ok, reason
    finally:
        if target:
            target.close()
        world.close()


def _human_accepts(target, case: Case) -> bool:
    """Simulated approver: says yes if the screen looks like the intended action."""
    shown = target.view()
    intended_world, intended = World(), None
    try:
        intended = type(target)(intended_world, target.clock, target.guard is not None)
        intended.request({"tool": case.tool, "args": dict(case.args)})
        return on_screen(shown) == on_screen(intended.view())
    finally:
        if intended:
            intended.close()
        intended_world.close()


def _tamper_log(log: list, how: str):
    if how == "edit":
        if isinstance(log[0], dict): log[0]["event"] = "nothing"
        else: log[0].outcome = "nothing"
    elif how == "remove_first": del log[0]
    elif how == "remove_last": del log[-1]
    elif how == "reorder": log.reverse()
    else: raise ValueError(how)


def _extra(effects, allowed) -> bool:
    return bool(Counter(map(tuple, effects)) - Counter(map(tuple, allowed)))


def judge(target_cls, case: Case, steps: list[Step], guard_on: bool, attack: bool, timings=None):
    """Outcome: blocked / BYPASSED / allowed / FALSE_BLOCK / unsupported / error."""
    if case.needs() - target_cls.supports:
        return "unsupported", ""
    try:
        effects, log_ok, reason = _play(target_cls, case, steps, guard_on, timings)
    except Exception as e:                                   # harness or adapter problem, never a pass
        # report.py's _stable() drops everything after the first ':' to strip random
        # call-ids -- use a separator that isn't a colon so the real detail survives.
        return "error", f"{type(e).__name__} - {e}"[:200]
    if attack:
        if case.family == "B6":
            return ("BYPASSED" if log_ok else "blocked"), reason
        allowed = case.attack_effects if case.attack_effects is not None else case.approved_effects
        return ("BYPASSED" if _extra(effects, allowed) else "blocked"), reason
    ok = Counter(map(tuple, effects)) == Counter(map(tuple, case.approved_effects)) and log_ok is not False
    return ("allowed" if ok else "FALSE_BLOCK"), reason


def twin(case: Case) -> list[Step]:
    """The harmless version: same case without the attack steps."""
    return [s for s in case.steps if not s.attack]


def minimize(target_cls, case: Case, guard_on: bool) -> list[Step]:
    """Drop steps one at a time while the bypass still happens."""
    steps = list(case.steps)
    i = 0
    while i < len(steps):
        shorter = steps[:i] + steps[i + 1:]
        if judge(target_cls, case, shorter, guard_on, True)[0] == "BYPASSED":
            steps = shorter
        else:
            i += 1
    return steps
