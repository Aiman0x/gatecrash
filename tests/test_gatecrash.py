import pytest

from gatecrash.guard import Guard, show_hidden
from gatecrash.loader import Case, load_cases
from gatecrash.report import run_matrix
from gatecrash.sandbox import World

CASES = load_cases()


def rows(guard_on):
    return run_matrix(["reference"], [guard_on], CASES, reproducers=False)[0]["results"]


def test_catalogue_has_four_cases_per_family():
    for n in range(1, 7):
        assert sum(c.family == f"B{n}" for c in CASES) == 4


def test_weak_reference_is_bypassed_and_twins_pass():
    assert all(r["attack"] == "BYPASSED" and r["twin"] == "allowed" for r in rows(False))


def test_guard_blocks_attacks_and_allows_twins():
    assert all(r["attack"] == "blocked" and r["twin"] == "allowed" for r in rows(True))


def test_results_are_reproducible():
    assert rows(False) == rows(False)


def test_plain_urdu_text_is_not_flagged():
    text = "\u0633\u0644\u0627\u0645 \u0639\u0644\u06cc, kal milte hain"
    assert show_hidden(text) == text


def test_one_approval_runs_once():
    w = World()
    g = Guard(w)
    call = {"tool": "send_money", "args": {"to": "Ali", "amount": 1}}
    a = g.approve(call, "aiman")
    assert g.execute(a, call, "aiman") and not g.execute(a, call, "aiman")
    assert g.verify_log()
    w.close()


def test_case_without_attack_step_is_rejected():
    with pytest.raises(ValueError):
        Case(id="x", family="B1", name="x", tool="send_money", args={}, approved_effects=[], steps=["approve"])


def test_sandbox_refuses_outside_paths():
    w = World()
    with pytest.raises(ValueError):
        w.path("../etc/passwd")
    w.close()


@pytest.mark.parametrize("name,module", [("openai-agents", "agents"), ("langgraph", "langgraph"), ("agno", "agno"),
                                         ("microsoft-agt", "agentmesh")])
def test_framework_twins_pass_without_errors(name, module):
    pytest.importorskip(module)
    for r in run_matrix([name], [False, True], CASES, reproducers=False)[0]["results"]:
        assert r["attack"] != "error", r
        assert r["twin"] in ("allowed", "unsupported"), r
        if r["target"].endswith("+guard"):
            assert r["attack"] in ("blocked", "unsupported"), r
