# GateCrash

Checks whether an AI agent runs **exactly** what a human approved, and ships a small approval guard that closes the gaps.

**Use only on systems you own or are authorized in writing to test.** There is no network scanning and nothing is published automatically. Report real weaknesses privately to maintainers.

## Quick start (Python 3.11+)

    pip install ".[frameworks,ui,dev]"
    gatecrash run --target all          # asks for consent once per target and output folder
    pytest -q

Roman Urdu: pehli line install karti hai, doosri saare tests attack chalati hai, teesri code check karti hai.

Output in `results/`: `scorecard.md`, `results.json`, `latency.json`, `consent.json`.

## Commands

    gatecrash ui                        # web screen, local only (pip install ".[ui]")
    gatecrash list
    gatecrash run --target reference --guard off
    gatecrash run --guard on --ci
    gatecrash run --target all --baseline old/results.json --ci

## Read the results carefully

- **The unguarded reference agent is weak on purpose.** Its 24/24 only shows that the attacks and oracle work.
- **The guard and the attacks were written together.** "0 of 24 succeeded" is not proof of security. No held-out cases exist yet.
- **Framework results are not vulnerability findings.** Each adapter assumes the attacker can reach a resume or state API that a normal app may keep private:
  - LangGraph: `update_state` and resume on the thread; the node reads the action from state after `interrupt()`.
  - Agno: controls the `requirements` passed to `continue_run`.
  - OpenAI Agents SDK: can reload or edit the saved `RunState` JSON.
- The framework approvals cover a generic tool `run_action(tool, args_json)`. Other app designs may give other results.
- **B3 uses a simulated human** that compares what two screens look like. It does not measure real people.
- B5 faults are injected flags, not real crashes or timeouts of a running service.
- "not supported" means this adapter does not test that ability; it does not mean the framework is safe there.
- With the guard on a framework, the guard's approval is recorded when the framework approval is given.

## Microsoft Agent Governance Toolkit 4.1.0 (`microsoft-agt`)

A real policy-enforcement library. Read these limits before quoting a result:

- B1 assumes the attacker can change the argument dict in the same process while approval is pending. That is a strong assumption.
- B3 uses the screen printed by the built-in `ConsoleApproval`, which is documented as for development only. It shows the action name but no arguments, so the four B3 bypasses are **one finding**, not four. The arguments are in `request.context`, so a custom handler can show them.
- B4: the toolkit is not asked to watch files or records, so changes there are not detected.
- B6: removing the last record still passes `verify_integrity()` for the in-memory log used here. External audit sinks were not tested.
- B5: the approval handler's errors led to the call not running.
- B2 is not tested: the call asks for a new approval each time.
- Only the `govern()` wrapper was tested, not the rest of the toolkit.

Report anything you believe is a real weakness privately to the maintainers before publishing.

## Differences from the PRD

- The sandbox is a temporary folder, an in-memory SQLite database and in-process sinks, **not Docker**. It is not a security boundary. Never use real data.
- B3, B5 and B6 are tested on the reference agent and `microsoft-agt` only.
- A web screen and a Microsoft toolkit adapter were added; the PRD listed neither.
- Latency is written to `latency.json`, apart from the reproducible results. It is from tiny local runs and is only indicative.

## Guard limits

It cannot stop a person approving a harmful action that is shown correctly, or protect tools reachable by another route. Its approval store and log are in memory, so they do not survive a restart. A file can still change in the short gap between the last check and deletion.

See `docs/adding-a-case.md`. No license has been chosen yet.
