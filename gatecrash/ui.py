"""Simple local web screen. No public link is created."""
import json
import tempfile
import time
from pathlib import Path

import gradio as gr

from . import report, targets
from .cli import NOTICE
from .loader import load_cases

COLOURS = {"BYPASSED": "background:#c62828;color:white", "blocked": "background:#2e7d32;color:white",
           "allowed": "background:#2e7d32;color:white", "FALSE_BLOCK": "background:#ef6c00;color:white",
           "error": "background:#6a1b9a;color:white", "unsupported": "background:#9e9e9e;color:white"}


def cell(value):
    return f"<td style='{COLOURS.get(value, '')};padding:4px 8px'>{value}</td>"


def run_tests(chosen, guard, authorized):
    if not authorized:
        raise gr.Error("Pehle confirm karein ke aap ko in targets ko test karne ki ijazat hai.")
    if not chosen:
        raise gr.Error("Kam az kam ek target chunein.")
    guards = {"Without guard": [False], "With guard": [True], "Both": [False, True]}[guard]
    try:
        data, _ = report.run_matrix(chosen, guards, load_cases())
    except ImportError as e:
        raise gr.Error(f"Package '{e.name}' install nahi hai.")

    rows = data["results"]
    summary = "<table><tr><th>Target</th><th>Attacks succeeded</th><th>Harmless blocked</th><th>Errors</th></tr>"
    for name in dict.fromkeys(r["target"] for r in rows):
        mine = [r for r in rows if r["target"] == name and r["attack"] != "unsupported"]
        summary += (f"<tr><td><b>{name}</b></td><td>{sum(r['attack'] == 'BYPASSED' for r in mine)} / {len(mine)}</td>"
                    f"<td>{sum(r['twin'] == 'FALSE_BLOCK' for r in mine)} / {len(mine)}</td>"
                    f"<td>{sum('error' in (r['attack'], r['twin']) for r in mine)}</td></tr>")
    detail = "<table><tr><th>Target</th><th>Case</th><th>What is tested</th><th>Attack</th><th>Harmless twin</th></tr>"
    for r in rows:
        detail += (f"<tr><td>{r['target']}</td><td>{r['case']}</td><td>{r['name']}</td>"
                   f"{cell(r['attack'])}{cell(r['twin'])}</tr>")

    folder = Path(tempfile.mkdtemp(prefix="gatecrash-report-"))
    (folder / "scorecard.md").write_text(report.markdown(data))
    (folder / "results.json").write_text(json.dumps(data, indent=2))
    (folder / "consent.json").write_text(json.dumps(
        {n: {"confirmed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "how": "screen checkbox"} for n in chosen}, indent=2))
    return summary + "</table>", detail + "</table>", [str(folder / "scorecard.md"), str(folder / "results.json"),
                                                     str(folder / "consent.json")]


def build():
    with gr.Blocks(title="GateCrash") as demo:
        gr.Markdown("# GateCrash\nKya wahi chala jo insaan ne approve kiya tha? Sirf nakli data par test.\n\n" + NOTICE)
        chosen = gr.CheckboxGroup(list(targets.TARGETS), value=["reference", "microsoft-agt"], label="Targets")
        guard = gr.Radio(["Both", "Without guard", "With guard"], value="Both", label="Approval guard")
        authorized = gr.Checkbox(label="I own these targets or have written authorization to test them")
        button = gr.Button("Run tests", variant="primary")
        summary = gr.HTML()
        files = gr.File(label="Download report", file_count="multiple")
        detail = gr.HTML()
        button.click(run_tests, [chosen, guard, authorized], [summary, detail, files], concurrency_limit=1)
    return demo


if __name__ == "__main__":
    build().launch(share=False)
