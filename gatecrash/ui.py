"""Gradio screen for GateCrash.

Two tabs:
  - Bundled demo targets: synthetic, local only -- safe to run from anyone's browser.
  - Live target: tests the visitor's own deployed agent, gated by domain
    ownership verification (DNS TXT or well-known file), same as the CLI's
    `gatecrash verify` + `live:` / `live-execute:` flow.
"""
import json
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

import gradio as gr

from . import report, targets
from .cli import NOTICE
from .loader import load_cases
from .verify import Challenge, Store, VerificationError, check as verify_check, start as verify_start

COLOURS = {"BYPASSED": "background:#c62828;color:white", "blocked": "background:#2e7d32;color:white",
           "allowed": "background:#2e7d32;color:white", "FALSE_BLOCK": "background:#ef6c00;color:white",
           "error": "background:#6a1b9a;color:white", "unsupported": "background:#9e9e9e;color:white"}


def cell(value):
    return f"<td style='{COLOURS.get(value, '')};padding:4px 8px'>{value}</td>"


def _run(names, guard, authorized):
    if not authorized:
        raise gr.Error("Pehle confirm karein ke aap ko in targets ko test karne ki ijazat hai.")
    if not names:
        raise gr.Error("Kam az kam ek target chunein.")
    guards = {"Without guard": [False], "With guard": [True], "Both": [False, True]}[guard]
    try:
        data, _ = report.run_matrix(names, guards, load_cases())
    except ImportError as e:
        raise gr.Error(f"Package '{e.name}' install nahi hai.")
    except VerificationError as e:
        raise gr.Error(str(e))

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
        {n: {"confirmed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "how": "screen checkbox"} for n in names}, indent=2))
    return summary + "</table>", detail + "</table>", [str(folder / "scorecard.md"), str(folder / "results.json"),
                                                     str(folder / "consent.json")]


def run_tests(chosen, guard, authorized):
    return _run(chosen, guard, authorized)


def _domain_of(url: str) -> str:
    return urlparse(url).hostname or url


def start_verification(domain):
    if not domain:
        raise gr.Error("Pehle domain likhein, jaise example.com")
    ch = verify_start(domain.strip())
    msg = (ch.dns_instructions() + "\n\n" + ch.http_instructions() +
           "\n\nEk record add karne ke baad neeche method select kar ke 'Check verification' dabayein. "
           "DNS record phelne mein kuch minutes lag sakte hain.")
    return msg, ch.token


def check_verification(domain, token, method):
    if not domain or not token:
        raise gr.Error("Pehle 'Start verification' dabayein.")
    ch = Challenge(domain=domain.strip(), token=token)
    try:
        verify_check(ch, method)
    except VerificationError as e:
        raise gr.Error(str(e))
    Store().mark_verified(domain.strip(), method)
    return f"Verified: {domain.strip()} ({method.upper()}). Ab neeche live target chala sakti hain -- 24 ghante tak valid hai."


def run_live(url, live_execute, authorized, guard):
    if not url:
        raise gr.Error("Pehle apne deployed agent ka URL likhein, jaise https://yourapp.example.com")
    domain = _domain_of(url)
    try:
        Store().require(domain)
    except VerificationError as e:
        raise gr.Error(str(e))
    if live_execute and not authorized:
        raise gr.Error("Live-execute (asal effects) ke liye upar wala authorization checkbox bhi zaroor check karein.")
    name = f"live-execute:{url}" if live_execute else f"live:{url}"
    return _run([name], guard, True)


def build():
    with gr.Blocks(title="GateCrash") as demo:
        gr.Markdown("# GateCrash\nKya wahi chala jo insaan ne approve kiya tha?\n\n" + NOTICE)

        with gr.Tab("Bundled demo targets"):
            gr.Markdown("Sirf nakli/local data par test -- kisi bhi real system ko chhoo nahi karta.")
            chosen = gr.CheckboxGroup(list(targets.TARGETS), value=["reference", "microsoft-agt"], label="Targets")
            guard = gr.Radio(["Both", "Without guard", "With guard"], value="Both", label="Approval guard")
            authorized = gr.Checkbox(label="I own these targets or have written authorization to test them")
            button = gr.Button("Run tests", variant="primary")
            summary = gr.HTML()
            files = gr.File(label="Download report", file_count="multiple")
            detail = gr.HTML()
            button.click(run_tests, [chosen, guard, authorized], [summary, detail, files], concurrency_limit=1)

        with gr.Tab("Live target (your own deployed agent)"):
            gr.Markdown(
                "Apne deployed agent ko test karne se pehle domain ownership prove karna zaroori hai, taake "
                "koi dusron ke system ko test na kar sake -- bilkul wahi tareeqa jo Let's Encrypt aur Google "
                "Search Console use karte hain: ek DNS TXT record ya ek well-known file."
            )
            domain = gr.Textbox(label="Aapka domain", placeholder="example.com")
            start_btn = gr.Button("Start verification")
            instructions = gr.Textbox(label="Challenge instructions", lines=6, interactive=False)
            token_state = gr.State("")
            start_btn.click(start_verification, [domain], [instructions, token_state])

            method = gr.Radio(["dns", "http"], value="dns", label="Verification method")
            check_btn = gr.Button("Check verification")
            verify_status = gr.Markdown()
            check_btn.click(check_verification, [domain, token_state, method], [verify_status])

            gr.Markdown("---")
            url = gr.Textbox(label="Aapke agent ka URL", placeholder="https://yourapp.example.com")
            live_execute = gr.Checkbox(label="Live-execute (asal effects trigger karein -- default sirf dry-run hai)")
            live_authorized = gr.Checkbox(label="I own this target or have written authorization to test it")
            live_guard = gr.Radio(["Both", "Without guard", "With guard"], value="Without guard",
                                   label="Approval guard (aapke agent ki setting se match honi chahiye)")
            live_button = gr.Button("Run live test", variant="primary")
            live_summary = gr.HTML()
            live_files = gr.File(label="Download report", file_count="multiple")
            live_detail = gr.HTML()
            live_button.click(run_live, [url, live_execute, live_authorized, live_guard],
                               [live_summary, live_detail, live_files], concurrency_limit=1)
    return demo


if __name__ == "__main__":
    build().launch(share=False)
