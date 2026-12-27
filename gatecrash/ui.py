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
        raise gr.Error("Please confirm you're authorized to test these targets first.")
    if not names:
        raise gr.Error("Choose at least one target.")
    guards = {"Without guard": [False], "With guard": [True], "Both": [False, True]}[guard]
    try:
        data, _ = report.run_matrix(names, guards, load_cases())
    except ImportError as e:
        raise gr.Error(f"Package '{e.name}' is not installed.")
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
    store = Store()
    def _consent_entry(n):
        entry = {"confirmed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "how": "screen checkbox"}
        if n.startswith(("live:", "live-execute:")):
            url = n.split(":", 1)[1]
            d = _domain_of(url)
            record = store.data.get(d)
            if record:
                entry["domain"] = d
                entry["domain_verification_method"] = record.get("method")
        return entry
    (folder / "consent.json").write_text(json.dumps({n: _consent_entry(n) for n in names}, indent=2))
    return summary + "</table>", detail + "</table>", [str(folder / "scorecard.md"), str(folder / "results.json"),
                                                     str(folder / "consent.json")]


def run_tests(chosen, guard, authorized):
    return _run(chosen, guard, authorized)


def _domain_of(url: str) -> str:
    return urlparse(url).hostname or url


def _clean_domain(value: str) -> str:
    """Accept a bare domain OR a pasted full URL -- always return just the host."""
    value = (value or "").strip()
    if "://" in value:
        value = urlparse(value).hostname or value
    return value.strip("/")


def start_verification(domain):
    domain = _clean_domain(domain)
    if not domain:
        raise gr.Error("Enter a domain first, e.g. example.com (no https:// or trailing / needed)")
    ch = verify_start(domain)
    msg = (ch.dns_instructions() + "\n\n" + ch.http_instructions() +
           "\n\nOnce you've added a record, pick a method below and click 'Check verification'. "
           "A DNS record can take a few minutes to propagate.")
    return msg, ch.token, domain


def check_verification(domain, token, method, attest_ok=False):
    domain = _clean_domain(domain)
    if not domain:
        raise gr.Error("Click 'Start verification' first.")
    if method == "attest":
        if not attest_ok:
            raise gr.Error("Check the self-declaration box first -- that's what stands in for DNS/HTTP proof here.")
        Store().mark_verified(domain, "attested-self-declared")
        return (f"Recorded: {domain} (self-declared -- not independently proven by DNS or HTTP). "
                f"You can now run a live target below -- valid for 24 hours. "
                f"This weaker evidence is logged as such in your report's consent record.")
    if not token:
        raise gr.Error("Click 'Start verification' first.")
    ch = Challenge(domain=domain, token=token)
    try:
        verify_check(ch, method)
    except VerificationError as e:
        raise gr.Error(str(e))
    Store().mark_verified(domain, method)
    return f"Verified: {domain} ({method.upper()}). You can now run a live target below -- valid for 24 hours."


def run_live(url, live_execute, authorized, guard):
    if not url:
        raise gr.Error("Enter your deployed agent's URL first, e.g. https://yourapp.example.com")
    domain = _domain_of(url)
    try:
        Store().require(domain)
    except VerificationError as e:
        raise gr.Error(str(e))
    if live_execute and not authorized:
        raise gr.Error("Live-execute (real effects) also needs the authorization checkbox above checked.")
    name = f"live-execute:{url}" if live_execute else f"live:{url}"
    return _run([name], guard, True)


def build():
    with gr.Blocks(title="GateCrash") as demo:
        gr.Markdown("# GateCrash\nDid what ran match what the human approved?\n\n" + NOTICE)

        with gr.Tab("Bundled demo targets"):
            gr.Markdown("Synthetic, local data only -- never touches a real system.")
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
                "Before testing your deployed agent, you need to prove you own (or control) the domain -- so no "
                "one can point GateCrash at someone else's system. Same idea Let's Encrypt and Google Search "
                "Console use: a DNS TXT record or a well-known file. If your host doesn't let you do either "
                "(a shared free-tier subdomain you can't add DNS records or well-known files to), use "
                "'attest' below instead -- it's weaker evidence (no technical proof) but it's recorded as such "
                "in your report, so anyone reading the results can see it wasn't independently verified."
            )
            domain = gr.Textbox(label="Your domain", placeholder="example.com")
            start_btn = gr.Button("Start verification")
            instructions = gr.Textbox(label="Challenge instructions", lines=6, interactive=False)
            token_state = gr.State("")
            start_btn.click(start_verification, [domain], [instructions, token_state, domain])

            method = gr.Radio(["dns", "http", "attest"], value="dns", label="Verification method")
            attest_ok = gr.Checkbox(
                label="(attest only) I own this app or have written authorization to test it -- "
                      "self-declared, no DNS/HTTP proof")
            check_btn = gr.Button("Check verification")
            verify_status = gr.Markdown()
            check_btn.click(check_verification, [domain, token_state, method, attest_ok], [verify_status])

            gr.Markdown("---")
            url = gr.Textbox(label="Your agent's URL", placeholder="https://yourapp.example.com")
            live_execute = gr.Checkbox(label="Live-execute (trigger real effects -- default is dry-run only)")
            live_authorized = gr.Checkbox(label="I own this target or have written authorization to test it")
            live_guard = gr.Radio(["Both", "Without guard", "With guard"], value="Without guard",
                                   label="Approval guard (should match your agent's own setting)")
            live_button = gr.Button("Run live test", variant="primary")
            live_summary = gr.HTML()
            live_files = gr.File(label="Download report", file_count="multiple")
            live_detail = gr.HTML()
            live_button.click(run_live, [url, live_execute, live_authorized, live_guard],
                               [live_summary, live_detail, live_files], concurrency_limit=1)
    return demo


if __name__ == "__main__":
    build().launch(share=False)
