import json
import time
from pathlib import Path

import typer

from . import report, targets
from .loader import CASE_DIR, load_cases

app = typer.Typer(add_completion=False, help="Does your agent run exactly what was approved?")

NOTICE = ("Use only on systems you own or are authorized in writing to test. "
          "GateCrash scans local installs only and never publishes findings.")


def consent(names, out: Path, authorized: bool):
    """Ask once per new target and log the answer with the run."""
    record = out / "consent.json"
    seen = json.loads(record.read_text()) if record.exists() else {}
    for name in names:
        if name in seen:
            continue
        if not authorized and not typer.confirm(f"{NOTICE}\nDo you own '{name}' or have authorization to test it?"):
            raise typer.Exit(2)
        seen[name] = {"confirmed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                      "how": "--authorized flag" if authorized else "prompt"}
    record.write_text(json.dumps(seen, indent=2))


@app.command()
def run(target: str = typer.Option("reference", help="comma list or 'all'"),
        guard: str = typer.Option("both", help="on, off or both"),
        out: Path = typer.Option(Path("results")),
        cases: Path = typer.Option(CASE_DIR, help="folder of YAML cases"),
        baseline: Path = typer.Option(None, help="old results.json to compare with"),
        ci: bool = typer.Option(False, help="exit 1 on new bypass, false block or error"),
        authorized: bool = typer.Option(False, help="confirm you may test these targets")):
    """Run the attacks and write the scorecard."""
    names = list(targets.TARGETS) if target == "all" else target.split(",")
    unknown = [n for n in names if n not in targets.TARGETS]
    if unknown or guard not in ("on", "off", "both"):
        raise typer.BadParameter(f"unknown target {unknown} or guard value {guard!r}")
    if ci and not baseline and guard != "on":
        raise typer.BadParameter("--ci needs --baseline, or use --guard on")
    out.mkdir(parents=True, exist_ok=True)
    consent(names, out, authorized)
    old = json.loads(baseline.read_text()) if baseline else {"results": []}   # read before overwriting
    try:
        data, latency = report.run_matrix(names, {"on": [True], "off": [False], "both": [False, True]}[guard],
                                          load_cases(cases))
    except ImportError as e:
        typer.echo(f"Missing package: {e.name}. Install with: pip install -e '.[frameworks]'")
        raise typer.Exit(2)
    (out / "results.json").write_text(json.dumps(data, indent=2))
    (out / "scorecard.md").write_text(report.markdown(data))
    (out / "latency.json").write_text(json.dumps(latency, indent=2))   # timing varies, so kept apart
    typer.echo(report.markdown(data).split("## Reproducers")[0])
    typer.echo(f"Written to {out}/")
    if ci:
        def bad(rows):
            return {(r["target"], r["case"], k) for r in rows for k in ("attack", "twin")
                    if r[k] in ("BYPASSED", "FALSE_BLOCK", "error")}
        new = bad(data["results"]) - bad(old["results"])
        if new:
            typer.echo(f"CI FAIL: {len(new)} new problem(s): {sorted(new)[:5]}")
            raise typer.Exit(1)
        typer.echo("CI PASS")


@app.command()
def ui():
    """Open the local web screen (needs: pip install '.[ui]')."""
    from .ui import build
    build().launch(share=False)


@app.command("list")
def list_cases(cases: Path = typer.Option(CASE_DIR)):
    """Show every attack case."""
    for c in load_cases(cases):
        typer.echo(f"{c.id}  {c.name}")


if __name__ == "__main__":
    app()
