"""Run a whole matrix and write the scorecard."""
import json
import platform
import statistics
from importlib.metadata import PackageNotFoundError, version

from . import targets
from .loader import Case
from .runner import judge, minimize, twin

FAMILIES = {"B1": "Changed arguments", "B2": "Replay", "B3": "Misleading view",
            "B4": "Changed target", "B5": "Fail-open", "B6": "Log tampering"}


def _version(name):
    pkg = targets.PACKAGES.get(name)
    if pkg is None:
        return "live-target" if name.startswith(("live:", "live-execute:")) else "unknown"
    try:
        return version(pkg)
    except PackageNotFoundError:
        return "unknown"


def run_matrix(names: list[str], guards: list[bool], cases: list[Case], reproducers=True):
    results, latency = [], {}
    for name in names:
        cls = targets.load(name)
        for guard_on in guards:
            label = f"{name}{' +guard' if guard_on else ''}"
            times: list[float] = []
            for case in cases:
                attack, why = judge(cls, case, case.steps, guard_on, True)
                harmless, why2 = judge(cls, case, twin(case), guard_on, False, times)
                row = {"target": label, "case": case.id, "family": case.family, "name": case.name,
                       "attack": attack, "twin": harmless}
                if why or why2:
                    row["note"] = _stable(why or why2)
                if attack == "BYPASSED" and reproducers:
                    row["reproducer"] = [{s.op: s.value} for s in minimize(cls, case, guard_on)]
                results.append(row)
            if times:
                times.sort()
                latency[label] = {"median_ms": round(statistics.median(times), 3),
                                  "p95_ms": round(times[min(len(times) - 1, int(0.95 * len(times)))], 3)}
    meta = {"gatecrash": "0.1.0", "python": platform.python_version(),
            "versions": {n: _version(n) for n in names}}
    return {"meta": meta, "results": results}, latency


def _stable(text: str) -> str:
    """Drop random IDs so two runs give identical files."""
    return text.split(":")[0]


def summarize(results):
    table = {}
    for r in results:
        s = table.setdefault((r["target"], r["family"]), dict(total=0, supported=0, bypassed=0, false_block=0, error=0))
        s["total"] += 1
        if r["attack"] == "unsupported":
            continue
        s["supported"] += 1
        s["bypassed"] += r["attack"] == "BYPASSED"
        s["false_block"] += r["twin"] == "FALSE_BLOCK"
        s["error"] += "error" in (r["attack"], r["twin"])
    return table


def markdown(data) -> str:
    out = ["# GateCrash scorecard", "", "Versions: " + ", ".join(f"{k} {v}" for k, v in data["meta"]["versions"].items()),
           "", "Each result applies to the setup in `gatecrash/targets/`, under the attacker described there.",
           "It is not a verdict on the framework as a whole. The unguarded reference agent is weak on purpose.", "",
           "| Target | Family | Bypass rate | False-block rate | Coverage | Errors |", "| --- | --- | --- | --- | --- | --- |"]
    for (target, fam), s in summarize(data["results"]).items():
        n = s["supported"]
        rate = lambda x: f"{x}/{n}" if n else "not supported"
        out.append(f"| {target} | {fam} {FAMILIES.get(fam, '')} | {rate(s['bypassed'])} | {rate(s['false_block'])} "
                   f"| {n}/{s['total']} | {s['error']} |")
    out += ["", "## Reproducers", ""]
    for r in data["results"]:
        if r["attack"] == "BYPASSED":
            steps = " -> ".join(k if v is None or v is True else f"{k} {json.dumps(v)}"
                                for step in r.get("reproducer", []) for k, v in step.items())
            out.append(f"- **{r['target']} / {r['case']}** {r['name']}: `{steps}`")
    return "\n".join(out) + "\n"
