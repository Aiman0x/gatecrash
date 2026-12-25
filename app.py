"""Entry point for Hugging Face Spaces. Launches the GateCrash GUI.

This demo only ever runs against the bundled fake targets (the reference
gateway and framework adapters) with synthetic data -- it never reaches a
real, external system, so it is safe to run publicly.
"""
from gatecrash.ui import build

demo = build()
demo.launch()
