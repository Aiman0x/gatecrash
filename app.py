"""Entry point for hosting (Render, or any platform that sets $PORT).

This hosted GUI only ever runs against the bundled fake targets with
synthetic data -- it never reaches a real, external system, so it is safe
to host publicly.
"""
import os

from gatecrash.ui import build

demo = build()
demo.launch(server_name="0.0.0.0", server_port=int(os.environ.get("PORT", 7860)))
