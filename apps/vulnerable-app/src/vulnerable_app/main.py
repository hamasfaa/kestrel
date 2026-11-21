"""INTENTIONALLY VULNERABLE, LAB ONLY.

A small "network diagnostics" service with a command injection flaw (CWE-78). It is the entry
point of the Kestrel attack scenarios. Never deploy it anywhere except the Kestrel lab cluster.
See ../../README.md for the full list of deliberate weaknesses.
"""

import subprocess

from fastapi import FastAPI, Query
from fastapi.responses import PlainTextResponse

BANNER = (
    "INTENTIONALLY VULNERABLE, LAB ONLY.\n"
    "Kestrel lab target. Never expose this service outside the lab cluster.\n"
)

app = FastAPI(title="vulnerable-app", description=BANNER, docs_url=None, redoc_url=None)


@app.get("/", response_class=PlainTextResponse)
def index() -> str:
    return BANNER + "Usage: GET /api/diagnostics?host=<hostname or IP>\n"


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/diagnostics", response_class=PlainTextResponse)
def diagnostics(host: str = Query(..., description="Host to ping")) -> str:
    # DELIBERATE CWE-78: user input is interpolated into a shell command line, so `;`, `&&`,
    # `|` and `$( )` in `host` run arbitrary commands. This is the lab's initial access vector.
    # The safe version would validate `host` and call subprocess.run(["ping", "-c", "1", host]).
    result = subprocess.run(  # noqa: S602
        f"ping -c 1 -W 2 {host}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return result.stdout + result.stderr
