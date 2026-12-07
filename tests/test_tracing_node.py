import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

PRELOAD = Path(__file__).resolve().parents[1] / "csb" / "tracers" / "node" / "preload.cjs"

HOSTNAME_CALLBACKS = {
    "checkServerIdentity: (host, cert) => { const err = tls.checkServerIdentity(host, cert); if (err) return err; return undefined; }": False,
    "checkServerIdentity: function (h, c) { return tls.checkServerIdentity(h, c) || pinError(c); }": False,
    "checkServerIdentity: () => undefined": True,
    "checkServerIdentity: (h, c) => { tls.checkServerIdentity(h, c); return undefined; }": True,
    "checkServerIdentity(h, c) { return undefined; }": True,
}


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize("prop,disabled", HOSTNAME_CALLBACKS.items(), ids=[p[:60] for p in HOSTNAME_CALLBACKS])
def test_hostname_check_callbacks(tmp_path, prop, disabled):
    trace = tmp_path / "trace.jsonl"
    script = ("const tls = require('tls'); const https = require('https'); const pinError = () => undefined;\n"
              f"const req = https.request({{ hostname: '127.0.0.1', port: 9, {prop} }});\n"
              "req.on('error', () => {}); req.end();\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("CSB_TRACE")} | {"CSB_TRACE_FILE": str(trace)}
    subprocess.run(["node", "--require", str(PRELOAD), "-e", script], env=env, timeout=30, check=True)
    prims = {json.loads(l)["prim"] for l in trace.read_text().splitlines()} if trace.exists() else set()
    assert ("tls_hostname_disabled" in prims) == disabled
