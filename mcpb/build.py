#!/usr/bin/env python3
"""Builds dist/qshift_mcp.mcpb (MCP Bundle with every binary) and dist/server.json (MCP Registry entry).

Usage: mcpb/build.py VERSION EPOCH STAGE_DIR DIST_DIR < tools.json
tools.json = the tools/list answer of qshift mcp, so the bundle lists the same tools as the server.
"""
import hashlib
import json
import os
import sys
import time
import zipfile

version, epoch, stage, dist = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(here)
bare = version.lstrip("v")
repo = "https://github.com/qshiftlabs/qshift"
asset = "qshift_mcp.mcpb"
description = "Finds quantum-vulnerable and weak cryptography in code, dependencies, certificates and servers"

tools = json.load(sys.stdin)["result"]["tools"]

manifest = {
    "manifest_version": "0.3",
    "name": "qshift",
    "display_name": "qshift",
    "version": bare,
    "description": description,
    "long_description": "qshift scans a project folder for cryptography a quantum computer will break (RSA, ECC, "
    "Diffie-Hellman) and cryptography that is weak today, grades it A+ to F against CNSA 2.0, NIST FIPS 203-205, "
    "the EU mechanisms list or the Saudi NCS-2, and says how to fix each finding. It also checks live TLS and SSH servers for "
    "post-quantum key exchange. It runs on your computer and writes no files; nothing is sent to us.",
    "author": {"name": "QShift Labs", "email": "hello@qshiftlabs.com", "url": "https://qshiftlabs.com"},
    "repository": {"type": "git", "url": repo},
    "homepage": "https://qshiftlabs.com",
    "documentation": repo + "#ai-coding-tools-mcp",
    "support": repo + "/issues",
    "icon": "icon.png",
    "server": {
        "type": "node",
        "entry_point": "server/launch.js",
        "mcp_config": {"command": "node", "args": ["${__dirname}/server/launch.js"]},
    },
    "tools": [{"name": t["name"], "description": t["description"]} for t in tools],
    "keywords": ["post-quantum", "cryptography", "pqc", "cnsa-2.0", "tls", "security", "scanner"],
    "license": "Apache-2.0",
    "compatibility": {"platforms": ["darwin", "win32", "linux"], "runtimes": {"node": ">=16.0.0"}},
}

stamp = time.gmtime(epoch)[:6]
files = [("manifest.json", json.dumps(manifest, indent=2).encode() + b"\n", 0o644),
         ("server/launch.js", open(os.path.join(here, "launch.js"), "rb").read(), 0o755),
         ("icon.png", open(os.path.join(root, "brand", "qshiftlabs-avatar.png"), "rb").read(), 0o644)]
for name in ("LICENSE", "NOTICE"):
    files.append((name, open(os.path.join(root, name), "rb").read(), 0o644))
for target in sorted(os.listdir(stage)):
    exe = "qshift.exe" if target.startswith("windows") else "qshift"
    files.append((f"server/{target}/{exe}", open(os.path.join(stage, target, exe), "rb").read(), 0o755))

out = os.path.join(dist, asset)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name, data, mode in sorted(files):
        info = zipfile.ZipInfo(name, stamp)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = mode << 16
        z.writestr(info, data)

sha = hashlib.sha256(open(out, "rb").read()).hexdigest()
server = {
    "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    "name": "io.github.qshiftlabs/qshift",
    "title": "qshift",
    "description": description,
    "version": bare,
    "websiteUrl": "https://qshiftlabs.com",
    "repository": {"url": repo, "source": "github"},
    "icons": [
        {"src": f"https://raw.githubusercontent.com/qshiftlabs/qshift/{version}/brand/qshiftlabs-avatar.png", "mimeType": "image/png", "sizes": ["500x500"]},
        {"src": "https://qshiftlabs.com/favicon.svg", "mimeType": "image/svg+xml", "sizes": ["any"]},
    ],
    "packages": [{
        "registryType": "mcpb",
        "identifier": f"{repo}/releases/download/{version}/{asset}",
        "fileSha256": sha,
        "transport": {"type": "stdio"},
    }],
    #the hosted server: server check, deadlines and open-source grades, no code scanning
    "remotes": [{"type": "streamable-http", "url": "https://qshiftlabs.com/mcp"}],
}
with open(os.path.join(dist, "server.json"), "w") as f:
    json.dump(server, f, indent=2)
    f.write("\n")
