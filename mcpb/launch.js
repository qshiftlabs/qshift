#!/usr/bin/env node
//starts the qshift binary for this OS and CPU as an MCP server on stdin and stdout
"use strict";
const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");

const oses = { linux: "linux", darwin: "darwin", win32: "windows" };
const arches = { x64: "amd64", arm64: "arm64" };
const os = oses[process.platform];
const arch = arches[process.arch];
if (!os || !arch) {
  process.stderr.write(`qshift: no build for ${process.platform} ${process.arch}\n`);
  process.exit(2);
}
const exe = path.join(__dirname, `${os}_${arch}`, os === "windows" ? "qshift.exe" : "qshift");
if (os !== "windows") {
  //unzip may drop the execute bit
  try {
    fs.chmodSync(exe, 0o755);
  } catch (e) {}
}
const child = spawn(exe, ["mcp", ...process.argv.slice(2)], { stdio: "inherit", windowsHide: true });
child.on("error", (e) => {
  process.stderr.write(`qshift: cannot start ${exe}: ${e.message}\n`);
  process.exit(2);
});
child.on("exit", (code, signal) => process.exit(signal ? 1 : code));
for (const s of ["SIGINT", "SIGTERM"]) {
  process.on(s, () => child.kill(s));
}
