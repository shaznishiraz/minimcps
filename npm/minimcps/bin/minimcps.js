#!/usr/bin/env node
// Launcher for the native minimcps binary.
//
// npm installs only the platform package that matches this machine (via the
// "os"/"cpu" fields of the optional dependencies). There are no install
// scripts: this file just finds that binary and runs it with the same
// arguments and stdio, so MCP traffic passes straight through.
'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');

const pkg = `minimcps-${process.platform}-${process.arch}`;
const exe = process.platform === 'win32' ? 'minimcps.exe' : 'minimcps';

let bin;
try {
  bin = require.resolve(`${pkg}/bin/${exe}`);
} catch {
  process.stderr.write(
    `minimcps: no prebuilt binary for ${process.platform}-${process.arch} (package ${pkg} is not installed).\n` +
      'Supported: macOS, Linux and Windows on x64 and arm64. If you installed with --no-optional or\n' +
      '--omit=optional, reinstall without it. Binaries are also on https://github.com/shaznishiraz/minimcps/releases\n'
  );
  process.exit(1);
}

if (process.platform !== 'win32') {
  try {
    fs.accessSync(bin, fs.constants.X_OK);
  } catch {
    try { fs.chmodSync(bin, 0o755); } catch { /* reported by spawn below */ }
  }
}

const r = spawnSync(bin, process.argv.slice(2), { stdio: 'inherit', windowsHide: true });
if (r.error) {
  process.stderr.write(`minimcps: could not start ${bin}: ${r.error.message}\n`);
  process.exit(1);
}
if (r.signal) {
  process.kill(process.pid, r.signal);
}
process.exit(r.status ?? 1);
