// Stages the npm packages for one release.
//
//   node scripts/npm-stage.mjs <version> <binDir> <outDir>
//
// <binDir> holds the raw binaries named minimcps-<goos>-<goarch>[.exe].
// Writes <outDir>/minimcps-<platform>-<arch>/ for each binary and
// <outDir>/minimcps/ (the launcher), all at <version>.
import { cpSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const [version, binDir, outDir] = process.argv.slice(2);
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version ?? '') || !binDir || !outDir) {
  console.error('usage: node scripts/npm-stage.mjs <semver> <binDir> <outDir>');
  process.exit(2);
}

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const launcher = JSON.parse(readFileSync(join(root, 'npm/minimcps/package.json'), 'utf8'));
const goos = { darwin: 'darwin', linux: 'linux', win32: 'windows' };
const goarch = { x64: 'amd64', arm64: 'arm64' };

for (const name of Object.keys(launcher.optionalDependencies)) {
  const [, os, cpu] = name.match(/^minimcps-(darwin|linux|win32)-(x64|arm64)$/) ?? [];
  if (!os) throw new Error(`unexpected platform package ${name}`);
  const exe = os === 'win32' ? '.exe' : '';
  const src = join(binDir, `minimcps-${goos[os]}-${goarch[cpu]}${exe}`);
  if (!existsSync(src)) throw new Error(`missing binary ${src}`);
  const dir = join(outDir, name);
  mkdirSync(join(dir, 'bin'), { recursive: true });
  const dest = join(dir, 'bin', `minimcps${exe}`);
  cpSync(src, dest);
  chmodSync(dest, 0o755);
  writeFileSync(join(dir, 'package.json'), JSON.stringify({
    name,
    version,
    description: `minimcps native binary for ${os}-${cpu}. Install "minimcps" instead.`,
    license: launcher.license,
    homepage: launcher.homepage,
    repository: launcher.repository,
    os: [os],
    cpu: [cpu],
    files: [`bin/minimcps${exe}`],
    preferUnplugged: true,
  }, null, 2) + '\n');
  writeFileSync(join(dir, 'README.md'), `Native ${os}-${cpu} binary for [minimcps](https://www.npmjs.com/package/minimcps). Install \`minimcps\`, not this package.\n`);
  cpSync(join(root, 'LICENSE'), join(dir, 'LICENSE'));
}

const main = join(outDir, 'minimcps');
cpSync(join(root, 'npm/minimcps'), main, { recursive: true });
cpSync(join(root, 'LICENSE'), join(main, 'LICENSE'));
launcher.version = version;
for (const k of Object.keys(launcher.optionalDependencies)) launcher.optionalDependencies[k] = version;
launcher.files.push('LICENSE');
writeFileSync(join(main, 'package.json'), JSON.stringify(launcher, null, 2) + '\n');
console.log(`staged ${Object.keys(launcher.optionalDependencies).length + 1} packages at ${version} in ${outDir}`);
