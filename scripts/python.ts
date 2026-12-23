import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { delimiter, join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const version = readFileSync(join(root, '.python-version'), 'utf8').trim();
const tool = `python@${version}`;

const pythonVersion = (path: string): string | undefined => {
  // A mise shim must report what is installed here, not start its own download.
  const result = spawnSync('python3', ['-c', 'import platform; print(platform.python_version())'], {
    cwd: root, encoding: 'utf8', timeout: 30_000, env: { ...process.env, PATH: path, MISE_AUTO_INSTALL: 'false' },
  });
  return result.status === 0 ? result.stdout.trim() : undefined;
};

/** Returns a PATH on which python3 is the pinned version, without using the network. */
export const pinnedPythonPath = (): string | undefined => {
  const path = process.env.PATH ?? '';
  if (pythonVersion(path) === version) return path;
  const where = spawnSync('mise', ['where', tool], { cwd: root, encoding: 'utf8', timeout: 30_000 });
  if (where.status !== 0) return undefined;
  const misePath = [join(where.stdout.trim(), 'bin'), path].join(delimiter);
  return pythonVersion(misePath) === version ? misePath : undefined;
};

if (import.meta.main && !pinnedPythonPath()) {
  // Accept only a prebuilt release whose attestation mise verifies, whatever the host configuration says.
  const install = spawnSync('mise', ['install', '--yes', tool], {
    cwd: root, stdio: ['ignore', 'inherit', 'inherit'], timeout: 600_000,
    env: { ...process.env, MISE_PYTHON_COMPILE: 'false', MISE_PYTHON_GITHUB_ATTESTATIONS: 'true', MISE_GITHUB_ATTESTATIONS: 'true' },
  });
  if (!pinnedPythonPath()) {
    const reason = (install.error as NodeJS.ErrnoException | undefined)?.code === 'ENOENT' ? 'mise is not installed'
      : install.error?.message ?? (install.status === 0 ? `mise installed ${tool} but it does not run` : `"mise install ${tool}" failed, see its output above`);
    const found = pythonVersion(process.env.PATH ?? '');
    console.error(`Python preparation failed: Python ${version} is missing (python3 on PATH is ${found ?? 'unavailable'}) and ${reason}.\nThe offline tests need exactly Python ${version}, pinned in .python-version. Run "mise install ${tool}" with network access, or install Python ${version} another way and put its python3 first on PATH, then rerun the check.`);
    process.exitCode = 1;
  }
}
