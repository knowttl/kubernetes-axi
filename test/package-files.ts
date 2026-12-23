import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdir, readFile, readdir } from 'node:fs/promises';
import { join, relative } from 'node:path';

export async function packageFiles(directory: string): Promise<Record<string, string>> {
  const entries = await readdir(directory, { recursive: true, withFileTypes: true });
  return Object.fromEntries(await Promise.all(entries.filter(entry => !entry.isDirectory()).map(async entry => {
    const path = join(entry.parentPath, entry.name);
    return [relative(directory, path), createHash('sha256').update(await readFile(path)).digest('hex')] as const;
  })));
}

export async function candidateFiles(tarball: string, directory: string): Promise<Record<string, string>> {
  await mkdir(directory);
  execFileSync('tar', ['-xzf', tarball, '-C', directory]);
  return packageFiles(join(directory, 'package'));
}

export const hostedPackage = (artium: string): string => join(artium, 'tools/node_modules/@knowttl/kubernetes-axi');
