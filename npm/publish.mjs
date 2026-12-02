// @ts-check
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { platforms, readBounded, validateTemplate } from './pack.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const MAX_TARBALL = 64 * 1024 * 1024;
const MAX_REGISTRY_OUTPUT = 64 * 1024;

/**
 * @typedef {{ status: number | null, stdout: string, stderr: string, error: boolean }} RunResult
 * @typedef {(args: string[], timeoutMs: number) => RunResult} NpmRunner
 */

/** @param {string} filename */
export function tarballIntegrity(filename) {
  const bytes = readBounded(filename, MAX_TARBALL);
  return `sha512-${createHash('sha512').update(bytes).digest('base64')}`;
}

/** @param {string} directory @param {string} version */
export function plannedPackages(directory, version) {
  const platformItems = platforms.map((platform) => ({
    name: `@mcpjump/cli-${platform.os}-${platform.cpu}`,
    version,
    tarball: join(directory, `mcpjump-cli-${platform.os}-${platform.cpu}-${version}.tgz`),
  }));
  return [...platformItems, { name: 'mcpjump', version, tarball: join(directory, `mcpjump-${version}.tgz`) }];
}

/** @type {NpmRunner} */
export function defaultRunner(args, timeoutMs) {
  const npm = process.platform === 'win32' ? process.execPath : 'npm';
  const prefix = process.platform === 'win32' ? [join(dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js')] : [];
  const result = spawnSync(npm, [...prefix, ...args], {
    timeout: timeoutMs,
    killSignal: 'SIGKILL',
    maxBuffer: MAX_REGISTRY_OUTPUT,
    encoding: 'utf8',
  });
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    error: Boolean(result.error),
  };
}

/** @param {string} spec @param {NpmRunner} run */
export function remoteIntegrity(spec, run) {
  const result = run(['view', spec, 'dist.integrity', '--json'], 30_000);
  if (!result.error && result.status === 0) {
    const trimmed = result.stdout.trim();
    if (trimmed === '') return null;
    /** @type {unknown} */
    const parsed = JSON.parse(trimmed);
    if (typeof parsed === 'string' && parsed.startsWith('sha512-')) return parsed;
    throw new Error(`Unexpected registry integrity payload for ${spec}`);
  }
  if (!result.error && result.status !== 0 && /\bE404\b/.test(`${result.stdout}\n${result.stderr}`)) {
    return null;
  }
  throw new Error(`Registry lookup failed for ${spec}`);
}

/** @param {string[]} args @param {NpmRunner=} run */
export function publishPackages(args, run = defaultRunner) {
  if (args.length !== 1 || !isAbsolute(args[0])) {
    throw new Error('Usage: node npm/publish.mjs ABSOLUTE_PACKAGES_DIR');
  }
  const version = readBounded(join(root, 'Cargo.toml'), 64 * 1024).toString('utf8').match(/^version = "([^"]+)"$/m)?.[1];
  if (!version) throw new Error('Missing Cargo package version');
  /** @type {unknown} */
  const parsed = JSON.parse(readBounded(join(root, 'npm/package.json'), 16 * 1024).toString('utf8'));
  validateTemplate(parsed, version);
  const items = plannedPackages(args[0], version).map((item) => ({
    ...item,
    integrity: tarballIntegrity(item.tarball),
  }));
  for (const item of items) {
    const spec = `${item.name}@${item.version}`;
    const existing = remoteIntegrity(spec, run);
    if (existing !== null) {
      if (existing !== item.integrity) throw new Error(`Registry integrity mismatch for ${spec}`);
      console.log(`Already published with matching integrity: ${spec}`);
      continue;
    }
    const published = run(['publish', item.tarball, '--access', 'public', '--provenance', '--ignore-scripts'], 60_000);
    if (published.error || published.status !== 0) throw new Error(`npm publish failed for ${spec}`);
    console.log(`Published ${spec}`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { publishPackages(process.argv.slice(2)); }
  catch (error) {
    console.error(error instanceof Error ? error.message : 'Publishing failed');
    process.exitCode = 1;
  }
}
