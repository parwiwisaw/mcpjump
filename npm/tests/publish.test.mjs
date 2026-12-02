import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import test from 'node:test';

const root = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const {
  defaultRunner,
  plannedPackages,
  publishPackages,
  remoteIntegrity,
  tarballIntegrity,
} = await import(pathToFileURL(join(root, 'npm/publish.mjs')).href);

function stageTarballs(t) {
  const directory = mkdtempSync(join(tmpdir(), 'mcpjump-publish-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  mkdirSync(directory, { recursive: true });
  const items = plannedPackages(directory, '0.1.0');
  const integrities = new Map();
  for (const item of items) {
    const content = Buffer.from(`tarball:${item.name}@${item.version}`);
    writeFileSync(item.tarball, content);
    const sri = `sha512-${createHash('sha512').update(content).digest('base64')}`;
    integrities.set(`${item.name}@${item.version}`, sri);
  }
  return { directory, items, integrities };
}

test('tarballIntegrity computes exact sha512 SRI and rejects invalid paths', (t) => {
  const { directory, items, integrities } = stageTarballs(t);
  assert.equal(tarballIntegrity(items[0].tarball), integrities.get(`${items[0].name}@0.1.0`));
  assert.throws(() => tarballIntegrity(directory), /Invalid/);
});

test('publishPackages publishes all five platform packages before the wrapper', (t) => {
  const { directory } = stageTarballs(t);
  const calls = [];
  publishPackages([directory], (args) => {
    calls.push(args);
    if (args[0] === 'view') return { status: 1, stdout: '', stderr: 'npm error code E404', error: false };
    return { status: 0, stdout: '+ ok', stderr: '', error: false };
  });
  const publishes = calls.filter((args) => args[0] === 'publish').map((args) => args[1]);
  assert.equal(publishes.length, 6);
  assert.ok(publishes.slice(0, 5).every((file) => file.includes('mcpjump-cli-')));
  assert.equal(basename(publishes[5]), 'mcpjump-0.1.0.tgz');
});

test('publishPackages resumes after partial publish when existing registry integrity matches', (t) => {
  const { directory, integrities } = stageTarballs(t);
  const alreadyPublished = new Set([
    '@mcpjump/cli-darwin-arm64@0.1.0',
    '@mcpjump/cli-darwin-x64@0.1.0',
  ]);
  const publishedNow = [];
  publishPackages([directory], (args) => {
    if (args[0] === 'view') {
      const spec = args[1];
      if (alreadyPublished.has(spec)) {
        return { status: 0, stdout: `${JSON.stringify(integrities.get(spec))}\n`, stderr: '', error: false };
      }
      return { status: 0, stdout: '\n', stderr: '', error: false };
    }
    publishedNow.push(args[1]);
    return { status: 0, stdout: '', stderr: '', error: false };
  });
  assert.equal(publishedNow.length, 4);
  assert.ok(!publishedNow.some((file) => file.includes('darwin-arm64') || file.includes('darwin-x64')));
  assert.equal(basename(publishedNow[3]), 'mcpjump-0.1.0.tgz');
});

test('publishPackages aborts on integrity mismatch before publishing the wrapper', (t) => {
  const { directory } = stageTarballs(t);
  const publishedNow = [];
  assert.throws(() => {
    publishPackages([directory], (args) => {
      if (args[0] === 'view') {
        return { status: 0, stdout: '"sha512-tampered"\n', stderr: '', error: false };
      }
      publishedNow.push(args[1]);
      return { status: 0, stdout: '', stderr: '', error: false };
    });
  }, /integrity mismatch/);
  assert.deepEqual(publishedNow, []);
});

test('remoteIntegrity and CLI entrypoint reject unexpected errors and bad arguments', (t) => {
  assert.throws(() => remoteIntegrity('mcpjump@0.1.0', () => ({
    status: 0, stdout: '123', stderr: '', error: false,
  })), /Unexpected registry integrity/);
  assert.throws(() => remoteIntegrity('mcpjump@0.1.0', () => ({
    status: 1, stdout: '', stderr: 'npm error code E503', error: false,
  })), /Registry lookup failed/);
  const { directory } = stageTarballs(t);
  assert.throws(() => publishPackages([directory], (args) => (
    args[0] === 'view'
      ? { status: 0, stdout: '', stderr: '', error: false }
      : { status: 1, stdout: '', stderr: 'denied', error: false }
  )), /npm publish failed/);
  assert.equal(defaultRunner(['--version'], 10_000).status, 0);
  const cli = spawnSync(process.execPath, [join(root, 'npm/publish.mjs'), 'relative'], { encoding: 'utf8', timeout: 5000 });
  assert.equal(cli.status, 1);
  assert.match(cli.stderr, /Usage/);
});
