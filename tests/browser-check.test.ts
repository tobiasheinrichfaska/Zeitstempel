// The browser check (scripts/browser-check.mjs) and its wiring: static facts that always hold, and one real run
// when Playwright and a built dist/ are there (else visibly skipped).
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('..', import.meta.url));
const script = `${root}scripts/browser-check.mjs`;
const read = (path: string): string => readFileSync(`${root}${path}`, 'utf8');

function playwrightThere(): boolean {
  try {
    createRequire(import.meta.url)('playwright');
    return true;
  } catch {
    return false;
  }
}

describe('browser check: wiring', () => {
  it('the script exists and holds no fixed absolute path', () => {
    expect(existsSync(script)).toBe(true);
    const text = read('scripts/browser-check.mjs');
    expect(text).not.toMatch(/['"`]\/(home|tmp|opt|root|Users)\//);
    expect(text).not.toMatch(/[A-Za-z]:\\/);
    expect(text).toContain('import.meta.url');
  });

  it('the script stops with exit code 2 when it cannot run, and names the browsers it may use', () => {
    const text = read('scripts/browser-check.mjs');
    expect(text).toContain('process.exit(2)');
    expect(text).toContain('npm run build');
    expect(text).toContain('BROWSERS');
    expect(text).toContain('process.exit(failed ? 1 : 0)');
  });

  it('part C checks the client of dist/client, and the script stops with exit code 2 without it', () => {
    const text = read('scripts/browser-check.mjs');
    expect(text).toContain('async function partC(');
    expect(text).toContain('await partC(engine, browser)');
    expect(text).toContain('dist/client/index.js');
    expect(text).toContain('createRelayClient');
    expect(text).toContain('verifyEvidence');
    expect(text).toMatch(/!existsSync\(`\$\{R\}dist\/client\/index\.js`\)[\s\S]{0,120}stop\(/);
    // the client runs on the real fetch of the browser: no override
    const partC = text.slice(text.indexOf('async function partC('), text.indexOf('let ran = 0;'));
    expect(partC).not.toMatch(/\bfetch\s*:/);
    expect(partC).not.toContain('window.fetch =');
  });

  it('package.json has the script and no Playwright dependency', () => {
    const pkg = JSON.parse(read('package.json')) as {
      scripts: Record<string, string>;
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    expect(pkg.scripts['browser-check']).toBe('node scripts/browser-check.mjs');
    const all = { ...pkg.dependencies, ...pkg.devDependencies };
    expect(Object.keys(all).filter((n) => n.includes('playwright'))).toEqual([]);
  });

  it('the workflow has the job `browser`: build, pinned Playwright, the script', () => {
    const wf = read('.github/workflows/tests.yml');
    expect(wf).toMatch(/^ {2}browser:/m);
    expect(wf).toContain('scripts/browser-check.mjs');
    expect(wf).toContain('npm run build');
    expect(wf).toMatch(/playwright@\d+\.\d+\.\d+ install --with-deps chromium/);
    expect(wf).not.toMatch(/playwright@(latest|\^|~)/);
    // the existing job stays
    expect(wf).toMatch(/^ {2}tests:/m);
  });

  it('the workflow is hardened: pinned actions, no stored token, push rights only in the push job', () => {
    const wf = read('.github/workflows/tests.yml');
    // every `uses:` is a full commit SHA with the tag as a comment
    const uses = wf.match(/^\s*(?:- )?uses: .*$/gm) ?? [];
    expect(uses.length).toBeGreaterThan(0);
    for (const u of uses) expect(u).toMatch(/uses: [\w.-]+\/[\w.-]+@[0-9a-f]{40} # v\d+/);
    expect(wf.match(/^\s*- uses: actions\/checkout@/gm)).toHaveLength(
      wf.match(/persist-credentials: false/g)?.length ?? -1,
    );
    // only the job `push` may write packages, and only on a push to main
    expect(wf.match(/packages: write/g)).toHaveLength(1);
    const pushJob = wf.slice(wf.search(/^ {2}push:\n {4}name: Push image/m));
    expect(pushJob).toContain('packages: write');
    expect(pushJob).toContain("github.ref == 'refs/heads/main'");
    expect(pushJob).toMatch(/needs: \[image\]/);
    expect(pushJob).not.toContain('actions/checkout');
    const imageJob = wf.slice(
      wf.search(/^ {2}image:/m),
      wf.search(/^ {2}push:\n {4}name: Push image/m),
    );
    expect(imageJob).not.toContain('docker push');
    expect(imageJob).not.toContain('docker login');
  });

  it('dependabot.yml updates the actions and npm weekly', () => {
    const text = read('.github/dependabot.yml');
    expect(text).toMatch(/package-ecosystem: github-actions/);
    expect(text).toMatch(/package-ecosystem: npm/);
    expect(text.match(/interval: weekly/g)).toHaveLength(2);
  });
});

const canRun = playwrightThere() && existsSync(`${root}dist/index.js`);

describe('browser check: real run', () => {
  it.skipIf(!canRun)(
    'passes in Chromium (needs Playwright and a built dist/)',
    () => {
      const r = spawnSync(process.execPath, [script], {
        cwd: root,
        encoding: 'utf8',
        timeout: 240_000,
      });
      const tail = `${r.stdout}\n${r.stderr}`.split('\n').slice(-15).join('\n');
      expect(r.status, tail).toBe(0);
      expect(r.stdout).toMatch(/\d+ checks in 1 browser\(s\), 0 failed/);
    },
    300_000,
  );

  it.skipIf(existsSync(`${root}dist/index.js`))('stops with exit code 2 without dist/', () => {
    const r = spawnSync(process.execPath, [script], {
      cwd: root,
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('npm run build');
  });
});
