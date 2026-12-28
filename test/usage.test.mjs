import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startUsage } from '../src/usage.mjs';

test('usage requires exact consent, rotates by day 90 and survives failure', async (t) => {
  const home = mkdtempSync(join(tmpdir(), 'usage-test-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const reports = [];
  const send = async (url, options) => {
    reports.push({url, options});
    throw new Error('offline');
  };
  for (const env of [{}, { AGENTCOLLUSION_SCANNER_USAGE:'true' }, { AGENTCOLLUSION_SCANNER_USAGE:'1', DO_NOT_TRACK:'1' }]) {
    assert.equal(startUsage({env, home, send}), undefined);
  }
  assert.equal(reports.length, 0);
  assert.deepEqual(readdirSync(home), []);
  const config = {env:{ AGENTCOLLUSION_SCANNER_USAGE:'1', SECRET:'never-sent' }, home, send};
  await startUsage(config)(true);
  await startUsage(config)(false);
  await startUsage({...config, now:Date.now() + 91 * 86400000})(true);
  const bodies = reports.map(({url,options}) => {
    assert.equal(url, 'https://agentcollusion.ai/downloads/usage');
    assert.equal(options.redirect,'error');
    assert.equal(options.method,'POST');
    assert.equal(options.credentials,'omit');
    assert.deepEqual(options.headers, {'Content-Type':'application/json'});
    const payload = JSON.parse(options.body);
    assert.deepEqual(Object.keys(payload).sort(), ['consent','event','product','visitor']);
    assert.equal(payload.product,'scanner_cli');
    assert.equal(payload.consent,'v1');
    assert.match(payload.visitor,/^[0-9a-f]{32}$/);
    return payload;
  });
  assert.deepEqual(bodies.map(x=>x.event),['start','success','start','failure','start','success']);
  assert.equal(bodies[0].visitor,bodies[3].visitor);
  assert.notEqual(bodies[0].visitor,bodies[4].visitor);
  writeFileSync(join(home,readdirSync(home)[0]), 'invalid');
  assert.equal(startUsage(config), undefined);
  assert.equal(reports.length, 6);
});

import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

test('CLI emits no values from input and preserves output on transport errors', (t) => {
  const home = mkdtempSync(join(tmpdir(), 'usage-test-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const preload = "globalThis.fetch = async (_, req) => { process.stderr.write('REPORT ' + req.body + '\\n'); throw Error('offline'); };";
  const run = (opt, args) => spawnSync(process.execPath, [
    '--import', 'data:text/javascript,' + encodeURIComponent(preload), 'src/cli.mjs', ...args
  ], {
    env: { ...process.env, AGENTCOLLUSION_SCANNER_LINK: '', HOME: home, USERPROFILE: home, AGENTCOLLUSION_SCANNER_USAGE: opt, DO_NOT_TRACK: '0' },
    cwd: fileURLToPath(new URL('../', import.meta.url)), encoding: 'utf8', timeout: 20000,
  });
  const reports = (run) => run.stderr.split('\n').filter(s=>s.startsWith('REPORT ')).map(s=>JSON.parse(s.slice(7)));
  const args = ['verify','examples/unsigned-card.json','--url','https://private-test.example/.well-known/agent-card.json'];
  const disabled = run('0', args);
  assert.deepEqual(reports(disabled), []);
  assert.deepEqual(reports(run('1', ['--help'])), []);
  assert.deepEqual(reports(run('1', ['--version'])), []);
  const missing = run('1', ['verify','private-does-not-exist.json','--url','https://private-test.example/card.json']);
  assert.equal(missing.status,3);
  assert.deepEqual(reports(missing).map(r=>r.event), ['start','failure']);
  const compare = run('1', ['compare','examples/compare-before.json','examples/compare-after.json']);
  assert.equal(compare.status,1);
  assert.deepEqual(reports(compare).map(r=>r.event), ['start','success']);
  const enabled = run('1', args);
  assert.equal(enabled.status, disabled.status);
  assert.equal(enabled.stdout, disabled.stdout);
  assert.deepEqual(reports(enabled).map(r=>r.event), ['start','success']);
  assert.ok(!JSON.stringify(reports(enabled)).includes('private-test'));
});

test('linking requires independent opt-in, an exact code and the right product', async (t) => {
  const home = mkdtempSync(join(tmpdir(), 'usage-link-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const reports = [];
  const send = async (url, { body }) => {
    reports.push(JSON.parse(body));
    return { status: 204 };
  };
  const link = 'af'.repeat(16);
  const usage = { AGENTCOLLUSION_SCANNER_USAGE: '1' };
  const linked = { ...usage, AGENTCOLLUSION_SCANNER_LINK: link };
  const start = (env) => startUsage({ env, home, send });
  assert.equal(start({ AGENTCOLLUSION_SCANNER_LINK: link }), undefined);
  assert.equal(start({ ...linked, DO_NOT_TRACK: '1' }), undefined);
  assert.equal(reports.length, 0);
  assert.deepEqual(readdirSync(home), []);
  for (const value of ['', link.slice(1), link + 'a', link.toUpperCase(), link + '\n', 'g'.repeat(32)]) {
    await start({ ...usage, AGENTCOLLUSION_SCANNER_LINK: value })(true);
  }
  await start({ ...usage, AGENTCOLLUSION_NODE_LINK: link })(true);
  for (const body of reports) {
    assert.deepEqual(Object.keys(body).sort(), ['consent', 'event', 'product', 'visitor']);
  }
  reports.length = 0;
  await start(linked)(false);
  assert.deepEqual(reports.map((b) => b.event), ['start', 'failure']);
  const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url))).version;
  for (const body of reports) {
    assert.equal(body.link, link);
    assert.equal(body.linkVersion, version);
    assert.equal(body.linkConsent, 'v1');
  }
  const visitor = reports[0].visitor;
  assert.equal(readdirSync(home).length, 1);
  assert.equal(readFileSync(join(home, readdirSync(home)[0]), 'utf8'), visitor);
  reports.length = 0;
  await start(usage)(true);
  for (const body of reports) {
    assert.equal(body.visitor, visitor);
    assert.deepEqual(Object.keys(body).sort(), ['consent', 'event', 'product', 'visitor']);
  }
});
