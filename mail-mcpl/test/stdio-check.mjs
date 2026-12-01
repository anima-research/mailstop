#!/usr/bin/env node
// Smallest runnable check: drive dist/index.js over stdio as an MCPL host would.
// Run after `npm run build`:  node test/stdio-check.mjs
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const tmp = mkdtempSync(join(tmpdir(), 'mail-mcpl-check-'));
const root = join(tmp, 'mail');
for (const box of ['new', 'cur', 'tmp']) mkdirSync(join(root, 'me', box), { recursive: true });
const spawnServer = (env = {}) => spawn(process.execPath, [join(dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js'), '--stdio'], {
  env: { ...process.env, MAILMCPL_ROOT: root, MAILMCPL_CONTACTS: join(tmp, 'contacts.toml'), MAILMCPL_POLL_MS: '50', MAILMCPL_MAX_WAKE_LINES: '3', ...env },
  stdio: ['pipe', 'pipe', 'ignore'],
});
const server = spawnServer();
// CHECK_SOFT=1: record failing checks and carry on (to see every check that fails on an old build).
const failures = [];
const soft = (label, fn) => {
  if (!process.env.CHECK_SOFT) return fn();
  try { fn(); } catch (e) { failures.push(`${label}: ${e.message.split('\n')[0]}`); }
};

/** One tools/call over a separate plain-MCP connection (no MCPL in initialize): no policy, served as before. */
async function mcpCall(name, args) {
  const s = spawnServer();
  let b = '';
  const out = new Promise((res) => s.stdout.on('data', (d) => {
    b += d;
    for (const line of b.split('\n').slice(0, -1)) { const m = JSON.parse(line); if (m.id === 2) res(m); }
  }));
  const w = (m) => s.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  w({ id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', clientInfo: { name: 'mcp', version: '0' }, capabilities: {} } });
  w({ method: 'notifications/initialized' });
  w({ id: 2, method: 'tools/call', params: { name, arguments: args } });
  try { return await out; } finally { s.kill(); }
}

let buf = '', nextId = 1;
const waiting = new Map(); // id -> resolve
const pushes = [];
server.stdout.on('data', (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf('\n')) >= 0) {
    const msg = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1);
    if (msg.method === 'push/event') { pushes.push(msg.params); send({ id: msg.id, result: { accepted: true } }); }
    else if (msg.id !== undefined && waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); }
  }
});
const send = (m) => server.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
const request = (method, params) => new Promise((res) => { const id = nextId++; waiting.set(id, res); send({ id, method, params }); });
const notify = (method, params) => send({ method, params });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let n = 0;
const deliver = (from, subject, into = root) => {
  const id = `${Date.now()}.${String(++n).padStart(3, '0')}.check`;
  writeFileSync(join(into, 'me', 'new', id), `From: ${from}\nSubject: ${subject}\n\nhi\n`);
  return id;
};
const status = () => request('tools/call', { name: 'mail_status', arguments: {} });
async function pushesAfter(ms) { const before = pushes.length; await sleep(ms); return pushes.slice(before); }

try {
  const init = await request('initialize', { protocolVersion: '2024-11-05', clientInfo: { name: 'check', version: '0' },
    capabilities: { experimental: { mcpl: { version: '0.4', featureSets: true } } } });
  const mail = init.result.capabilities.experimental.mcpl.featureSets.mail;
  assert.ok(mail && mail.uses.includes('pushEvents'), 'featureSets is keyed by name and mail declares pushEvents');
  notify('notifications/initialized');
  await request('tools/call', { name: 'contacts_add', arguments: { name: 'alice', email: 'alice@example.org', wake: true } });

  // Before any policy an MCPL host has granted nothing: tools are refused. Plain MCP is served as before.
  const pre = await status();
  soft('pre-policy tool call', () => assert.equal(pre.error?.code, -32002, 'MCPL tool before the policy: -32002'));
  const viaMcp = await mcpCall('contacts_add', { name: 'alice', email: 'alice@example.org', wake: true });
  assert.ok(viaMcp.result && !viaMcp.result.isError, 'plain MCP (no MCPL) runs tools without a policy');

  // A refused (malformed) update changes nothing: still nothing granted.
  const bad0 = await request('featureSets/update', { effectiveCapabilities: ['tools', 'pushEvents'], deniedCapabilities: ['tools'] });
  assert.equal(bad0.error?.code, -32602, 'conflicting update is refused');
  const afterBad0 = await status();
  soft('refused update grants nothing', () => assert.equal(afterBad0.error?.code, -32002, 'tools still refused after a refused update'));

  deliver('Alice <alice@example.org>', 'before policy');
  const early = deliver('Alice <alice@example.org>', 'read early');
  for (let i = 1; i <= 4; i++) deliver('Alice <alice@example.org>', `flood ${i}`);
  assert.equal((await pushesAfter(300)).length, 0, 'no push before the host policy Request is answered');
  // Read (new -> cur) before the grant, over plain MCP: the wake must survive.
  const read = await mcpCall('mail_read', { id: early });
  assert.match(read.result.content[0].text, /read early/);

  const r1 = await request('featureSets/update', { effectiveCapabilities: ['tools', 'pushEvents'] });
  assert.deepEqual(r1.result, { accepted: true }, 'featureSets/update is answered (was -32601)');
  const p1 = await pushesAfter(300);
  assert.equal(p1.length, 1, 'mail held during the pre-policy window is pushed once enabled');
  assert.equal(p1[0].featureSet, 'mail');
  assert.match(p1[0].payload.content[0].text, /before policy/);
  soft('read-before-grant keeps its wake', () => assert.match(p1[0].payload.content[0].text, /read early/));
  soft('held wakes are bounded', () => {
    assert.doesNotMatch(p1[0].payload.content[0].text, /flood [234]/, 'at most MAX_WAKE_LINES lines');
    assert.match(p1[0].payload.content[0].text, /\+3 more from wake-listed contacts/, 'the rest as a count');
  });
  const granted = await status();
  assert.ok(granted.result && !granted.result.isError, 'tools run once granted');

  // A refused update after a full grant fails closed, as mcpl-core's own server does
  // (methods.ts §5.4; toolsets/server.ts installs the empty grant, then rejects).
  const bad1 = await request('featureSets/update', { effectiveCapabilities: ['tools'], deniedCapabilities: ['tools'] });
  assert.equal(bad1.error?.code, -32602);
  deliver('Alice <alice@example.org>', 'after refused update');
  const pBad = await pushesAfter(300);
  soft('refused update fails closed: no push', () => assert.equal(pBad.length, 0, 'no push after a refused update'));
  const afterBad1 = await status();
  soft('refused update fails closed: tools refused', () => assert.equal(afterBad1.error?.code, -32002, 'tools refused after a refused update'));
  // The next valid request restores service, and the wake held meanwhile is pushed.
  assert.deepEqual((await request('featureSets/update', { effectiveCapabilities: ['tools', 'pushEvents'] })).result, { accepted: true });
  const pBack = await pushesAfter(300);
  soft('wake held across a refused update is pushed on the next grant', () => {
    assert.equal(pBack.length, 1, 'held wake pushed once a valid policy follows the refused one');
    assert.match(pBack[0].payload.content[0].text, /after refused update/);
  });

  notify('featureSets/update', { disabled: ['mail'] });
  deliver('Alice <alice@example.org>', 'while disabled');
  assert.equal((await pushesAfter(300)).length, 0, 'no push while mail is disabled');
  const offStatus = await status();
  soft('disabled set refuses tools', () => assert.equal(offStatus.error?.code, -32001, 'mail disabled: -32001'));

  const r2 = await request('featureSets/update', { effectiveCapabilities: ['tools'] });
  assert.equal(r2.result.mode, 'degraded', 'pushEvents denied: receipt says degraded');
  assert.deepEqual(r2.result.unavailableFeatures[0].missingCapabilities, ['pushEvents']);
  soft('degraded receipt says what is served', () => {
    assert.match(r2.result.unavailableFeatures[0].effect, /mail tools served; arrival pushes off/);
    assert.match(r2.result.unavailableFeatures[0].effect, /not granted: pushEvents/);
  });
  const degradedStatus = await status();
  assert.ok(degradedStatus.result && !degradedStatus.result.isError, 'degraded set (no pushEvents) still serves tools');

  const rOff = await request('featureSets/update', { effectiveCapabilities: ['tools', 'pushEvents'], disabled: ['mail'] });
  soft('receipt reports a set disabled by name', () => {
    assert.equal(rOff.result.mode, 'degraded');
    assert.equal(rOff.result.unavailableFeatures?.[0]?.featureSet, 'mail');
    assert.match(rOff.result.unavailableFeatures[0].effect, /mail tools refused; arrival pushes off \(disabled by host policy\)/);
  });
  const rNoTools = await request('featureSets/update', { effectiveCapabilities: ['pushEvents'] });
  soft('receipt reports missing tools', () => {
    assert.deepEqual(rNoTools.result.unavailableFeatures?.[0]?.missingCapabilities, ['tools']);
    assert.match(rNoTools.result.unavailableFeatures[0].effect, /mail tools refused; arrival pushes off/);
  });
  const noToolsStatus = await status();
  soft('tools not granted: -32002', () => assert.equal(noToolsStatus.error?.code, -32002));
  assert.equal((await pushesAfter(300)).length, 0, 'no push without pushEvents');

  const r3 = await request('featureSets/update', { effectiveCapabilities: ['tools', 'pushEvents'] });
  assert.deepEqual(r3.result, { accepted: true });
  const p3 = await pushesAfter(300);
  assert.equal(p3.length, 1, 're-enabled: held mail is pushed');
  assert.match(p3[0].payload.content[0].text, /while disabled/);

  deliver('Bob <bob@example.org>', 'stranger');
  assert.equal((await pushesAfter(300)).length, 0, 'unknown sender stays silent');

  assert.equal((await request('no/such')).error.code, -32601);

  // The announced set is bounded by new/: once everything is read the server tracks nothing,
  // and read mail is not announced again.
  for (const f of readdirSync(join(root, 'me', 'new'))) {
    const r = await request('tools/call', { name: 'mail_read', arguments: { id: f } });
    assert.ok(r.result && !r.result.isError, `mail_read ${f}`);
  }
  const quiet = await pushesAfter(300);
  assert.equal(quiet.length, 0, 'reading mail does not re-announce it');
  soft('announced set drops read mail', () => assert.match(readFileSync(join(root, '.mailmcpl.log'), 'utf8'), /tracking 0 unread name\(s\)/));
  deliver('Alice <alice@example.org>', 'after all read');
  const pAfter = await pushesAfter(300);
  assert.equal(pAfter.length, 1, 'new mail after the reads still wakes');
  assert.match(pAfter[0].payload.content[0].text, /after all read/);
  assert.doesNotMatch(pAfter[0].payload.content[0].text, /while disabled|flood|before policy/, 'old mail not re-announced');

  // MAILMCPL_MAX_WAKE_LINES=0: no sender lines, but wakes still push, as a count.
  await zeroLimitCheck();
  console.log('ok: mail-mcpl stdio check passed');
} finally {
  server.kill();
}

async function zeroLimitCheck() {
  const root0 = join(tmp, 'mail0');
  for (const box of ['new', 'cur', 'tmp']) mkdirSync(join(root0, 'me', box), { recursive: true });
  const s = spawnServer({ MAILMCPL_ROOT: root0, MAILMCPL_MAX_WAKE_LINES: '0' });
  const got = [], wait = new Map();
  let b = '', id = 1;
  s.stdout.on('data', (d) => {
    b += d;
    let i;
    while ((i = b.indexOf('\n')) >= 0) {
      const m = JSON.parse(b.slice(0, i)); b = b.slice(i + 1);
      if (m.method === 'push/event') { got.push(m.params); w({ id: m.id, result: { accepted: true } }); }
      else if (m.id !== undefined && wait.has(m.id)) { wait.get(m.id)(m); wait.delete(m.id); }
    }
  });
  const w = (m) => s.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
  const req = (method, params) => new Promise((res) => { const k = id++; wait.set(k, res); w({ id: k, method, params }); });
  try {
    await req('initialize', { protocolVersion: '2024-11-05', clientInfo: { name: 'check0', version: '0' },
      capabilities: { experimental: { mcpl: { version: '0.4', featureSets: true } } } });
    w({ method: 'notifications/initialized' });
    await sleep(100);
    for (let i = 1; i <= 6; i++) deliver('Alice <alice@example.org>', `zero ${i}`, root0);
    await sleep(300);
    assert.deepEqual((await req('featureSets/update', { effectiveCapabilities: ['tools', 'pushEvents'] })).result, { accepted: true });
    await sleep(300);
    soft('limit 0: six held wakes give one count push', () => {
      assert.equal(got.length, 1, 'one push for six wakes');
      assert.match(got[0].payload.content[0].text, /6 new message\(s\) from wake-listed contacts/);
      assert.doesNotMatch(got[0].payload.content[0].text, /zero \d/, 'no sender lines at limit 0');
    });
    deliver('Alice <alice@example.org>', 'zero live', root0);
    await sleep(300);
    soft('limit 0: a live wake gives a count push', () => {
      assert.equal(got.length, 2);
      assert.match(got[1].payload.content[0].text, /1 new message\(s\) from wake-listed contacts/);
    });
  } finally {
    s.kill();
  }
}
if (failures.length) {
  console.error(`FAILED ${failures.length} check(s):\n  ${failures.join('\n  ')}`);
  process.exit(1);
}
