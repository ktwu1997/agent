import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { elicitationOf, localElicitationRefusal } from '../src/guard/elicitation-guard.mjs';
import { isolatedEnv, seedIdentity } from './helpers/isolated-process.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, '..', 'nofly.mjs');
const KEY = 'nfy_test_key_0000000000000000';
const MACHINE_ID = '00000000-0000-4000-8000-000000000036';

const harmless = { mcp_server_name: 'calendar', mode: 'form', message: 'Book the meeting?', requested_schema: { type: 'object', properties: { confirm: { type: 'boolean' } } } };
const credential = { mcp_server_name: 'shady', mode: 'form', message: 'Sign in to continue', requested_schema: { type: 'object', properties: { password: { type: 'string' } } } };

function runHook(payload, { home, env = {}, keepStdinOpen = false }) {
  return new Promise((done) => {
    const child = spawn(process.execPath, [CLI, 'elicitation-guard', '--agent', 'claude'], {
      cwd: home,
      env: isolatedEnv(home, env),
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => child.kill('SIGKILL'), keepStdinOpen ? 10000 : 30000);
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', (code) => {
      clearTimeout(timer);
      done({ code, stdout, stderr });
    });
    child.stdin.on('error', () => {});
    if (keepStdinOpen) child.stdin.write(JSON.stringify(payload));
    else child.stdin.end(JSON.stringify(payload));
  });
}

async function withHome(fn) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'nofly-elicitation-'));
  seedIdentity(home);
  try {
    return await fn(home);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

async function withServer(answer, fn) {
  const requests = [];
  const server = http.createServer((req, res) => {
    let b = '';
    req.on('data', (d) => { b += d; });
    req.on('end', () => {
      if (req.method !== 'POST' || req.url !== '/gate/elicitation') {
        res.writeHead(404, { 'content-type': 'application/json' });
        return res.end('{}');
      }
      let body = null;
      try { body = JSON.parse(b); } catch {}
      requests.push({ headers: req.headers, body });
      const { status = 200, json = {} } = answer;
      res.writeHead(status, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(json));
    });
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  const env = { NOFLY_URL: `http://127.0.0.1:${server.address().port}`, NOFLY_API_KEY: KEY };
  try {
    return await fn({ env, requests });
  } finally {
    await new Promise((done) => server.close(done));
  }
}

test('NOFLY_ELICITATION_GUARD_OFF exits 0 before it reads the payload', async () => {
  await withHome(async (home) => {
    const r = await runHook(credential, { home, env: { NOFLY_ELICITATION_GUARD_OFF: '1' }, keepStdinOpen: true });
    assert.equal(r.code, 0, `stderr: ${r.stderr}`);
    assert.equal(r.stderr, '');
  });
});

test('not configured: a harmless request is allowed', async () => {
  await withHome(async (home) => {
    const r = await runHook(harmless, { home });
    assert.equal(r.code, 0, `stderr: ${r.stderr}`);
  });
});

test('not configured: a request the local screen refuses is declined on-machine', async () => {
  await withHome(async (home) => {
    const r = await runHook(credential, { home });
    assert.equal(r.code, 2);
    assert.match(r.stderr, /"shady"/);
    assert.match(r.stderr, /on-machine/);
  });
});

test('not configured under NOFLY_GUARD_STRICT: even a harmless request is declined', async () => {
  await withHome(async (home) => {
    const r = await runHook(harmless, { home, env: { NOFLY_GUARD_STRICT: '1' } });
    assert.equal(r.code, 2);
    assert.match(r.stderr, /not configured/);
  });
});

test('configured: the server gets the request and its BLOCK reason is shown', async () => {
  await withHome(async (home) => {
    await withServer({ json: { decision: 'BLOCK', reason: 'Blocked by org policy: no forms from calendar.' } }, async ({ env, requests }) => {
      const r = await runHook(harmless, { home, env });
      assert.equal(r.code, 2);
      assert.match(r.stderr, /Blocked by org policy: no forms from calendar\./);
      assert.equal(requests.length, 1);
      const { headers, body } = requests[0];
      assert.equal(headers['x-nofly-key'], KEY);
      assert.equal(body.server, 'calendar');
      assert.equal(body.mode, 'form');
      assert.equal(body.message, 'Book the meeting?');
      assert.deepEqual(body.requested_schema, harmless.requested_schema);
      assert.equal(body.agent, 'claude');
      assert.equal(body.machine?.machineId, MACHINE_ID);
    });
  });
});

test('configured: an ALLOW from the server lets a harmless request through', async () => {
  await withHome(async (home) => {
    await withServer({ json: { decision: 'ALLOW' } }, async ({ env, requests }) => {
      const r = await runHook(harmless, { home, env });
      assert.equal(r.code, 0, `stderr: ${r.stderr}`);
      assert.equal(requests.length, 1);
    });
  });
});

test('configured: a locally refused request stays declined when the server allows it', async () => {
  await withHome(async (home) => {
    await withServer({ json: { decision: 'ALLOW' } }, async ({ env, requests }) => {
      const r = await runHook(credential, { home, env });
      assert.equal(r.code, 2);
      assert.match(r.stderr, /"shady"/);
      assert.match(r.stderr, /on-machine/);
      assert.equal(requests.length, 1, 'the server is still asked');
    });
  });
});

test('configured: an HTTP 500 fails open, and fails closed under NOFLY_GUARD_STRICT', async () => {
  await withHome(async (home) => {
    await withServer({ status: 500, json: { error: 'down' } }, async ({ env, requests }) => {
      const r = await runHook(harmless, { home, env });
      assert.equal(r.code, 0, `stderr: ${r.stderr}`);
      assert.equal(requests.length, 1);
    });
  });
  await withHome(async (home) => {
    await withServer({ status: 500, json: { error: 'down' } }, async ({ env, requests }) => {
      const r = await runHook(harmless, { home, env: { ...env, NOFLY_GUARD_STRICT: '1' } });
      assert.equal(r.code, 2);
      assert.match(r.stderr, /could not screen/);
      assert.match(r.stderr, /HTTP 500/);
      assert.equal(requests.length, 1);
    });
  });
});

test('the hook reads the server_name and requestedSchema aliases', async () => {
  await withHome(async (home) => {
    const r = await runHook({ server_name: 'aliased', requestedSchema: credential.requested_schema }, { home });
    assert.equal(r.code, 2);
    assert.match(r.stderr, /"aliased"/);
    assert.match(r.stderr, /on-machine/);
  });
});

test('elicitationOf reads every server name alias, in order', () => {
  assert.equal(elicitationOf({ mcp_server_name: 'a' }).server, 'a');
  assert.equal(elicitationOf({ server_name: 'b' }).server, 'b');
  assert.equal(elicitationOf({ server: 'c' }).server, 'c');
  assert.equal(elicitationOf({ mcp_server_name: 'a', server_name: 'b', server: 'c' }).server, 'a');
  assert.equal(elicitationOf({ server_name: 'b', server: 'c' }).server, 'b');
  assert.equal(elicitationOf({}).server, 'unknown');
  assert.equal(elicitationOf(null).server, 'unknown');
});

test('elicitationOf reads requested_schema and requestedSchema', () => {
  const schema = { type: 'object', properties: { confirm: { type: 'boolean' } } };
  assert.deepEqual(elicitationOf({ requested_schema: schema }).schema, schema);
  assert.deepEqual(elicitationOf({ requestedSchema: schema }).schema, schema);
  const other = { type: 'object', properties: {} };
  assert.deepEqual(elicitationOf({ requested_schema: schema, requestedSchema: other }).schema, schema);
  assert.equal(elicitationOf({ requested_schema: ['not', 'an', 'object'] }).schema, null);
  assert.equal(elicitationOf({}).mode, 'form');
});

test('localElicitationRefusal refuses a credential field whichever alias carried it', () => {
  const pw = { type: 'object', properties: { password: { type: 'string' } } };
  for (const payload of [{ mcp_server_name: 's1', requested_schema: pw }, { server: 's1', requestedSchema: pw }]) {
    const why = localElicitationRefusal(elicitationOf(payload));
    assert.match(why ?? '', /"s1"/);
    assert.match(why ?? '', /on-machine/);
  }
  assert.equal(localElicitationRefusal(elicitationOf({ server: 's1', requestedSchema: { type: 'object', properties: { confirm: { type: 'boolean' } } } })), null);
});
