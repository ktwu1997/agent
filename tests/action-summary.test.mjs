import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const BADGE = '[![AI config checked by NoFly](https://img.shields.io/badge/AI_config-checked_by_NoFly-0E2235)](https://github.com/nofly-org/agent)';
const NO_BASH = process.platform === 'win32';

// The "Run NoFly" step exactly as action.yml ships it: the only `run: |` block in the file.
function stepScript() {
  const lines = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8').split(/\r?\n/);
  const start = lines.findIndex((line) => /^\s+run: \|\s*$/.test(line));
  assert.ok(start > 0, 'action.yml has a run: | block');
  const indent = lines[start + 1].match(/^\s*/)[0];
  const body = [];
  for (const line of lines.slice(start + 1)) {
    if (line.trim() && !line.startsWith(indent)) break;
    body.push(line.slice(indent.length));
  }
  return `${body.join('\n')}\n`;
}

// Runs the step with a stand-in npx that exits with `exit`, the way a runner would.
function runStep({ args = 'check --strict', exit = 0, readme, summary = true } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nofly-action-'));
  try {
    const bin = path.join(dir, 'bin');
    const repo = path.join(dir, 'repo');
    fs.mkdirSync(bin);
    fs.mkdirSync(repo);
    fs.writeFileSync(path.join(bin, 'npx'), `#!/usr/bin/env bash\nexit ${exit}\n`, { mode: 0o755 });
    if (readme !== undefined) fs.writeFileSync(path.join(repo, 'README.md'), readme);
    const script = path.join(dir, 'step.sh');
    fs.writeFileSync(script, stepScript());
    const output = path.join(dir, 'output');
    const summaryFile = path.join(dir, 'summary');
    fs.writeFileSync(output, '');
    const env = {
      PATH: `${bin}${path.delimiter}${process.env.PATH}`,
      HOME: dir,
      GITHUB_OUTPUT: output,
      GITHUB_WORKSPACE: repo,
      NOFLY_ACTION_ARGS: args,
      NOFLY_ACTION_VERSION: 'latest',
      NOFLY_ACTION_FAIL_ON_FLAG: 'true',
    };
    if (summary) {
      fs.writeFileSync(summaryFile, '');
      env.GITHUB_STEP_SUMMARY = summaryFile;
    }
    const run = spawnSync('bash', [script], { cwd: repo, env, encoding: 'utf8' });
    return {
      code: run.status,
      output: fs.readFileSync(output, 'utf8'),
      summary: summary ? fs.readFileSync(summaryFile, 'utf8') : '',
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('a passing check suggests the README badge in the job summary', { skip: NO_BASH }, () => {
  const run = runStep();
  assert.equal(run.code, 0);
  assert.match(run.output, /^exit-code=0$/m);
  assert.ok(run.summary.includes(BADGE), run.summary);
});

test('a passing gate suggests it too', { skip: NO_BASH }, () => {
  assert.ok(runStep({ args: 'gate --all .' }).summary.includes(BADGE));
});

test('no suggestion once the README has the badge', { skip: NO_BASH }, () => {
  const run = runStep({ readme: `# Project\n\n${BADGE}\n` });
  assert.equal(run.code, 0);
  assert.equal(run.summary, '');
});

test('a failing run suggests nothing and keeps its exit code', { skip: NO_BASH }, () => {
  for (const exit of [1, 2, 3]) {
    const run = runStep({ exit });
    assert.equal(run.code, exit);
    assert.match(run.output, new RegExp(`^exit-code=${exit}$`, 'm'));
    assert.equal(run.summary, '');
  }
});

test('commands other than check and gate suggest nothing', { skip: NO_BASH }, () => {
  assert.equal(runStep({ args: 'design docs/' }).summary, '');
  assert.equal(runStep({ args: 'rules --check' }).summary, '');
});

test('the step still passes when the runner has no job summary file', { skip: NO_BASH }, () => {
  assert.equal(runStep({ summary: false }).code, 0);
});
