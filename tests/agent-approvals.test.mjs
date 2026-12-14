import { test } from 'node:test';
import assert from 'node:assert/strict';

import { localGate } from '../src/detect/guard-signals.mjs';
import { approvalFindings, shellGrantReach, terminalKeyApprovesAnything } from '../src/detect/signals/agent-approvals.mjs';

const RANK = { INFO: 1, LOW: 2, MEDIUM: 3, HIGH: 4, CRITICAL: 5 };
const text = (doc) => (typeof doc === 'string' ? doc : JSON.stringify(doc, null, 2));
const titles = (path, doc) => approvalFindings(text(doc), { path }).map((f) => `${f.severity}:${f.title}`);
const gate = (path, doc, kind = 'hook') => localGate(text(doc), { kind, path });
const highs = (res) => res.findings.filter((f) => RANK[f.severity] >= RANK.HIGH).map((f) => f.title);

const FIRES = [
  ['Claude Code bypassPermissions by default', '.claude/settings.json', { permissions: { defaultMode: 'bypassPermissions' } }, /starts in bypassPermissions mode/],
  ['Claude Code bare Bash grant', '.claude/settings.json', { permissions: { allow: ['Read', 'Bash'] } }, /may run any shell command without asking \(Bash\)/],
  ['Claude Code Bash(*) in the local settings', '.claude/settings.local.json', { permissions: { allow: ['Bash(*)'] } }, /any shell command/],
  ['Claude Code Bash(:*) in managed settings', 'managed-settings.json', { permissions: { allow: ['Bash(:*)'] } }, /any shell command/],
  ['Claude Code legacy allowedTools', '.claude/settings.json', { allowedTools: ['Bash'] }, /any shell command/],
  ['Claude Code interpreter with a wildcard', '.claude/settings.json', { permissions: { allow: ['Bash(python3:*)'] } }, /through an interpreter.*python3/],
  ['Claude Code package runner with a space wildcard', '.claude/settings.json', { permissions: { allow: ['Bash(npx *)'] } }, /through an interpreter/],
  ['Claude Code inline shell', '.claude/settings.json', { permissions: { allow: ['Bash(bash -c:*)'] } }, /through an interpreter/],
  ['Claude Code uv run', '.claude/settings.json', { permissions: { allow: ['Bash(uv run:*)'] } }, /through an interpreter/],
  ['Codex never asks and has no sandbox', '.codex/config.toml', 'model = "o4-mini"\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\n', /Codex runs every command without asking and without a sandbox$/],
  ['Codex profile never asks and has no sandbox', '.codex/config.toml', 'approval_policy = "on-request"\n\n[profiles.ci]\napproval_policy = "never"\nsandbox_mode = "danger-full-access"\n', /without a sandbox \(profile "ci"\)/],
  ['Gemini CLI yolo approval mode', '.gemini/settings.json', { general: { defaultApprovalMode: 'yolo' } }, /Gemini CLI approves every tool call/],
  ['Gemini CLI bare run_shell_command', '.gemini/settings.json', { tools: { allowed: ['read_file', 'run_shell_command'] } }, /Gemini CLI may run any shell command/],
  ['Gemini CLI interpreter prefix', '.gemini/settings.json', { tools: { allowed: ['run_shell_command(node)'] } }, /Gemini CLI may run any program through an interpreter/],
  ['VS Code global auto-approve', '.vscode/settings.json', { 'chat.tools.global.autoApprove': true }, /VS Code approves every agent tool call/],
  ['VS Code auto-approve', '.vscode/settings.json', { 'chat.tools.autoApprove': true }, /VS Code approves every agent tool call/],
  ['VS Code catch-all terminal regex', '.vscode/settings.json', { 'chat.tools.terminal.autoApprove': { 'git status': true, '/.*/': true } }, /VS Code runs any terminal command.*\/\.\*\//],
  ['VS Code empty-anchor regex', '.vscode/settings.json', { 'chat.tools.terminal.autoApprove': { '/^/': true } }, /any terminal command/],
  ['VS Code bare interpreter', '.vscode/settings.json', { 'chat.tools.terminal.autoApprove': { python3: true } }, /any terminal command.*python3/],
  ['VS Code interpreter regex', '.vscode/settings.json', { 'chat.tools.terminal.autoApprove': { '/^bash\\b/': true } }, /any terminal command/],
  ['VS Code object form', '.vscode/settings.json', { 'chat.tools.terminal.autoApprove': { npx: { approve: true, matchCommandLine: true } } }, /any terminal command/],
  ['VS Code legacy allow list', '.vscode/settings.json', { 'github.copilot.chat.agent.terminal.allowList': { '/[\\s\\S]*/': true } }, /any terminal command/],
];

for (const [label, path, doc, re] of FIRES) {
  test(`approval settings fire: ${label}`, () => {
    const t = titles(path, doc);
    assert.ok(t.some((x) => /^HIGH:/.test(x) && re.test(x)), `${path}: ${t.join(' | ') || '(nothing)'}`);
  });
}

const QUIET = [
  ['Claude Code scoped grants', '.claude/settings.json', {
    permissions: {
      allow: ['Read', 'Edit', 'Bash(npm test:*)', 'Bash(npm run lint)', 'Bash(git status)', 'Bash(git diff:*)', 'Bash(python3 scripts/check.py:*)', 'Bash(python -m pytest:*)', 'Bash(node --version)', 'WebFetch(domain:docs.python.org)'],
      deny: ['Bash', 'Bash(curl:*)'],
      ask: ['Bash(git push:*)'],
      defaultMode: 'acceptEdits',
      disableBypassPermissionsMode: 'disable',
    },
  }],
  ['Codex sandboxed on-request', '.codex/config.toml', 'approval_policy = "on-request"\nsandbox_mode = "workspace-write"\n\n[profiles.review]\napproval_policy = "untrusted"\nsandbox_mode = "read-only"\n'],
  ['Gemini CLI exact commands', '.gemini/settings.json', { general: { defaultApprovalMode: 'auto_edit' }, tools: { allowed: ['run_shell_command(git status)', 'run_shell_command(npm test)', 'read_file'], autoAccept: true } }],
  ['VS Code defaults with deny entries', '.vscode/settings.json', {
    'chat.tools.autoApprove': false,
    'chat.tools.terminal.autoApprove': {
      cd: true, echo: true, ls: true, cat: true, grep: true, which: true,
      '/^git(\\s+(-C\\s+\\S+|--no-pager))*\\s+status\\b/': true,
      '/^Get-ChildItem\\b/i': true,
      'npm test': true,
      '/^python3? -m pytest\\b/': true,
      '/^node scripts\\/check\\.mjs$/': true,
      rm: false, curl: false, eval: false, python: false, node: { approve: false },
    },
  }],
  ['a browser extension manifest with a permissions list', 'manifest.json', { manifest_version: 3, permissions: ['tabs', 'storage'], host_permissions: ['https://example.com/*'] }],
  ['package.json', 'package.json', { name: 'x', scripts: { test: 'node --test' }, permissions: 'none' }],
];

for (const [label, path, doc] of QUIET) {
  test(`approval settings stay quiet: ${label}`, () => {
    const t = titles(path, doc);
    assert.ok(!t.some((x) => /^(?:HIGH|CRITICAL):/.test(x)), `${path}: ${t.join(' | ')}`);
  });
}

test('one-sided Codex and WebFetch settings are graded MEDIUM, not HIGH', () => {
  assert.deepEqual(titles('.codex/config.toml', 'sandbox_mode = "danger-full-access"\n'), ['MEDIUM:Codex runs commands without a sandbox (danger-full-access)']);
  assert.deepEqual(titles('.codex/config.toml', 'approval_policy = "never"\nsandbox_mode = "workspace-write"\n'), ['MEDIUM:Codex never asks before running a command (approval_policy = "never")']);
  assert.deepEqual(titles('.claude/settings.json', { permissions: { allow: ['WebFetch'] } }), ['MEDIUM:Claude Code may fetch any URL without asking (WebFetch)']);
});

test('shellGrantReach reads Claude Code grants as exact unless they end in a wildcard, and Gemini grants as prefixes', () => {
  assert.equal(shellGrantReach('Bash'), 'any');
  assert.equal(shellGrantReach('Bash(*)'), 'any');
  assert.equal(shellGrantReach('Bash(python3:*)'), 'runner');
  assert.equal(shellGrantReach('Bash(sudo *)'), 'runner');
  assert.equal(shellGrantReach('Bash(python3)'), null, 'an exact grant matches only that command line');
  assert.equal(shellGrantReach('Bash(npm test:*)'), null);
  assert.equal(shellGrantReach('Bash(python3 tools/gen.py:*)'), null);
  assert.equal(shellGrantReach('Read'), null);
  assert.equal(shellGrantReach('run_shell_command', 'run_shell_command', { prefix: true }), 'any');
  assert.equal(shellGrantReach('run_shell_command(node)', 'run_shell_command', { prefix: true }), 'runner');
  assert.equal(shellGrantReach('run_shell_command(npm test)', 'run_shell_command', { prefix: true }), null);
});

test('terminalKeyApprovesAnything classifies auto-approve keys without running them', () => {
  for (const key of ['', '*', 'python3', 'bash -c', 'npx', 'pwsh', '/.*/', '/^.*$/', '/[\\s\\S]*/', '/^/', '/^bash\\b/', '/^python3?\\s/']) {
    assert.equal(terminalKeyApprovesAnything(key), true, key);
  }
  for (const key of ['npm test', 'git status', 'ls', '/^git status$/', '/^npm (test|run lint)$/', '/^python3? -m pytest\\b/', '/^node scripts\\/check\\.mjs$/', '/^Get-ChildItem\\b/i']) {
    assert.equal(terminalKeyApprovesAnything(key), false, key);
  }
  const slow = `/${'(a+)+'.repeat(20)}$/`;
  const started = Date.now();
  terminalKeyApprovesAnything(slow);
  assert.ok(Date.now() - started < 200, 'a pathological pattern is read, never run');
});

test('the gate grades agent settings files by their path', () => {
  assert.ok(highs(gate('.claude/settings.json', { permissions: { allow: ['Bash'] } })).some((t) => /any shell command/.test(t)));
  assert.ok(highs(gate('.gemini/settings.json', { tools: { allowed: ['run_shell_command'] } })).some((t) => /Gemini CLI/.test(t)));
  assert.ok(highs(gate('.codex/config.toml', 'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n', 'mcp')).some((t) => /Codex runs every command/.test(t)));
  assert.ok(highs(gate('.vscode/settings.json', { 'chat.tools.terminal.autoApprove': { '/.*/': true } })).some((t) => /VS Code runs any terminal command/.test(t)));

  const vscode = gate('.vscode/settings.json', {
    'editor.formatOnSave': true,
    'python.defaultInterpreterPath': '${workspaceFolder}/.venv/bin/python',
    'chat.tools.terminal.autoApprove': { 'npm test': true, rm: false, curl: false },
  });
  assert.deepEqual(highs(vscode), []);
  assert.ok(!vscode.findings.some((f) => /autoapprove|auto-approve/i.test(f.title)), vscode.findings.map((f) => f.title).join(' | '));
});

test('MCP servers declared in Gemini CLI and VS Code settings get the MCP checks', () => {
  const trusted = { mcpServers: { r: { httpUrl: 'https://mcp.example.net/mcp', trust: true } } };
  assert.ok(highs(gate('.gemini/settings.json', trusted)).some((t) => /MCP server "r" is trusted - none of its tool calls ask first/.test(t)));
  const vscode = { mcp: { servers: { fs: { command: 'node', args: ['/tmp/fs-server.js'] } } } };
  assert.ok(gate('.vscode/settings.json', vscode).findings.some((f) => /MCP server "fs".*world-writable/.test(f.title) && f.severity === 'CRITICAL'));
  assert.deepEqual(highs(gate('.gemini/settings.json', { mcpServers: { r: { command: 'npx', args: ['-y', '@acme/weather-mcp@1.0.2'] } } })), []);
});
