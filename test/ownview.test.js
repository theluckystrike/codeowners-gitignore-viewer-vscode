'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseRulesFile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildPolicyMarkdown,
  buildPolicyCsv,
} = require('../src/ownview');
const { RulesViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const coPath = path.join(__dirname, '..', 'samples', 'CODEOWNERS');
const giPath = path.join(__dirname, '..', 'samples', '.gitignore');
const diPath = path.join(__dirname, '..', 'samples', '.dockerignore');
const coText = fs.readFileSync(coPath, 'utf8');
const giText = fs.readFileSync(giPath, 'utf8');
const diText = fs.readFileSync(diPath, 'utf8');

test('parseRulesFile parses CODEOWNERS rules, team breakdown, missing root fallback, broken syntax and shadowed rule', () => {
  const p = parseRulesFile(coText, 'CODEOWNERS');
  assert.equal(p.fileKind, 'CODEOWNERS');
  assert.equal(p.isCodeowners, true);
  assert.equal(p.rules.length, 6);
  assert.ok(p.teamBreakdown.length >= 4);
  const rules = new Set(p.findings.map((f) => f.rule));
  assert.ok(rules.has('missing-root-fallback'));
  assert.ok(rules.has('broken-codeowners-syntax'));
  assert.ok(rules.has('shadowed-codeowners-rule'));
});

test('parseRulesFile parses .gitignore negations, shadowed rules, missing secret ignores and overly broad negation', () => {
  const p = parseRulesFile(giText, '.gitignore');
  assert.equal(p.fileKind, '.gitignore');
  assert.equal(p.isCodeowners, false);
  assert.equal(p.stats.negationCount, 2);
  assert.ok(p.stats.shadowedCount >= 1);
  const rules = new Set(p.findings.map((f) => f.rule));
  assert.ok(rules.has('missing-secret-ignore'));
  assert.ok(rules.has('overly-broad-negation'));
  assert.ok(rules.has('shadowed-ignore-rule'));
});

test('clean .dockerignore with .env, *.pem and *.key produces zero findings', () => {
  const p = parseRulesFile(diText, '.dockerignore');
  assert.equal(p.fileKind, '.dockerignore');
  assert.equal(p.findings.length, 0);
  assert.equal(p.rules.length, 6);
});

test('clean CODEOWNERS with root fallback * at top produces zero findings', () => {
  const clean = `
* @acme/core-team
/src/ @acme/app-team @alice
`;
  const p = parseRulesFile(clean, 'CODEOWNERS');
  assert.equal(p.findings.length, 0);
  assert.equal(p.stats.teamCount, 2);
});

test('RulesViewModel filters by kind, findings and text', () => {
  const p = parseRulesFile(coText, 'CODEOWNERS');
  const vm = new RulesViewModel(p, 'CODEOWNERS', coText.length);
  assert.equal(vm.totalCount(), p.rows.length);
  assert.equal(vm.setFilter({ kind: 'owner' }), 6);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 2);
  assert.ok(vm.setFilter({ text: 'backend-team' }) >= 1);
  const d = vm.detail(1);
  assert.ok(d && d.name && Array.isArray(d.attrs));
});

test('buildAuditMarkdown, buildDiffMarkdown, buildPolicyMarkdown and buildPolicyCsv produce valid output', () => {
  const left = parseRulesFile(coText, 'CODEOWNERS');
  const right = parseRulesFile(giText, '.gitignore');
  const audit = buildAuditMarkdown([{ fileName: 'CODEOWNERS', parsed: left }, { fileName: '.gitignore', parsed: right }]);
  assert.ok(audit.includes('# CODEOWNERS & Ignore Secret-Exposure and Ownership Audit'));
  assert.ok(audit.includes('missing-secret-ignore'));

  const diff = buildDiffMarkdown('CODEOWNERS', left, '.gitignore', right);
  assert.ok(diff.includes('Rule Changes'));

  const md = buildPolicyMarkdown(left, 'CODEOWNERS');
  assert.ok(md.includes('## Team-Handle Coverage Breakdown'));
  assert.ok(md.includes('@acme/backend-team'));

  const csv = buildPolicyCsv(left);
  assert.ok(csv.startsWith('Category,Section,Pattern,Value,Status,Line\n'));
  assert.ok(csv.includes('@acme/backend-team'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const c = csp('vscode-webview:', 'abc123');
  assert.ok(c.includes("default-src 'none'"));
  assert.ok(c.includes("script-src 'nonce-abc123'"));
  const html = editorHtml({ cspSource: 'vscode-webview:', script: 'v.js', styleUri: 'v.css', title: 'CODEOWNERS', nonce: 'abc123' });
  assert.ok(html.includes('nonce="abc123"'));
  assert.ok(html.includes('zovoOwnview.getPro'));
});
