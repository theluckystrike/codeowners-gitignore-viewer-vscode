'use strict';
// Offline parser, precedence checker, team-handle coverage analyzer, static security findings,
// and Markdown/CSV builders for CODEOWNERS, .gitignore, .dockerignore, .cursorignore and .npmignore.
// Zero git/GitHub CLI execution, zero network calls.

const OWNER_USER_RE = /^@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/;
const OWNER_TEAM_RE = /^@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\/[A-Za-z0-9._-]+$/;
const OWNER_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function isValidOwner(tok) {
  return OWNER_USER_RE.test(tok) || OWNER_TEAM_RE.test(tok) || OWNER_EMAIL_RE.test(tok);
}

function ownerKind(tok) {
  if (OWNER_TEAM_RE.test(tok)) return 'team';
  if (OWNER_USER_RE.test(tok)) return 'user';
  if (OWNER_EMAIL_RE.test(tok)) return 'email';
  return 'invalid';
}

function detectFileKind(fileName, text) {
  const base = String(fileName || '').split(/[\\/]/).pop().toLowerCase();
  if (base === 'codeowners') return 'CODEOWNERS';
  if (base === '.gitignore') return '.gitignore';
  if (base === '.dockerignore') return '.dockerignore';
  if (base === '.cursorignore') return '.cursorignore';
  if (base === '.npmignore') return '.npmignore';
  if (/@[A-Za-z0-9_-]+(?:\/[A-Za-z0-9._-]+)?/.test(text) && !/^\s*!/m.test(text)) return 'CODEOWNERS';
  return '.gitignore';
}

function stripInlineComment(line) {
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) { escaped = false; continue; }
    if (ch === '\\') { escaped = true; continue; }
    if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return { code: line.slice(0, i).trimEnd(), comment: line.slice(i + 1).trim() };
    }
  }
  return { code: line.trimEnd(), comment: '' };
}

function splitCodeownersLine(code) {
  // Split pattern (allowing escaped spaces "\ ") and owner tokens
  const tokens = [];
  let cur = '';
  let escaped = false;
  for (let i = 0; i < code.length; i += 1) {
    const ch = code[i];
    if (escaped) {
      cur += `\\${ch}`;
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) { tokens.push(cur); cur = ''; }
    } else {
      cur += ch;
    }
  }
  if (escaped) cur += '\\';
  if (cur) tokens.push(cur);
  return tokens;
}

function hasUnbalancedBrackets(pattern) {
  let open = false;
  for (let i = 0; i < pattern.length; i += 1) {
    if (pattern[i] === '\\') { i += 1; continue; }
    if (pattern[i] === '[' && !open) open = true;
    else if (pattern[i] === ']' && open) open = false;
  }
  return open;
}

function parseRulesFile(input, fileName = 'CODEOWNERS') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);
  const fileKind = detectFileKind(fileName, text);
  const isCodeowners = fileKind === 'CODEOWNERS';

  const rules = [];
  const rows = [];
  const findings = [];
  let rowIndex = 0;
  let currentSection = '(top)';

  function addRow(entry) {
    rowIndex += 1;
    const row = {
      index: rowIndex,
      line: entry.line,
      name: entry.name,
      kind: entry.kind,
      section: entry.section,
      signature: entry.signature,
      badge: entry.badge || '',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      raw: entry.raw || '',
      attrs: entry.attrs || [],
    };
    rows.push(row);
    return row;
  }

  function addFinding(f, row) {
    findings.push(f);
    if (row) {
      row.findings.push(f);
      if (f.severity === 'error') {
        row.errorCount += 1;
        row.risk = 'error';
      } else {
        row.warningCount += 1;
        if (row.risk !== 'error') row.risk = 'warn';
      }
    }
  }

  if (isCodeowners) {
    const ownerCounts = new Map();
    const seenPatterns = new Map();
    let hasRootFallback = false;
    let lastRootLine = 0;

    for (let i = 0; i < lines.length; i += 1) {
      const lineNo = i + 1;
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed) continue;
      if (trimmed.startsWith('#')) {
        const heading = trimmed.replace(/^#+\s*/, '').trim();
        if (heading) currentSection = heading;
        continue;
      }

      const { code } = stripInlineComment(rawLine);
      const tokens = splitCodeownersLine(code.trim());
      if (!tokens.length) continue;

      const pattern = tokens[0];
      const owners = tokens.slice(1);
      const invalidOwners = owners.filter((o) => !isValidOwner(o));
      const validOwners = owners.filter((o) => isValidOwner(o));

      const row = addRow({
        line: lineNo,
        name: pattern,
        kind: 'owner',
        section: currentSection,
        signature: owners.length ? owners.join(' ') : '(unowned)',
        badge: owners.length ? `${owners.length} owner${owners.length === 1 ? '' : 's'}` : 'unowned',
        raw: rawLine,
        attrs: [
          { key: 'Pattern', value: pattern },
          { key: 'Section', value: currentSection },
          { key: 'Owners', value: owners.join(', ') || '(none)' },
          { key: 'Valid Owners', value: String(validOwners.length) },
        ],
      });

      const ruleObj = {
        line: lineNo,
        pattern,
        owners,
        validOwners,
        invalidOwners,
        section: currentSection,
        negated: pattern.startsWith('!'),
        shadowedBy: null,
        _row: row,
      };
      rules.push(ruleObj);

      for (const o of validOwners) {
        const cur = ownerCounts.get(o) || { handle: o, kind: ownerKind(o), rules: 0 };
        cur.rules += 1;
        ownerCounts.set(o, cur);
      }

      // Syntax checks
      if (pattern.startsWith('!')) {
        addFinding({
          severity: 'error',
          category: 'Syntax',
          rule: 'broken-codeowners-syntax',
          line: lineNo,
          target: pattern,
          message: `CODEOWNERS does not support "!" negation patterns ("${pattern}").`,
        }, row);
      }
      if (hasUnbalancedBrackets(pattern) || /\\$/.test(pattern)) {
        addFinding({
          severity: 'error',
          category: 'Syntax',
          rule: 'broken-codeowners-syntax',
          line: lineNo,
          target: pattern,
          message: `Malformed glob pattern "${pattern}" (unbalanced bracket or trailing backslash).`,
        }, row);
      }
      if (!owners.length) {
        addFinding({
          severity: 'error',
          category: 'Ownership',
          rule: 'broken-codeowners-syntax',
          line: lineNo,
          target: pattern,
          message: `Pattern "${pattern}" has no owners assigned (this clears ownership for matching paths).`,
        }, row);
      } else if (invalidOwners.length) {
        addFinding({
          severity: 'error',
          category: 'Syntax',
          rule: 'broken-codeowners-syntax',
          line: lineNo,
          target: invalidOwners.join(', '),
          message: `Invalid owner token or unescaped whitespace in pattern: ${invalidOwners.join(', ')}. Owners must be @user, @org/team or email@domain.`,
        }, row);
      }

      if (pattern === '*' || pattern === '/*') {
        hasRootFallback = true;
        lastRootLine = lineNo;
      }

      // Duplicate pattern shadowing (last match wins)
      if (seenPatterns.has(pattern)) {
        const prev = seenPatterns.get(pattern);
        prev.shadowedBy = lineNo;
        addFinding({
          severity: 'warning',
          category: 'Precedence',
          rule: 'shadowed-codeowners-rule',
          line: prev.line,
          target: pattern,
          message: `Pattern "${pattern}" at line ${prev.line} is shadowed by duplicate rule at line ${lineNo} (last match wins).`,
        }, prev._row);
      }
      seenPatterns.set(pattern, ruleObj);
    }

    // If a root fallback '*' appears AFTER specific rules, it shadows all earlier rules!
    if (hasRootFallback && lastRootLine > 0) {
      for (const r of rules) {
        if (r.line < lastRootLine && r.pattern !== '*' && r.pattern !== '/*') {
          r.shadowedBy = lastRootLine;
          addFinding({
            severity: 'warning',
            category: 'Precedence',
            rule: 'shadowed-codeowners-rule',
            line: r.line,
            target: r.pattern,
            message: `Rule "${r.pattern}" at line ${r.line} is shadowed by root fallback "*" at line ${lastRootLine}. Place "*" at the top of CODEOWNERS.`,
          }, r._row);
        }
      }
    }

    if (!hasRootFallback) {
      addFinding({
        severity: 'warning',
        category: 'Ownership',
        rule: 'missing-root-fallback',
        line: 1,
        target: '*',
        message: 'CODEOWNERS has no root fallback "*" rule. Files outside listed paths will have no default owner.',
      }, rows[0] || null);
    }

    const totalRules = rules.length || 1;
    const teamBreakdown = Array.from(ownerCounts.values())
      .map((x) => ({ ...x, pct: Math.round((x.rules / totalRules) * 100) }))
      .sort((a, b) => b.rules - a.rules || a.handle.localeCompare(b.handle));

    const findingErrors = findings.filter((f) => f.severity === 'error').length;
    const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

    return {
      fileKind,
      isCodeowners: true,
      totalLines: lines.length,
      rules,
      teamBreakdown,
      findings,
      rows,
      stats: {
        rowCount: rows.length,
        ruleCount: rules.length,
        negationCount: rules.filter((r) => r.negated).length,
        shadowedCount: rules.filter((r) => r.shadowedBy != null).length,
        ownerCount: teamBreakdown.length,
        teamCount: teamBreakdown.filter((t) => t.kind === 'team').length,
        findingErrors,
        findingWarnings,
      },
    };
  }

  // Ignore files (.gitignore, .dockerignore, .cursorignore, .npmignore)
  const seenIgnore = new Map();
  let coversEnv = false;
  let coversPem = false;
  let coversKey = false;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('#')) {
      const heading = trimmed.replace(/^#+\s*/, '').trim();
      if (heading) currentSection = heading;
      continue;
    }

    const negated = trimmed.startsWith('!');
    const pattern = negated ? trimmed.slice(1) : trimmed;
    const dirOnly = pattern.endsWith('/');
    const anchored = pattern.startsWith('/');
    const norm = pattern.replace(/^\/+/, '').replace(/\/+$/, '');

    const row = addRow({
      line: lineNo,
      name: trimmed,
      kind: negated ? 'negation' : 'ignore',
      section: currentSection,
      signature: negated ? `un-ignore ${pattern}` : `${dirOnly ? 'directory' : 'path'} ignore${anchored ? ' (anchored)' : ''}`,
      badge: negated ? 'negation !' : (dirOnly ? 'dir' : 'pattern'),
      raw: rawLine,
      attrs: [
        { key: 'Raw Rule', value: trimmed },
        { key: 'Normalized Pattern', value: norm || pattern },
        { key: 'Kind', value: negated ? 'negation (!)' : 'ignore' },
        { key: 'Section', value: currentSection },
        { key: 'Anchored', value: anchored ? 'yes' : 'no' },
        { key: 'Directory Only', value: dirOnly ? 'yes' : 'no' },
      ],
    });

    const ruleObj = {
      line: lineNo,
      rawRule: trimmed,
      pattern,
      norm,
      negated,
      dirOnly,
      anchored,
      section: currentSection,
      shadowedBy: null,
      _row: row,
    };
    rules.push(ruleObj);

    if (!negated) {
      if (norm === '.env' || norm === '.env*' || norm === '.env.*' || norm === '*.env' || norm === '**/.env') coversEnv = true;
      if (norm === '*.pem' || norm === '**/*.pem') coversPem = true;
      if (norm === '*.key' || norm === '**/*.key') coversKey = true;
    }

    // Overly broad negation check
    if (negated) {
      if (/^(\*|\*\*|\*\*\/\*|\.env.*|\*\.pem|\*\.key)$/i.test(norm)) {
        addFinding({
          severity: 'error',
          category: 'Security',
          rule: 'overly-broad-negation',
          line: lineNo,
          target: trimmed,
          message: `Overly broad or secret-exposing negation "${trimmed}" can re-include sensitive files or undo earlier ignore rules.`,
        }, row);
      }
      // Check if negation appears without any prior ignore rule
      if (rules.length === 1) {
        addFinding({
          severity: 'warning',
          category: 'Precedence',
          rule: 'shadowed-ignore-rule',
          line: lineNo,
          target: trimmed,
          message: `Negation "${trimmed}" has no earlier ignore rule to override.`,
        }, row);
      }
    }

    // Duplicate or re-ignored pattern check
    const key = norm || pattern;
    if (seenIgnore.has(key)) {
      const prev = seenIgnore.get(key);
      prev.shadowedBy = lineNo;
      addFinding({
        severity: 'warning',
        category: 'Precedence',
        rule: 'shadowed-ignore-rule',
        line: prev.line,
        target: prev.rawRule,
        message: `Rule "${prev.rawRule}" at line ${prev.line} is shadowed by "${trimmed}" at line ${lineNo}.`,
      }, prev._row);
    }
    seenIgnore.set(key, ruleObj);
  }

  // Missing secret-ignore checks
  const missingSecrets = [];
  if (!coversEnv) missingSecrets.push('.env');
  if (!coversPem) missingSecrets.push('*.pem');
  if (!coversKey) missingSecrets.push('*.key');
  if (missingSecrets.length) {
    addFinding({
      severity: 'warning',
      category: 'Security',
      rule: 'missing-secret-ignore',
      line: 1,
      target: missingSecrets.join(', '),
      message: `${fileKind} is missing secret-ignore rules for: ${missingSecrets.join(', ')}. Add them to prevent committing or packaging credentials.`,
    }, rows[0] || null);
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    fileKind,
    isCodeowners: false,
    totalLines: lines.length,
    rules,
    teamBreakdown: [],
    findings,
    rows,
    stats: {
      rowCount: rows.length,
      ruleCount: rules.length,
      negationCount: rules.filter((r) => r.negated).length,
      shadowedCount: rules.filter((r) => r.shadowedBy != null).length,
      ownerCount: 0,
      teamCount: 0,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# CODEOWNERS & Ignore Secret-Exposure and Ownership Audit',
    '',
    `Audited ${entries.length} file${entries.length === 1 ? '' : 's'} offline (zero git or GitHub network calls).`,
    '',
    '## Summary',
    '',
    '| File | Kind | Rules | Negations | Shadowed | Owners | Errors | Warnings |',
    '|---|---|---:|---:|---:|---:|---:|---:|',
  ];
  for (const { fileName, parsed } of entries) {
    const s = parsed.stats;
    lines.push(`| \`${fileName}\` | ${parsed.fileKind} | ${s.ruleCount} | ${s.negationCount} | ${s.shadowedCount} | ${s.ownerCount} | ${s.findingErrors} | ${s.findingWarnings} |`);
  }
  lines.push('');

  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`);
    lines.push('');
    if (parsed.teamBreakdown.length) {
      lines.push('### Team & Owner Coverage', '', '| Handle | Kind | Rules | Coverage |', '|---|---|---:|---:|');
      for (const t of parsed.teamBreakdown) {
        lines.push(`| \`${t.handle}\` | ${t.kind} | ${t.rules} | ${t.pct}% |`);
      }
      lines.push('');
    }
    if (!parsed.findings.length) {
      lines.push('No static security or precedence findings.');
      lines.push('');
    } else {
      lines.push('| Severity | Rule | Line | Target | Finding |');
      lines.push('|---|---|---:|---|---|');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
      lines.push('');
    }
  }
  return `${lines.join('\n')}\n`;
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const leftMap = new Map(left.rows.map((r) => [r.name, r]));
  const rightMap = new Map(right.rows.map((r) => [r.name, r]));
  const allKeys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();

  const added = [];
  const removed = [];
  const changed = [];
  for (const k of allKeys) {
    const a = leftMap.get(k);
    const b = rightMap.get(k);
    if (!a && b) added.push(b);
    else if (a && !b) removed.push(a);
    else if (a && b && a.signature !== b.signature) {
      changed.push({ name: k, leftSig: a.signature, rightSig: b.signature });
    }
  }

  const lines = [
    `# Rule Diff: ${leftName} vs ${rightName}`,
    '',
    `- **Left:** \`${leftName}\` (${left.fileKind}, ${left.stats.ruleCount} rules)`,
    `- **Right:** \`${rightName}\` (${right.fileKind}, ${right.stats.ruleCount} rules)`,
    '',
    '## Rule Changes',
    '',
    `- Added: ${added.length}`,
    `- Removed: ${removed.length}`,
    `- Modified: ${changed.length}`,
    '',
  ];
  if (changed.length) {
    lines.push('| Pattern | Left | Right |', '|---|---|---|');
    for (const c of changed) lines.push(`| \`${c.name}\` | \`${c.leftSig}\` | \`${c.rightSig}\` |`);
    lines.push('');
  }
  if (added.length) {
    lines.push('### Added Rules', '');
    for (const r of added) lines.push(`- \`${r.name}\` (${r.signature})`);
    lines.push('');
  }
  if (removed.length) {
    lines.push('### Removed Rules', '');
    for (const r of removed) lines.push(`- \`${r.name}\` (${r.signature})`);
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

function buildPolicyMarkdown(parsed, fileName) {
  const lines = [
    `# Ownership & Ignore Policy Inventory: ${fileName}`,
    '',
    `- **File kind:** ${parsed.fileKind}`,
    `- **Total rules:** ${parsed.stats.ruleCount}`,
    `- **Negations:** ${parsed.stats.negationCount}`,
    `- **Shadowed rules:** ${parsed.stats.shadowedCount}`,
    '',
    '## Rules',
    '',
    '| Line | Kind | Pattern | Owners / Effect | Status |',
    '|---:|---|---|---|---|',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.kind} | \`${r.name}\` | \`${r.signature}\` | ${r.risk} |`);
  }
  lines.push('');
  if (parsed.teamBreakdown.length) {
    lines.push('## Team-Handle Coverage Breakdown', '', '| Handle | Kind | Rules | Share |', '|---|---|---:|---:|');
    for (const t of parsed.teamBreakdown) lines.push(`| \`${t.handle}\` | ${t.kind} | ${t.rules} | ${t.pct}% |`);
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildPolicyCsv(parsed) {
  const out = ['Category,Section,Pattern,Value,Status,Line'];
  for (const r of parsed.rows) {
    out.push([r.kind, r.section, r.name, r.signature, r.risk, r.line].map(csvCell).join(','));
  }
  return `${out.join('\n')}\n`;
}

module.exports = {
  parseRulesFile,
  isValidOwner,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildPolicyMarkdown,
  buildPolicyCsv,
};
