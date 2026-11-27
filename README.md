# CODEOWNERS & .gitignore Audit for VS Code

Inspect `CODEOWNERS`, `.gitignore`, `.dockerignore`, `.cursorignore` and `.npmignore` files in VS Code without running git, calling the GitHub API, or sending files to the cloud. Repository ignore and ownership files often hide missing `.env`, `*.pem` or `*.key` secret-ignore rules, overly broad `!` un-ignore patterns, shadowed rules that silently override earlier lines, broken syntax or unescaped whitespace in `CODEOWNERS`, or a missing root `*` ownership fallback. This extension parses ignore and `CODEOWNERS` files locally in plain JavaScript with zero git or network calls.

![CODEOWNERS & .gitignore Audit showing pattern and owner rule tables, negation and shadowed-rule precedence checks, team-handle coverage breakdown, and static security findings](images/screenshot.png)

## What it opens

- `CODEOWNERS` files (path patterns, `@org/team` and `@user` handles, email owners and precedence order).
- `.gitignore`, `.dockerignore`, `.cursorignore` and `.npmignore` files (ignore rules, `!` negations, anchored and directory-only rules).
- Any matching file via the Command Palette or Explorer context menu (Open in CODEOWNERS & .gitignore Audit).
- Nothing to install, no git or GitHub CLI started, no cloud or network calls.

## The free part

- Pattern and owner rule table: displays every rule with line number, section heading, rule kind (`ignore`, `negation`, `owner`), owners and status.
- Negation (`!`) and shadowed-rule precedence checker: detects duplicate patterns, shadowed rules and ineffective `!` negations.
- Team-handle coverage breakdown: summarizes rule counts and coverage share across `@org/team`, `@user` and email owners in `CODEOWNERS`.
- Static security findings: flags missing `.env`, `*.pem` or `*.key` ignore rules, broken syntax or invalid owners in `CODEOWNERS`, missing root fallback `*`, and overly broad `!` un-ignores.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown secret-exposure and ownership-gap audit for one file or a folder, compare two `CODEOWNERS` or ignore files in Markdown, or export Markdown and CSV ownership and ignore-rule inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 300-line `CODEOWNERS` or `.gitignore` in plain text makes it easy to miss a later `*` catch-all shadowing specific team rules, a missing `*.key` ignore rule, an overly broad `!*` negation, or a typo in a team handle. A local auditor puts rules, precedence checks, team coverage and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-codeowners-gitignore-viewer/](https://vscode.zovo.one/extensions/zovo-codeowners-gitignore-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
