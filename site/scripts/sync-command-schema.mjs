#!/usr/bin/env node

import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const siteDir = path.resolve(__dirname, '..')
const repoRoot = path.resolve(siteDir, '..')
const outPath = path.join(siteDir, 'reference', '_command-schema-table.md')

const CATEGORY_ORDER = [
  { id: 'toolbox', title: 'Toolbox' },
  { id: 'onboarding', title: 'Onboarding' },
  { id: 'components', title: 'Components' },
  { id: 'apple', title: 'Apple Artifact Store' },
  { id: 'simulator', title: 'Simulator' },
  { id: 'pool', title: 'Simulator Pool' },
]

function escapeCell(text) {
  return String(text ?? '')
    .replace(/\|/g, '\\|')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\r?\n/g, ' ')
}

function escapeCode(text) {
  return `\`${String(text ?? '').replace(/`/g, '\\`').replace(/\|/g, '\\|')}\``
}

function formatParams(schema) {
  const props = schema?.properties ?? {}
  const required = new Set(schema?.required ?? [])
  const names = Object.keys(props)
  if (names.length === 0) {
    return '-'
  }
  return names
    .map((name) => {
      const def = props[name]
      const suffix = required.has(name) ? '*' : ''
      const typeLabel = def?.enum
        ? def.enum.join('\\|')
        : def?.type === 'array' && def?.items?.type
          ? `${def.items.type}[]`
          : (def?.type ?? 'any')
      return `\`${name}${suffix}\` (${typeLabel})`
    })
    .join(', ')
}

function formatFlags(cmd) {
  if (cmd.destructive) return 'Destructive'
  if (cmd.read_only) return 'Read-only'
  return 'Mutating'
}

function renderMarkdown(payload) {
  const lines = [
    '<!-- Auto-generated from `xtoolbox schema --format all --json`. Do not edit by hand. -->',
    '<!-- Regenerate with: `pnpm --dir site run sync:schema` -->',
    '',
    `The unified \`COMMAND_TABLE\` (schema version \`${payload.schema_version}\`) currently defines **${payload.count} typed commands** shared identically across \`xtoolbox schema\`, \`STATE/rpc.sock\`, \`xtoolbox mcp\`, \`xtoolbox hub\`, and \`xtoolbox-desktop\`. Required parameters are marked with \`*\`.`,
    '',
  ]

  for (const cat of CATEGORY_ORDER) {
    const entries = payload.commands.filter((c) => c.category === cat.id)
    if (entries.length === 0) continue

    lines.push(`### ${cat.title} (${entries.length})`, '')
    lines.push('| ID / RPC Method | MCP Tool | CLI Equivalent | Mode | Parameters | Summary |')
    lines.push('| --- | --- | --- | --- | --- | --- |')

    for (const cmd of entries) {
      const rpc = escapeCode(cmd.rpc_method)
      const mcp = escapeCode(cmd.mcp_tool)
      const cli = escapeCode(cmd.cli_command)
      const mode = formatFlags(cmd)
      const params = formatParams(cmd.params_schema)
      const summary = escapeCell(cmd.summary)
      lines.push(`| ${rpc} | ${mcp} | ${cli} | ${mode} | ${params} | ${summary} |`)
    }
    lines.push('')
  }

  return `${lines.join('\n')}`
}

const raw = execFileSync(
  'cargo',
  ['run', '--quiet', '--offline', '--bin', 'xtoolbox', '--', 'schema', '--format', 'all', '--json'],
  { cwd: repoRoot, encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 },
)

const payload = JSON.parse(raw)
if (!payload || !Array.isArray(payload.commands) || payload.commands.length === 0) {
  throw new Error('Unexpected empty output from xtoolbox schema --format all --json')
}

const rendered = renderMarkdown(payload)
const checkMode = process.argv.includes('--check')

if (checkMode) {
  const existing = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf8') : ''
  if (existing !== rendered) {
    process.stderr.write(
      `Schema docs out of sync with COMMAND_TABLE. Run: pnpm --dir site run sync:schema\n`,
    )
    process.exit(1)
  }
  process.stdout.write(`OK: ${payload.commands.length} commands match ${path.relative(repoRoot, outPath)}\n`)
} else {
  fs.mkdirSync(path.dirname(outPath), { recursive: true })
  fs.writeFileSync(outPath, rendered, 'utf8')
  process.stdout.write(`Wrote ${payload.commands.length} commands to ${path.relative(repoRoot, outPath)}\n`)
}
