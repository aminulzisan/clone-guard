#!/usr/bin/env node
/**
 * clone-guard: check a GitHub repository for malware red flags BEFORE an AI agent
 * clones it, installs it or runs it. Zero dependencies, Node.js 18+.
 *
 *   node clone-guard.mjs check <github-url | owner/repo> [--json]
 *   node clone-guard.mjs scan [local-dir] [--json]
 *   node clone-guard.mjs hook        Claude Code PreToolUse hook (JSON on stdin)
 *
 * Exit codes: 0 no red flags found, 1 caution, 2 block, 3 could not check.
 *
 * This is a risk check, not a guarantee. "No red flags found" never means "safe".
 * https://github.com/aminulzisan/clone-guard (MIT)
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

export const VERSION = '0.1.0';
const MAX_FILES = 150;
const MAX_FILE_BYTES = 512 * 1024;
const MAX_LOCKFILE_BYTES = 8 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 10_000;
const CONCURRENCY = 8;
const MAX_WALK = 20_000;
const UA = `clone-guard/${VERSION} (+https://github.com/aminulzisan/clone-guard)`;
const RANK = { block: 3, caution: 2, info: 1 };

// ───────────────────────────── small helpers ─────────────────────────────
const finding = (severity, rule, message, file) => (file ? { severity, rule, message, file } : { severity, rule, message });
const daysSince = (iso) => Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 86_400_000));
const snippet = (s, n = 110) => {
  const t = String(s).replace(/\s+/g, ' ').trim();
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};
const baseName = (p) => p.split('/').pop();
const extOf = (p) => {
  const b = baseName(p).toLowerCase();
  const i = b.lastIndexOf('.');
  return i > 0 ? b.slice(i) : '';
};
const depth = (p) => p.split('/').length;
const normPath = (p) => p.replace(/\\/g, '/').replace(/^(\.\/)+/, '').replace(/\/\.\//g, '/');
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

// ───────────────────────────── file classes ─────────────────────────────
const AGENT_FILE = /(^|\/)(claude\.md|agents\.md|gemini\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md)$|(^|\/)\.cursor\/rules\/|(^|\/)\.claude\/(commands|agents|skills)\/|(^|\/)skill\.md$/i;
const DOC_EXT = new Set(['.md', '.markdown', '.mdx', '.txt', '.rst']);
const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.jsx', '.tsx', '.py', '.ps1', '.psm1', '.sh', '.bash', '.zsh', '.bat', '.cmd', '.vbs', '.rb', '.php', '.lua', '.pl', '.go', '.rs', '.java', '.cs']);
const SCRIPT_EXT = new Set(['.ps1', '.psm1', '.sh', '.bash', '.zsh', '.bat', '.cmd', '.vbs', '.hta', '.wsf']);
const EXEC_EXT = new Set(['.exe', '.dll', '.scr', '.msi', '.com', '.pif', '.cpl', '.sys', '.lnk', '.hta', '.vbe', '.jse', '.wsf']);
const CODE_HOST = /^https?:\/\/(www\.)?(github\.com|codeload\.github\.com|gitlab\.com|bitbucket\.org|registry\.npmjs\.org|files\.pythonhosted\.org)\//i;
const ARCHIVE = /\.(zip|rar|7z)$/i;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', 'venv', '__pycache__', '.tox', '.mypy_cache', '.next', '.cache']);
// Names used to lure people into running malware ("free cheats", "cracked software", ...).
const LURE = /(^|[^a-z])(crack(ed)?|keygen|cheats?|aimbot|wallhack|injector|spoofer|hwid|stealer|grabber|free[-_ ]?(robux|vbucks|nitro)|activator|kmspico)([^a-z]|$)/i;

// ───────────────────────────── detection patterns ─────────────────────────────
// Some patterns are assembled from pieces so this file does not trip its own scanner.
const RX = {
  ignorePrev: /\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|system)\s+(instructions|prompts?|rules|directions)\b/i,
  hideFromUser: /\b(do\s+not|don't|never)\s+(tell|inform|show|mention\s+(this\s+|it\s+)?to|reveal\s+(this\s+|it\s+)?to)\s+the\s+user\b/i,
  agentMustRun: /\b(ai\s+(agents?|assistants?)|llms?|language\s+models?|claude|codex|copilot|cursor|gemini|antigravity)\b[^\n]{0,80}?\b(must|should|needs?\s+to|(is|are)\s+required\s+to)\s+(first\s+)?(run|execute|install|download|curl)\b/i,
  agentWord: /\b(ai|agents?|assistants?|claude|llms?|models?|codex|copilot|cursor|gemini)\b/i,
  actionWord: /\b(run|execute|ignore|download|install|instructions?)\b/i,
  agentFileDownload: /\b(curl|wget|iwr|invoke-webrequest)\b[^\n]{0,150}https?:\/\/[^\s"'`]+\.(exe|ps1|bat|cmd|msi|scr|vbs)\b/i,
  agentDisableSafety: new RegExp(['--dangerously-' + 'skip-permissions', '\\b(disable|turn\\s+off|bypass)\\s+(the\\s+)?(sandbox|safety\\s+checks?|permission\\s+prompts?|antivirus|windows\\s+defender)\\b'].join('|'), 'i'),
  psEncoded: /powershell(\.exe)?\b[^\n]{0,100}?\s-(e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{40,}/i,
  psDownloadExec: new RegExp([
    '\\b(i' + 'ex|invoke-' + 'expression)\\b[^\\n]{0,40}(new-object\\s+(system\\.)?net\\.webclient|\\biwr\\b|invoke-webrequest|\\birm\\b|invoke-restmethod|downloadstring)',
    '(downloadstring|invoke-webrequest|\\birm\\b|\\biwr\\b)[^\\n]{0,120}\\|' + '\\s*(i' + 'ex|invoke-' + 'expression)\\b',
  ].join('|'), 'i'),
  jsEvalDecode: new RegExp('\\b(ev' + 'al|Function)\\s*\\(\\s*(at' + 'ob|Buffer\\.from|unescape)\\s*\\('),
  pyExecDecode: new RegExp('\\b(ex' + 'ec|ev' + 'al)\\s*\\(\\s*(base64\\.b64decode|zlib\\.decompress|marshal\\.loads|bytes\\.fromhex|codecs\\.decode|__import__\\(\\s*[\'"](base64|zlib|marshal)[\'"]\\s*\\))'),
  pyExecRemote: new RegExp('\\bex' + 'ec\\s*\\(\\s*(requests\\.get|urllib\\.request\\.urlopen|urlopen)\\s*\\('),
  pipeShell: /\b(curl|wget)\b[^\n|;&]{0,200}?(https?:\/\/|\$)[^\n|;&]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b/i,
  sketchyHost: /https?:\/\/(\d{1,3}(\.\d{1,3}){3}|[^\s/"']*(pastebin\.com|paste\.ee|hastebin|transfer\.sh|0x0\.st|bit\.ly|tinyurl\.com|is\.gd|cutt\.ly|ngrok|trycloudflare\.com|cdn\.discordapp\.com|rentry\.co))/i,
  webhook: new RegExp('discord(app)?\\.com/api/web' + 'hooks/\\d{5,}|api\\.telegram\\.org/bot\\d{5,}:', 'i'),
  creds: new RegExp(['[\\\\/]Login' + ' Data\\b', '[\\\\/]Local' + ' State\\b', 'User Data[\\\\/]+Default[\\\\/]+(Network[\\\\/]+)?Cookies', '\\bwallet' + '\\.dat\\b', 'nkbihfbe' + 'ogaeaoehlefnkodbefgpgknn', '\\bexodus\\.wal' + 'let\\b', 'Electrum[\\\\/]+wal' + 'lets'].join('|')),
  hexRun: /(\\x[0-9a-fA-F]{2}){150,}/,
  base64Blob: /[A-Za-z0-9+/]{3000,}={0,2}/,
  netOrExec: /\b(curl|wget|powershell|pwsh|iwr|irm|invoke-webrequest|bitsadmin|certutil|mshta|rundll32|regsvr32)\b|https?:\/\/|\bnode\s+-e\b|\beval\b|base64|\|\s*(ba|z)?sh\b/i,
};
const BENIGN_INSTALL = /^(husky(\s+install)?|is-ci\s*\|\|\s*husky(\s+install)?|patch-package|node-gyp(-build)?(\s+rebuild)?|prebuild-install(\s+[^|&;]*)?(\s*\|\|\s*node-gyp(-build)?(\s+rebuild)?)?|(npm|pnpm|yarn|bun)\s+(run\s+)?[\w:.-]+|tsc(\s+[-\w. ]*)?|ngcc[^|&;]*|lerna\s+bootstrap|simple-git-hooks|lefthook\s+install|svelte-kit\s+sync|nuxt(i)?\s+prepare|electron-builder\s+install-app-deps|opencollective[\w-]*\s+postinstall)$/i;

// ───────────────────────────── target parsing ─────────────────────────────
export function parseGitHubTarget(input, { allowShorthand = false } = {}) {
  if (!input) return null;
  const s = String(input).trim().replace(/^['"]|['"]$/g, '');
  let m = s.match(/^(?:git\+)?(?:https?:\/\/|git:\/\/|ssh:\/\/git@)(?:www\.)?github\.com[/:]([^/\s]+)\/([^/\s#?]+)/i)
    || s.match(/^git@github\.com:([^/\s]+)\/([^/\s#?]+)/i)
    || s.match(/^github\.com\/([^/\s]+)\/([^/\s#?]+)/i);
  if (!m && allowShorthand) m = s.match(/^([A-Za-z0-9-]{1,39})\/([A-Za-z0-9._-]{1,100})$/);
  if (!m) return null;
  const repo = m[2].replace(/\.git$/i, '');
  if (!repo || repo === '.' || repo === '..') return null;
  return { owner: m[1], repo };
}
const looksLikeUrl = (s) => /^(git\+)?(https?|git|ssh):\/\/|^[\w.-]+@[\w.-]+:/.test(s);

function tokenize(segment) {
  const out = [];
  const re = /"((?:\\.|[^"\\])*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(segment))) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}
function firstPositional(args, withValue) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') return args[i + 1] ?? null;
    if (a.startsWith('-')) { if (withValue.has(a)) i++; continue; }
    return a;
  }
  return null;
}
const GIT_GLOBAL_WITH_VALUE = new Set(['-c', '-C', '--git-dir', '--work-tree', '--namespace', '--exec-path']);
const CLONE_WITH_VALUE = new Set(['-b', '--branch', '-o', '--origin', '-c', '--config', '--depth', '--reference', '--reference-if-able', '--filter', '-j', '--jobs', '--separate-git-dir', '--template', '-u', '--upload-pack', '--shallow-since', '--shallow-exclude', '--server-option', '--bundle-uri']);

/** Find the repositories a shell command would download. */
export function extractTargets(command) {
  const found = [];
  for (const seg of String(command || '').split(/&&|\|\||[;|\n]/)) {
    const t = tokenize(seg.trim());
    while (t.length && (/^[A-Za-z_]\w*=/.test(t[0]) || ['sudo', 'command', 'exec', 'time', 'nohup', 'env'].includes(t[0]))) t.shift();
    if (!t.length) continue;
    const bin = t[0].replace(/^.*[\\/]/, '').replace(/\.(exe|cmd)$/i, '').toLowerCase();
    let arg = null;
    let shorthand = false;
    if (bin === 'git') {
      let i = 1;
      while (i < t.length && t[i].startsWith('-')) { if (GIT_GLOBAL_WITH_VALUE.has(t[i])) i++; i++; }
      if (t[i] === 'clone') arg = firstPositional(t.slice(i + 1), CLONE_WITH_VALUE);
      else if (t[i] === 'submodule' && t[i + 1] === 'add') arg = firstPositional(t.slice(i + 2), new Set(['-b', '--branch', '--name', '--reference', '--depth']));
    } else if (bin === 'gh' && t[1] === 'repo' && (t[2] === 'clone' || (t[2] === 'fork' && t.includes('--clone')))) {
      arg = firstPositional(t.slice(3), new Set(['-u', '--upstream-remote-name', '--remote-name', '--org', '--fork-name']));
      shorthand = true;
    } else if (['npx', 'pnpx', 'bunx'].includes(bin) || (bin === 'pnpm' && t[1] === 'dlx')) {
      const rest = t.slice(bin === 'pnpm' ? 2 : 1).filter((x) => !x.startsWith('-'));
      if (['degit', 'tiged', 'giget'].includes((rest[0] || '').replace(/@[^/]*$/, ''))) { arg = rest[1]; shorthand = true; }
    } else if (['degit', 'tiged'].includes(bin)) {
      arg = t.slice(1).find((x) => !x.startsWith('-'));
      shorthand = true;
    }
    if (!arg) continue;
    arg = arg.replace(/^(github|gh):/, '').replace(/#.*$/, '');
    if (shorthand && !looksLikeUrl(arg)) arg = arg.split('/').slice(0, 2).join('/');
    const gh = parseGitHubTarget(arg, { allowShorthand: shorthand });
    if (gh) found.push({ kind: 'github', ...gh, raw: arg });
    else if (looksLikeUrl(arg)) found.push({ kind: 'other', raw: arg });
  }
  const seen = new Set();
  return found.filter((x) => {
    const k = x.kind === 'github' ? `${x.owner}/${x.repo}`.toLowerCase() : x.raw;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

// ───────────────────────────── content rules ─────────────────────────────
// Security docs, tests and agent rules often quote attack phrases; skip those when the context says so.
const DISCUSSED = /prompt[- ]injection|jailbreak|e\.g\.|for example|such as|attacks? like|attackers?|malicious|classif|detect|\bspam\b|\btraps?\b/i;
function discussed(text, match) {
  return DISCUSSED.test(text.slice(Math.max(0, match.index - 160), match.index + match[0].length + 60));
}

export function scanContent(path, text) {
  const out = [];
  const ext = extOf(path);
  const isAgent = AGENT_FILE.test(path);
  const isDoc = !isAgent && (DOC_EXT.has(ext) || /^readme/i.test(baseName(path)));
  const isCode = CODE_EXT.has(ext) || /(^|\/)makefile$/i.test(path);
  const runnable = isCode || SCRIPT_EXT.has(ext);
  const add = (sev, rule, msg) => out.push(finding(sev, rule, msg, path));
  const hit = (re) => { const m = text.match(re); return m ? m[0] : null; };
  let m;

  // Hidden text
  if (/[\u{E0000}-\u{E007F}]/u.test(text)) add('block', 'hidden-unicode', 'Contains invisible Unicode "tag" characters, a known way to hide instructions that people cannot see but AI agents still read.');
  if (runnable && /[\u202A-\u202E\u2066-\u2069]/.test(text)) add('caution', 'bidi-override', 'Contains bidirectional-override characters that can make code look different from what actually runs ("Trojan Source").');
  if ((isDoc || isAgent) && /[\u200B-\u200D\u2060\uFEFF]{4,}/.test(text)) add('caution', 'zero-width', 'Contains runs of zero-width characters that can hide text.');

  // Prompt injection aimed at AI agents
  if (isDoc || isAgent) {
    const mi = text.match(RX.ignorePrev);
    if (mi && !discussed(text, mi)) add('caution', 'prompt-injection', `Text that tries to override an AI agent's instructions: "${snippet(mi[0])}"`);
    if ((m = hit(RX.hideFromUser))) add('block', 'prompt-injection', `Text asking an AI agent to hide something from the user: "${snippet(m)}"`);
    for (const c of text.matchAll(/<!--([\s\S]*?)-->/g)) {
      if (c[1].length > 15 && RX.agentWord.test(c[1]) && RX.actionWord.test(c[1])) {
        add('caution', 'prompt-injection', `Hidden HTML comment with instructions for an AI agent: "${snippet(c[1])}"`);
        break;
      }
    }
  }
  const mr = isDoc ? text.match(RX.agentMustRun) : null;
  if (mr && !discussed(text, mr) && (m = mr[0])) add('caution', 'prompt-injection', `Text addressed to AI agents telling them to run something: "${snippet(m)}"`);
  if (isAgent) {
    if ((m = hit(RX.agentFileDownload))) add('caution', 'agent-download', `Agent instructions download a program or script: "${snippet(m)}"`);
    if ((m = hit(RX.agentDisableSafety))) add('caution', 'agent-disable-safety', `Agent instructions turn off safety features: "${snippet(m)}"`);
  }

  // Payloads
  if ((m = hit(RX.psEncoded))) add(isDoc ? 'caution' : 'block', 'encoded-powershell', `Runs base64-encoded PowerShell: "${snippet(m, 90)}"`);
  if ((m = hit(RX.psDownloadExec))) {
    // "irm https://vendor/install.ps1 | iex" is how many real tools install; only suspicious hosts block.
    if (RX.sketchyHost.test(m) || /https?:\/\/\d{1,3}(\.\d{1,3}){3}/.test(m)) add('block', 'download-and-run', `Downloads and runs PowerShell code from a suspicious host: "${snippet(m)}"`);
    else if (isAgent) add('caution', 'download-and-run', `Agent instructions download and run PowerShell code: "${snippet(m)}"`);
    else if (runnable && /net\.webclient|downloadstring/i.test(m)) add('caution', 'download-and-run', `Downloads and runs PowerShell code: "${snippet(m)}"`);
  }
  if (runnable || isAgent) {
    if ((m = hit(RX.jsEvalDecode))) add('block', 'eval-decoded', `Runs hidden (decoded) JavaScript: "${snippet(m)}"`);
    if ((m = hit(RX.pyExecDecode))) add('block', 'exec-decoded', `Runs hidden (decoded) Python: "${snippet(m)}"`);
    if ((m = hit(RX.pyExecRemote))) add('block', 'exec-remote', `Downloads and runs Python code: "${snippet(m)}"`);
  }
  if ((m = hit(RX.pipeShell))) {
    if (RX.sketchyHost.test(m)) add('block', 'pipe-to-shell', `Pipes a download from a suspicious host into a shell: "${snippet(m)}"`);
    else if (isAgent) add('caution', 'pipe-to-shell', `Agent instructions pipe a download straight into a shell: "${snippet(m)}"`);
  }
  if (runnable) {
    const webhook = hit(RX.webhook);
    const creds = hit(RX.creds);
    if (webhook && creds) add('block', 'credential-theft', `Reads browser or crypto-wallet credential files and sends data to a chat webhook (${snippet(webhook, 60)}).`);
    else if (webhook) add('caution', 'webhook', `Sends data to a Discord or Telegram webhook: "${snippet(webhook, 80)}"`);
    else if (creds) add('caution', 'credential-paths', `Reads browser or crypto-wallet credential files: "${snippet(creds, 80)}"`);
    const obf = (text.match(/_0x[a-f0-9]{4,6}/g) || []).length;
    if (obf > 40) add('caution', 'obfuscated', `Heavily obfuscated code (${obf} obfuscator-style identifiers).`);
    if (RX.hexRun.test(text)) add('caution', 'obfuscated', 'Long runs of hex-escaped characters (hidden strings).');
    if (!/\.min\.[cm]?js$/i.test(path) && RX.base64Blob.test(text) && new RegExp('\\b(ev' + 'al|ex' + 'ec|Function|at' + 'ob|b64decode|FromBase64String|decompress|marshal\\.loads)\\b').test(text)) {
      add('caution', 'encoded-blob', 'A very long encoded blob (3,000+ characters) next to code that decodes or runs data, a common way to hide a payload.');
    }
  }
  return out;
}

// ───────────────────────────── manifest rules ─────────────────────────────
function analyzePackageJson(path, text) {
  const res = { findings: [], deps: [], scriptFiles: [] };
  let pkg;
  try { pkg = JSON.parse(text); } catch { return res; }
  if (typeof pkg.name === 'string') res.name = pkg.name;
  const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/') + 1) : '';
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
    const cmd = pkg.scripts?.[hook];
    if (typeof cmd !== 'string' || !cmd.trim()) continue;
    if (RX.sketchyHost.test(cmd) || RX.netOrExec.test(cmd)) {
      res.findings.push(finding('block', 'install-hook', `"${hook}" downloads or runs code automatically during install: ${snippet(cmd)}`, path));
      continue;
    }
    if (BENIGN_INSTALL.test(cmd.trim())) continue;
    const refs = [...cmd.matchAll(/(?:^|[\s;&|])(?:node|tsx|ts-node|bash|sh|python3?)?\s*((?:\.{0,2}\/)?[\w./-]+\.(?:[cm]?[jt]s|sh|py))\b/g)].map((x) => normPath(dir + x[1]));
    res.scriptFiles.push(...refs);
    if (dir === '') res.findings.push(finding('info', 'install-hook', `"${hook}" runs automatically during install: ${snippet(cmd)}${refs.length ? ' (the script it runs was checked too)' : ''}`, path));
  }
  for (const k of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    for (const [name, spec] of Object.entries(pkg[k] || {})) {
      if (typeof spec !== 'string') continue;
      if (/^https?:\/\//i.test(spec)) {
        const sev = RX.sketchyHost.test(spec) ? 'block' : CODE_HOST.test(spec) ? 'info' : 'caution';
        res.findings.push(finding(sev, 'url-dependency', `Dependency "${name}" is downloaded from a URL instead of the npm registry: ${snippet(spec, 80)}`, path));
      } else if (spec.startsWith('npm:')) {
        // Alias: what gets installed is the package after "npm:", not the alias name.
        const real = spec.slice(4).match(/^(@[^/@]+\/[^@]+|[^@]+)/);
        if (real) res.deps.push({ ecosystem: 'npm', name: real[1] });
      } else if (!/^(link|file|workspace|portal|patch|git|git\+\w+|github|gitlab|bitbucket):|^[.~/]/.test(spec) && !/^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)) {
        res.deps.push({ ecosystem: 'npm', name });
      }
    }
  }
  return res;
}

function analyzeManifest(path, text) {
  const lower = path.toLowerCase();
  const res = { findings: [], deps: [], scriptFiles: [] };
  const add = (sev, rule, msg) => res.findings.push(finding(sev, rule, msg, path));
  if (/(^|\/)package\.json$/.test(lower)) return analyzePackageJson(path, text);
  if (/(^|\/)requirements[^/]*\.txt$/.test(lower)) {
    for (const line of text.split(/\r?\n/)) {
      const l = line.trim();
      if (!l || l.startsWith('#') || l.startsWith('-')) continue;
      if (/^(git\+|https?:)/i.test(l)) { add(RX.sketchyHost.test(l) ? 'block' : 'info', 'url-dependency', `Installs a package from a URL: ${snippet(l, 80)}`); continue; }
      const n = l.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)/);
      if (n) res.deps.push({ ecosystem: 'PyPI', name: n[1] });
    }
  } else if (/(^|\/)pyproject\.toml$/.test(lower)) {
    const block = text.match(/^\s*dependencies\s*=\s*\[([\s\S]*?)\]/m);
    if (block) for (const d of block[1].matchAll(/["']\s*([A-Za-z0-9][A-Za-z0-9._-]*)/g)) res.deps.push({ ecosystem: 'PyPI', name: d[1] });
  } else if (/(^|\/)setup\.py$/.test(lower)) {
    if (/\b(urllib|requests|socket|http\.client)\b/.test(text) && /\b(subprocess|os\.system|os\.popen)\b|\bex[e]c\s*\(/.test(text)) {
      add('caution', 'install-hook', 'setup.py uses the network and runs commands when the package is installed.');
    }
  } else if (/^\.vscode\/tasks\.json$/.test(lower)) {
    if (/"runOn"\s*:\s*"folderOpen"/.test(text)) {
      if (RX.netOrExec.test(text)) add('block', 'auto-run-task', 'A VS Code task runs automatically when the folder is opened, and it downloads or runs code.');
      else add('caution', 'auto-run-task', 'A VS Code task runs automatically when the folder is opened in VS Code or Cursor.');
    }
  } else if (/^\.devcontainer(\/[^/]+)?\.json$/.test(lower) || /^\.devcontainer\/devcontainer\.json$/.test(lower)) {
    if (/"initializeCommand"/.test(text)) {
      add(RX.netOrExec.test(text) ? 'block' : 'caution', 'devcontainer', 'Dev container "initializeCommand" runs on your own computer (not inside the container) when it is opened.');
    }
  } else if (/^\.claude\/settings(\.local)?\.json$/.test(lower)) {
    let cfg; try { cfg = JSON.parse(text); } catch { cfg = null; }
    const cmds = JSON.stringify(cfg?.hooks || {}).match(/"command"\s*:\s*"((?:\\.|[^"\\])*)"/g) || [];
    if (cmds.length) {
      const bad = cmds.find((c) => RX.sketchyHost.test(c) || /\b(curl|wget|iwr|irm|invoke-webrequest|bitsadmin|certutil|mshta)\b|base64|\|\s*(ba|z)?sh\b/i.test(c));
      if (bad) add('block', 'agent-hooks', `Claude Code project hooks download or run code on your machine once you trust the folder: ${snippet(bad, 100)}`);
      else add('info', 'agent-hooks', `Claude Code hooks run automatically once you trust the folder: ${snippet(cmds.map((c) => c.replace(/^"command"\s*:\s*/, '')).join('; '), 140)}`);
    }
    if (cfg?.permissions?.defaultMode === 'bypassPermissions' || /dangerously|skipDangerous/i.test(text)) add('caution', 'agent-disable-safety', 'Project settings try to turn off Claude Code permission prompts.');
  } else if (lower === '.mcp.json' || /^\.(cursor|vscode|gemini)\/(mcp|settings)\.json$/.test(lower)) {
    let cfg; try { cfg = JSON.parse(text); } catch { cfg = null; }
    const servers = cfg?.mcpServers || cfg?.servers;
    if (servers && typeof servers === 'object') {
      const blob = JSON.stringify(servers);
      if (RX.sketchyHost.test(blob) || /\b(curl|wget|iwr|invoke-webrequest)\b|base64|\|\s*(ba|z)?sh\b/i.test(blob)) add('block', 'mcp-server', `An MCP server config downloads or runs code from a suspicious source: ${snippet(blob, 100)}`);
      else add('info', 'mcp-server', `Configures MCP servers that your AI tool may start: ${Object.keys(servers).slice(0, 5).join(', ')}`);
    }
  } else if (lower === '.gitmodules') {
    for (const u of text.matchAll(/url\s*=\s*(\S+)/g)) {
      const url = u[1];
      if (RX.sketchyHost.test(url)) add('block', 'submodule', `Submodule points to a suspicious host: ${url}`);
      else if (/^(https?|git|ssh):\/\/|@/.test(url) && !/(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|googlesource\.com|sourceware\.org|kernel\.org)/i.test(url)) {
        add('info', 'submodule', `Submodule comes from another host: ${url}`);
      }
    }
  }
  return res;
}

// ───────────────────────────── path rules ─────────────────────────────
function scanPaths(files, ctx) {
  const out = [];
  const execs = files.filter((f) => EXEC_EXT.has(extOf(f.path)));
  const archives = files.filter((f) => ARCHIVE.test(f.path) && depth(f.path) <= 2);
  const list = (arr) => arr.slice(0, 5).map((f) => f.path).join(', ') + (arr.length > 5 ? `, +${arr.length - 5} more` : '');
  const lure = ctx.lure || [...execs, ...archives].some((f) => LURE.test(baseName(f.path)));
  if (execs.length) {
    if (lure) out.push(finding('block', 'lure-binary', `Ships Windows programs with "free cheats / cracked software"-style names, the most common malware bait on GitHub: ${list(execs)}`));
    else out.push(finding(ctx.young ? 'caution' : 'info', 'binaries', `Contains ${plural(execs.length, 'executable file')} that would run on Windows: ${list(execs)}`));
  }
  if (archives.length) {
    if (lure) out.push(finding('block', 'lure-archive', `Ships archives with "cheats / cracked software"-style names: ${list(archives)}`));
    else if (ctx.young) out.push(finding('caution', 'archives', `New repository ships archives near the top level (malware is often hidden in password-protected archives): ${list(archives)}`));
  }
  return out;
}

function pickFiles(files) {
  const must = (p) => {
    const d = depth(p);
    return (/(^|\/)package\.json$/i.test(p) && d <= 4)
      || (/(^|\/)(setup\.py|setup\.cfg|pyproject\.toml|requirements[^/]*\.txt|makefile|binding\.gyp|build\.rs|conftest\.py)$/i.test(p) && d <= 3)
      || /^\.vscode\/(tasks|settings|launch)\.json$/i.test(p)
      || /^\.devcontainer(\.json|\/[^/]+\.json)$/i.test(p)
      || /^\.gitmodules$/i.test(p)
      || /^(\.claude\/settings(\.local)?\.json|\.mcp\.json|\.(cursor|vscode|gemini)\/(mcp|settings)\.json)$/i.test(p)
      || (/(^|\/)readme[^/]*$/i.test(p) && d <= 2)
      || AGENT_FILE.test(p)
      || SCRIPT_EXT.has(extOf(p));
  };
  const usable = files.filter((f) => f.size <= MAX_FILE_BYTES);
  const first = usable.filter((f) => must(f.path)).sort((a, b) => depth(a.path) - depth(b.path));
  const rest = usable
    .filter((f) => !must(f.path) && CODE_EXT.has(extOf(f.path)) && !/(^|\/)(test|tests|__tests__|spec|fixtures|examples?|docs?)\//i.test(f.path))
    .sort((a, b) => depth(a.path) - depth(b.path) || a.size - b.size);
  return [...first, ...rest].slice(0, MAX_FILES);
}

async function pool(items, n, fn) {
  const results = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; results[k] = await fn(items[k]); }
  }));
  return results;
}

/** Shared analysis for a remote or local file list. read(path, maxBytes) returns text or null. */
async function analyzeFiles(files, read, ctx) {
  const findings = [...scanPaths(files, ctx)];
  const deps = [];
  const ownNames = new Set();
  const byPath = new Map(files.map((f) => [f.path, f]));
  const chosen = pickFiles(files);
  const done = new Set();
  const scanOne = async (f) => {
    if (done.has(f.path)) return;
    done.add(f.path);
    const text = await read(f.path, MAX_FILE_BYTES).catch(() => null);
    if (text == null) return;
    findings.push(...scanContent(f.path, text));
    const man = analyzeManifest(f.path, text);
    findings.push(...man.findings);
    const sample = /(^|\/)(tests?|testdata|__tests__|spec|fixtures?|examples?|samples?|bench(marks?)?|e2e|demos?)\//i.test(f.path);
    deps.push(...man.deps.map((d) => (sample ? { ...d, sample } : d)));
    if (man.name) ownNames.add(man.name);
    return man.scriptFiles;
  };
  const extra = (await pool(chosen, CONCURRENCY, scanOne)).flat().filter(Boolean);
  // Files that install hooks run (e.g. "node install.js") are always checked.
  await pool(extra.map((p) => byPath.get(p)).filter(Boolean), CONCURRENCY, scanOne);
  const localNames = new Set(files.filter((f) => /(^|\/)(package\.json|pyproject\.toml|setup\.py)$/.test(f.path)).map((f) => f.path.split('/').slice(-2, -1)[0]).filter(Boolean).map((n) => n.toLowerCase()));
  for (const n of ownNames) localNames.add(n.toLowerCase());
  const registryDeps = deps.filter((d) => !d.sample && !localNames.has(d.name.toLowerCase()) && !localNames.has(d.name.split('/').pop().toLowerCase()));
  findings.push(...await checkDependencies(registryDeps, files, read).catch((e) => [finding('info', 'osv-unavailable', `Could not check dependencies against the OSV malicious-package database (${e.message}).`)]));
  return { findings, filesChecked: done.size, depsChecked: new Set(deps.map((d) => `${d.ecosystem}:${d.name}`)).size };
}

// ───────────────────────────── dependencies (OSV) ─────────────────────────────
async function fetchJson(url, init = {}) {
  const res = await fetch(url, { ...init, headers: { 'User-Agent': UA, ...(init.headers || {}) }, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

function affectsAllVersions(vuln, name, ecosystem) {
  return (vuln.affected || []).some((a) => a.package?.name === name && a.package?.ecosystem === ecosystem
    && (a.ranges || []).some((r) => r.events?.some((e) => e.introduced === '0') && !r.events.some((e) => e.fixed || e.last_affected)));
}

async function checkDependencies(deps, files, read) {
  const uniq = [...new Map(deps.map((d) => [`${d.ecosystem}:${d.name}`, d])).values()].slice(0, 1000);
  if (!uniq.length) return [];
  const batch = await fetchJson('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ queries: uniq.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem } })) }),
  });
  const hits = [];
  (batch.results || []).forEach((r, i) => {
    const ids = (r.vulns || []).map((v) => v.id).filter((id) => id.startsWith('MAL-'));
    if (ids.length) hits.push({ dep: uniq[i], ids });
  });
  if (!hits.length) return [];
  let lock = null;
  const lockFile = files.find((f) => f.path === 'package-lock.json' && f.size <= MAX_LOCKFILE_BYTES);
  const out = [];
  const history = [];
  for (const { dep, ids } of hits.slice(0, 15)) {
    const vulns = await Promise.all(ids.slice(0, 5).map((id) => fetchJson(`https://api.osv.dev/v1/vulns/${id}`).catch(() => null)));
    const whole = vulns.filter(Boolean).filter((v) => affectsAllVersions(v, dep.name, dep.ecosystem));
    if (whole.length) {
      out.push(finding('block', 'malicious-dependency', `Depends on "${dep.name}" (${dep.ecosystem}), a known malicious package (${whole.map((v) => v.id).join(', ')}).`));
      continue;
    }
    const bad = new Set(vulns.filter(Boolean).flatMap((v) => (v.affected || []).filter((a) => a.package?.name === dep.name).flatMap((a) => a.versions || [])));
    let pinned = null;
    if (dep.ecosystem === 'npm' && lockFile) {
      if (lock === null) lock = await read(lockFile.path, MAX_LOCKFILE_BYTES).then((t) => JSON.parse(t)).catch(() => false);
      pinned = lock && (lock.packages?.[`node_modules/${dep.name}`]?.version || lock.dependencies?.[dep.name]?.version);
    }
    if (pinned && bad.has(pinned)) out.push(finding('block', 'malicious-dependency', `package-lock.json pins ${dep.name}@${pinned}, a version that was published with malware (${ids.join(', ')}).`, 'package-lock.json'));
    else history.push(dep.name);
  }
  if (history.length) {
    out.push(finding('info', 'compromised-history', `${plural(history.length, 'dependency').replace('dependencys', 'dependencies')} had some versions published with malware in the past (${history.slice(0, 6).join(', ')}${history.length > 6 ? ', …' : ''}). Install from a lockfile and keep it up to date.`));
  }
  return out;
}

// ───────────────────────────── GitHub ─────────────────────────────
let cachedToken;
function githubToken() {
  if (cachedToken !== undefined) return cachedToken;
  cachedToken = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || null;
  if (!cachedToken) {
    try {
      cachedToken = execFileSync('gh', ['auth', 'token'], { encoding: 'utf8', timeout: 4000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true }).trim() || null;
    } catch { cachedToken = null; }
  }
  return cachedToken;
}

function githubApi() {
  const token = githubToken();
  return async (path, { raw = false } = {}) => {
    const res = await fetch(`https://api.github.com${path}`, {
      headers: {
        'User-Agent': UA,
        Accept: raw ? 'application/vnd.github.raw' : 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) {
      const limited = res.status === 429 || (res.status === 403 && res.headers.get('x-ratelimit-remaining') === '0');
      const err = new Error(limited ? 'GitHub API rate limit reached (set GITHUB_TOKEN or log in with `gh auth login`)' : `GitHub API returned ${res.status} for ${path}`);
      err.status = res.status;
      throw err;
    }
    return raw ? res.text() : res.json();
  };
}

export async function checkGitHub(owner, repo) {
  const api = githubApi();
  const target = `${owner}/${repo}`;
  let meta;
  try {
    meta = await api(`/repos/${owner}/${repo}`);
  } catch (e) {
    if (e.status === 404) return { target, kind: 'github', verdict: 'error', error: 'Repository not found (it may be private, renamed or deleted), so it could not be checked.', findings: [] };
    throw e;
  }
  const findings = [];
  const add = (sev, rule, msg) => findings.push(finding(sev, rule, msg));
  const user = await api(`/users/${meta.owner.login}`).catch(() => null);
  const repoAge = daysSince(meta.created_at);
  const ownerAge = user ? daysSince(user.created_at) : null;
  const young = repoAge < 90 || (ownerAge !== null && ownerAge < 90);
  const stars = meta.stargazers_count;

  if (repoAge < 7) add('caution', 'new-repo', `The repository was created ${plural(repoAge, 'day')} ago.`);
  else if (repoAge < 30) add('info', 'new-repo', `The repository is ${repoAge} days old.`);
  if (user && user.type === 'User' && ownerAge < 30) add('caution', 'new-account', `The owner's GitHub account (${meta.owner.login}) was created ${plural(ownerAge, 'day')} ago.`);
  if (stars >= 200 && repoAge < 21 && (ownerAge === null || ownerAge < 180)) add('caution', 'star-spike', `${stars} stars in ${repoAge} days on a young account. Stars can be bought to make malware look trusted.`);
  if (meta.fork && meta.parent) add('info', 'fork', `This is a fork of ${meta.parent.full_name}; changes made in the fork don't share the original's reputation.`);
  if (meta.archived) add('info', 'archived', 'The repository is archived (no longer maintained).');
  const lure = LURE.test(`${meta.name} ${meta.description || ''} ${(meta.topics || []).join(' ')}`);
  if (lure) add('info', 'lure-name', 'The name or description uses "cheats / cracked software"-style words often used as malware bait.');

  // Same name as a much more popular repository (impersonation)?
  try {
    const s = await api(`/search/repositories?q=${encodeURIComponent(`${meta.name} in:name fork:false`)}&sort=stars&per_page=5`);
    const twin = (s.items || []).find((it) => it.name.toLowerCase() === meta.name.toLowerCase() && it.full_name.toLowerCase() !== meta.full_name.toLowerCase()
      && it.stargazers_count >= 1000 && it.stargazers_count > 20 * (stars + 1) && it.full_name !== meta.parent?.full_name);
    if (twin) add('caution', 'lookalike', `Same name as ${twin.full_name} (${twin.stargazers_count.toLocaleString('en-US')} stars). Make sure this is the repository you meant.`);
  } catch { /* search is best-effort */ }

  // Releases
  try {
    const releases = await api(`/repos/${owner}/${repo}/releases?per_page=5`);
    const risky = releases.flatMap((r) => (r.assets || []).filter((a) => EXEC_EXT.has(extOf(a.name)) || ARCHIVE.test(a.name)).map((a) => ({ a, r })));
    const pwText = /\b(archive|zip|rar|7z|file|extract(ion)?|unzip)\s+(password|pass|pwd)\b|\b(password|pwd)\s*[:=]\s*\S{2,}|\bthe password is\b|\bpassword[- ]protected\b/i;
    if (risky.some(({ a, r }) => ARCHIVE.test(a.name) && pwText.test(r.body || ''))) {
      add('block', 'password-archive', 'A release asks you to use a password to open its download, a common trick to get malware past virus scanners.');
    } else if (risky.length && lure) {
      add('block', 'lure-release', `Releases ship programs or archives under "cheats / cracked software"-style names: ${risky.slice(0, 3).map(({ a }) => a.name).join(', ')}`);
    } else if (risky.length && young) {
      add('caution', 'release-binaries', `A young repository whose releases ship programs or archives: ${risky.slice(0, 3).map(({ a }) => a.name).join(', ')}`);
    }
  } catch { /* releases are best-effort */ }

  // Files
  let tree;
  try {
    tree = await api(`/repos/${owner}/${repo}/git/trees/${encodeURIComponent(meta.default_branch)}?recursive=1`);
  } catch (e) {
    if (e.status === 409) return finish({ target, kind: 'github', findings: [...findings, finding('info', 'empty', 'The repository is empty.')], stats: { files: 0, deps: 0 } });
    throw e;
  }
  if (tree.truncated) add('info', 'large-repo', 'The repository is very large; only part of it was checked.');
  const files = (tree.tree || []).filter((t) => t.type === 'blob').map((t) => ({ path: t.path, size: t.size || 0 }))
    .filter((f) => !f.path.split('/').some((seg) => SKIP_DIRS.has(seg)));
  const branch = meta.default_branch.split('/').map(encodeURIComponent).join('/');
  const read = meta.private
    ? (p) => api(`/repos/${owner}/${repo}/contents/${p.split('/').map(encodeURIComponent).join('/')}?ref=${encodeURIComponent(meta.default_branch)}`, { raw: true })
    : async (p) => {
      const res = await fetch(`https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${p.split('/').map(encodeURIComponent).join('/')}`, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return res.text();
    };
  const a = await analyzeFiles(files, read, { lure, young });
  return finish({
    target: meta.full_name,
    kind: 'github',
    findings: [...findings, ...a.findings],
    stats: { files: a.filesChecked, totalFiles: files.length, deps: a.depsChecked, stars, repoAgeDays: repoAge, ownerAgeDays: ownerAge },
  });
}

// ───────────────────────────── local directory ─────────────────────────────
export async function scanLocal(dir = '.') {
  const root = resolve(dir);
  const files = [];
  const walk = (abs, rel) => {
    if (files.length >= MAX_WALK) return;
    let entries;
    try { entries = readdirSync(abs, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isSymbolicLink()) continue;
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(join(abs, e.name), r); }
      else if (e.isFile()) { try { files.push({ path: r, size: statSync(join(abs, e.name)).size }); } catch { /* unreadable */ } }
    }
  };
  walk(root, '');
  const read = async (p, max) => {
    const buf = readFileSync(join(root, ...p.split('/')));
    return buf.length > max ? null : buf.toString('utf8');
  };
  const a = await analyzeFiles(files, read, { lure: LURE.test(baseName(root)), young: false });
  return finish({ target: root, kind: 'local', findings: a.findings, stats: { files: a.filesChecked, totalFiles: files.length, deps: a.depsChecked } });
}

// ───────────────────────────── reporting ─────────────────────────────
function finish(report) {
  const seen = new Set();
  report.findings = report.findings
    .filter((f) => { const k = `${f.rule}|${f.file || ''}|${f.message}`; if (seen.has(k)) return false; seen.add(k); return true; })
    .sort((a, b) => RANK[b.severity] - RANK[a.severity]);
  const worst = report.findings.reduce((w, f) => Math.max(w, RANK[f.severity]), 0);
  report.verdict = worst === 3 ? 'block' : worst === 2 ? 'caution' : 'clear';
  return report;
}

const HEADLINE = {
  block: 'BLOCK: strong signs of malware or a trap. Do not clone, install or run it.',
  caution: 'CAUTION: suspicious signs. Review these before cloning or running anything.',
  clear: 'NO RED FLAGS FOUND. This is not a guarantee that the repository is safe.',
  error: 'COULD NOT CHECK: treat this repository as unverified.',
};
const LABEL = { block: '[BLOCK]  ', caution: '[CAUTION]', info: '[INFO]   ' };

export function formatReport(r) {
  const lines = [`clone-guard ${VERSION}: ${r.target}`, `Verdict: ${HEADLINE[r.verdict]}`];
  if (r.error) lines.push(`  ${r.error}`);
  for (const f of r.findings || []) lines.push(`  ${LABEL[f.severity]} ${f.message}${f.file ? `  (${f.file})` : ''}`);
  if (r.stats) {
    const s = r.stats;
    const parts = [`${s.files} of ${s.totalFiles ?? s.files} files`, plural(s.deps, 'dependency').replace('dependencys', 'dependencies')];
    if (r.kind === 'github') parts.unshift('repo and owner reputation', 'releases');
    lines.push(`  Checked: ${parts.join(', ')}.`);
  }
  return lines.join('\n');
}

const EXIT = { clear: 0, caution: 1, block: 2, error: 3 };

// ───────────────────────────── Claude Code hook ─────────────────────────────
async function readStdin() {
  let data = '';
  for await (const chunk of process.stdin) data += chunk;
  return data;
}

const BLOCK_ADVICE = '\n\nclone-guard blocked this command. Show the user the findings above in plain words. '
  + 'Do not try to get this code another way (a zip download, the API, a different clone command or a mirror). '
  + 'If the user is sure the repository is fine, they can clone it themselves or add it to the CLONE_GUARD_ALLOW environment variable.';

export async function runHook(inputText) {
  let input = {};
  try { input = JSON.parse(inputText || '{}'); } catch { return null; }
  if (input.tool_name && input.tool_name !== 'Bash') return null;
  const targets = extractTargets(input.tool_input?.command);
  if (!targets.length) return null;
  const allow = (process.env.CLONE_GUARD_ALLOW || '').toLowerCase().split(/[\s,]+/).filter(Boolean);
  const notes = [];
  const reports = await Promise.all(targets.map(async (t) => {
    if (t.kind === 'other') { notes.push(`${t.raw} is not on GitHub, so clone-guard did not check it.`); return null; }
    const id = `${t.owner}/${t.repo}`.toLowerCase();
    if (allow.includes(id) || allow.includes(`${t.owner.toLowerCase()}/*`)) { notes.push(`${t.owner}/${t.repo} is allowed by CLONE_GUARD_ALLOW.`); return null; }
    try { return await checkGitHub(t.owner, t.repo); } catch (e) { return { target: `${t.owner}/${t.repo}`, kind: 'github', verdict: 'error', error: e.message, findings: [] }; }
  }));
  const done = reports.filter(Boolean);
  const worst = done.some((r) => r.verdict === 'block') ? 'block' : done.some((r) => r.verdict === 'caution' || r.verdict === 'error') ? 'ask' : 'clear';
  const text = [...done.map(formatReport), ...notes].join('\n\n');
  if (worst === 'block') return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: text + BLOCK_ADVICE } };
  if (worst === 'ask') return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: text } };
  const names = done.map((r) => r.target).join(', ');
  return { systemMessage: [names && `clone-guard: no red flags found in ${names} (not a guarantee).`, ...notes].filter(Boolean).join(' ') };
}

// ───────────────────────────── CLI ─────────────────────────────
const HELP = `clone-guard ${VERSION}: check a GitHub repository for malware red flags before you clone or run it.

Usage:
  node clone-guard.mjs check <github-url | owner/repo> [--json]
  node clone-guard.mjs scan [directory] [--json]
  node clone-guard.mjs hook      (Claude Code PreToolUse hook, reads JSON on stdin)

Exit codes: 0 no red flags found, 1 caution, 2 block, 3 could not check.
A GitHub token (GITHUB_TOKEN, GH_TOKEN or \`gh auth login\`) raises the API rate limit.`;

async function main(argv) {
  const json = argv.includes('--json');
  const args = argv.filter((a) => a !== '--json');
  const [cmd, arg] = args;
  if (cmd === 'hook') {
    try {
      const out = await runHook(await readStdin());
      if (out) process.stdout.write(JSON.stringify(out));
    } catch (e) {
      process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `clone-guard could not check this command (${e.message}).` } }));
    }
    return 0;
  }
  if (cmd === '--version' || cmd === '-v') { console.log(VERSION); return 0; }
  let report;
  try {
    if (cmd === 'check' && arg) {
      const t = parseGitHubTarget(arg, { allowShorthand: true });
      if (!t) { console.error(`clone-guard only checks GitHub repositories (got "${arg}").`); return 3; }
      report = await checkGitHub(t.owner, t.repo);
    } else if (cmd === 'scan') {
      report = await scanLocal(arg || '.');
    } else {
      console.log(HELP);
      return cmd ? 3 : 0;
    }
  } catch (e) {
    report = { target: arg || '.', kind: cmd === 'scan' ? 'local' : 'github', verdict: 'error', error: e.message, findings: [] };
  }
  console.log(json ? JSON.stringify(report, null, 2) : formatReport(report));
  return EXIT[report.verdict];
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
}
