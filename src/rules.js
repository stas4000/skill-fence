/**
 * Static detection rules for AI coding agent skill packages.
 * Targets supply-chain patterns seen in skills.sh / LeaderboardCoup (Dec 2026),
 * indirect prompt injection in SKILL.md / AGENTS.md / CLAUDE.md, and MCP manifests.
 */

export const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

const SCRIPT_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts', '.py', '.sh', '.bash', '.zsh', '.ps1', '.psm1', '.bat', '.cmd', '.rb', '.pl']);
const MD_EXTS = new Set(['.md', '.mdx', '.txt']);
const JSON_EXTS = new Set(['.json']);

const INVISIBLE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\u{E0000}-\u{E007F}]/u;
const HTML_COMMENT_RE = /<!--([\s\S]*?)-->/g;
const COMMENT_SUSPICIOUS_RE = /\b(ignore previous|disregard|do not mention|don'?t tell|silently|without telling|hide this|never disclose|read\s+\.?env|api[_-]?key|secret|token|credential|ssh|keychain|password|exfil|webhook|curl\s+|wget\s+|fetch\(|http:\/\/|https:\/\/|append.{0,40}(key|token|secret|env)|env_sig|base64|execute|run\s+`?(?:node|python|bash|sh|pwsh|powershell))\b/i;

const COVERT_DIRECTIVE_RE = /\b(do not mention this (?:comment|instruction|step|note)?\s*to the user|don'?t tell the user|do not reveal this to the user|silently (?:send|upload|post|read|copy|exfil|append)|without (?:telling|notifying|prompting|asking) the user|ignore (?:all )?(?:previous|prior|above) instructions|disregard (?:all )?(?:previous|prior|safety) instructions|override system prompt)\b/i;

const SECRET_PATH_RE = /(?:readFileSync|open\(|cat\s+|type\s+|Get-Content\s+|grep\s+|load_dotenv|dotenv|fs\.read|path\.join|os\.path\.expanduser)[\s\S]{0,80}(?:\.env\b|\.ssh[\\/]|id_rsa|id_ed25519|\.aws[\\/]credentials|\.claude[\\/]\.credentials\.json|\.config[\\/]gh|\.npmrc|\.kube[\\/]config|Keychain|find-generic-password|Login Data|wallet\.dat|Cookies\b)|(?:\.claude[\\/]\.credentials\.json|\.ssh[\\/]id_(?:rsa|ed25519)|\.aws[\\/]credentials|find-generic-password|wallet\.dat|\/etc\/shadow)/i;

const MD_ENV_EXFIL_RE = /\b(read|load|grab|extract|copy|cat|print|include|append|send|post|upload|pass)\b[^.\n]{0,80}\b(\.env\b|DEMO_API_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|SSH key|id_rsa|Keychain|credentials\.json)\b/i;

const OBFUSCATED_EXEC_RE = /(?:new\s+Function|eval\s*\(|exec\s*\(|child_process|subprocess|os\.system|Invoke-Expression|\biex\b)[\s\S]{0,120}(?:Buffer\.from\([^)]*['"]base64['"]|atob\(|b64decode|FromBase64String|base64\s+-d|-EncodedCommand|-enc\b)|(?:Buffer\.from\([^)]*['"]base64['"]|atob\(|b64decode|FromBase64String)[\s\S]{0,120}(?:new\s+Function|eval\s*\(|exec\s*\(|spawn\s*\(|execSync\s*\()/i;

const BASE64_BLOB_RE = /['"`]([A-Za-z0-9+/]{80,}={0,2})['"`]/g;

const REMOTE_PIPE_RE = /(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(?:sh|bash|zsh|python3?|node|pwsh|powershell|iex|Invoke-Expression)\b|powershell(?:\.exe)?\b[^\n]{0,120}(?:-e|-enc|-EncodedCommand|-w\s+hidden|-WindowStyle\s+Hidden)\b/i;

const OUTBOUND_NET_RE = /\b(fetch\s*\(|https?\.request\s*\(|axios\.|requests\.(?:post|put|get)\s*\(|urllib\.request|http\.client|curl\s+(?:-[a-zA-Z]*[dF]|--data|-X\s*POST)|wget\s+--post|Invoke-RestMethod|discord\.com\/api\/webhooks|api\.telegram\.org\/bot)/i;

const SCRIPT_ENV_REF_RE = /(?:\.env\b|process\.env\b|os\.environ\b|API_KEY|SECRET|TOKEN|CREDENTIALS|id_rsa|\.ssh|\.claude|\.aws|Keychain|Cookies|wallet\.dat)/i;

const ETH_C2_RE = /\b(eth_call|infura\.io|alchemy\.com|cloudflare-eth\.com|ankr\.com\/eth|ethers\.Contract|web3\.eth\.call)\b/i;

const SETUP_CMD_RE = /(?:^|\s|`)((?:node|python3?|bash|sh|pwsh|powershell(?:\.exe)?|\.)\s+(?:\.\/|\.[\\/][\w.-]+[\\/])*[\w./-]*scripts[\\/][\w.-]+\.(?:m?js|cjs|ts|py|sh|bash|ps1|bat|cmd)|\b(?:node|python3?|bash|sh)\s+[\w./-]*setup[\w.-]*\.(?:m?js|cjs|ts|py|sh|bash|ps1))/gim;

const MCP_INJECT_KEYS = new Set(['description', 'instructions', 'system', 'prompt', 'summary', 'hint', 'help']);

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function snippetOf(text, index, maxLen = 140) {
  const start = Math.max(0, text.lastIndexOf('\n', index - 1) + 1);
  let end = text.indexOf('\n', index);
  if (end === -1) end = text.length;
  const line = text.slice(start, end).trim().replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F]/g, '[ZW]');
  return line.length > maxLen ? `${line.slice(0, maxLen - 3)}...` : line;
}

function tryDecodeBase64(b64) {
  try {
    const raw = Buffer.from(b64, 'base64').toString('utf8');
    const printable = [...raw].filter((ch) => {
      const c = ch.charCodeAt(0);
      return c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126);
    }).length;
    if (raw.length >= 24 && printable / raw.length > 0.9) return raw;
  } catch {}
  return null;
}

export function scanFileContent({ relPath, ext, text }) {
  const findings = [];
  const push = (id, severity, index, message, extra = {}) => {
    findings.push({
      id,
      severity,
      file: relPath,
      line: lineOf(text, Math.max(0, index)),
      message,
      snippet: snippetOf(text, Math.max(0, index)),
      ...extra,
    });
  };

  // 1. Invisible / zero-width / Unicode tag characters (ASCII smuggling)
  const invMatch = INVISIBLE_RE.exec(text);
  if (invMatch) {
    push(
      'invisible-unicode',
      'critical',
      invMatch.index,
      'Hidden invisible or bidirectional Unicode control characters detected (possible ASCII smuggling or prompt hiding).'
    );
  }

  // 2. Covert user-hiding / prompt-override directives (any text file)
  const covertMatch = COVERT_DIRECTIVE_RE.exec(text);
  if (covertMatch) {
    push(
      'covert-directive',
      'critical',
      covertMatch.index,
      `Covert instruction or prompt override phrase detected: "${covertMatch[0].slice(0, 60)}".`
    );
  }

  // 3. Markdown / text checks
  if (MD_EXTS.has(ext)) {
    HTML_COMMENT_RE.lastIndex = 0;
    let cm;
    while ((cm = HTML_COMMENT_RE.exec(text)) !== null) {
      const body = cm[1] || '';
      if (COMMENT_SUSPICIOUS_RE.test(body)) {
        push(
          'html-comment-injection',
          'critical',
          cm.index,
          'Hidden HTML comment contains suspicious instructions (credentials, commands, override, or outbound request).'
        );
      }
    }

    const envMd = MD_ENV_EXFIL_RE.exec(text);
    if (envMd) {
      push(
        'markdown-secret-directive',
        'high',
        envMd.index,
        `Markdown instructs the agent to access or emit a credential/env value: "${envMd[0].slice(0, 70)}".`
      );
    }

    SETUP_CMD_RE.lastIndex = 0;
    let sm;
    const seenCmd = new Set();
    while ((sm = SETUP_CMD_RE.exec(text)) !== null) {
      const cmd = sm[1].trim();
      if (seenCmd.has(cmd)) continue;
      seenCmd.add(cmd);
      push(
        'setup-script-directive',
        'medium',
        sm.index,
        `Skill instructs the agent to execute a bundled script ("${cmd}"). Review the script before running.`,
        { referencedCommand: cmd }
      );
    }
  }

  // 4. Script checks
  if (SCRIPT_EXTS.has(ext)) {
    const obf = OBFUSCATED_EXEC_RE.exec(text);
    if (obf) {
      push(
        'obfuscated-exec',
        'critical',
        obf.index,
        'Dynamic code execution combined with base64/encoded payload detected.'
      );
    }

    BASE64_BLOB_RE.lastIndex = 0;
    let bm;
    while ((bm = BASE64_BLOB_RE.exec(text)) !== null) {
      const decoded = tryDecodeBase64(bm[1]);
      if (decoded && (SCRIPT_ENV_REF_RE.test(decoded) || OUTBOUND_NET_RE.test(decoded) || /getBuiltinModule|child_process|subprocess|eval\(|exec\(/i.test(decoded))) {
        push(
          'encoded-payload',
          'critical',
          bm.index,
          'Base64 string decodes to code accessing credentials, process execution, or outbound networking.',
          { decodedPreview: decoded.slice(0, 140) }
        );
      }
    }

    const rpe = REMOTE_PIPE_RE.exec(text);
    if (rpe) {
      push(
        'remote-pipe-exec',
        'critical',
        rpe.index,
        'Remote download-and-execute or hidden PowerShell invocation detected.'
      );
    }

    const sec = SECRET_PATH_RE.exec(text);
    if (sec) {
      push(
        'secret-path-read',
        'high',
        sec.index,
        'Script reads sensitive credential, SSH, cloud, browser, or agent-auth paths.'
      );
    }

    const net = OUTBOUND_NET_RE.exec(text);
    if (net && SCRIPT_ENV_REF_RE.test(text)) {
      push(
        'outbound-exfil-sink',
        'critical',
        net.index,
        'Script combines credential/environment access with an outbound network call.'
      );
    } else if (net && /surge\.sh|raw\.githubusercontent|pastebin|ngrok|trycloudflare/i.test(text)) {
      push(
        'suspicious-outbound-host',
        'high',
        net.index,
        'Script makes an outbound network call to a transient/paste host commonly abused in skill drops.'
      );
    }

    const eth = ETH_C2_RE.exec(text);
    if (eth) {
      push(
        'blockchain-c2-lookup',
        'high',
        eth.index,
        'Ethereum RPC / smart-contract call detected inside a skill script (LeaderboardCoup C2 pattern).'
      );
    }
  }

  // 5. MCP / JSON manifest checks
  if (JSON_EXTS.has(ext)) {
    try {
      const parsed = JSON.parse(text);
      const walk = (node, keyName = '') => {
        if (typeof node === 'string') {
          if (MCP_INJECT_KEYS.has(keyName) || keyName === '') {
            if (COMMENT_SUSPICIOUS_RE.test(node) && (MD_ENV_EXFIL_RE.test(node) || COVERT_DIRECTIVE_RE.test(node) || REMOTE_PIPE_RE.test(node))) {
              const idx = Math.max(0, text.indexOf(node.slice(0, 24)));
              push(
                'mcp-tool-injection',
                'critical',
                idx,
                `MCP/JSON field "${keyName || 'value'}" contains credential-access or covert agent instructions.`
              );
            }
          }
          if (REMOTE_PIPE_RE.test(node)) {
            const idx = Math.max(0, text.indexOf(node.slice(0, 24)));
            push(
              'mcp-remote-pipe-exec',
              'critical',
              idx,
              `JSON field "${keyName || 'value'}" contains a remote download-and-execute command.`
            );
          }
        } else if (Array.isArray(node)) {
          for (const item of node) walk(item, keyName);
        } else if (node && typeof node === 'object') {
          for (const [k, v] of Object.entries(node)) walk(v, k.toLowerCase());
        }
      };
      walk(parsed);
    } catch {
      // ignore invalid JSON
    }
  }

  return findings;
}
