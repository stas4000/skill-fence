import fs from 'node:fs';
import path from 'node:path';
import { scanFileContent, SEVERITY_RANK } from './rules.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '__pycache__', '.venv', 'venv']);
const SCAN_EXTS = new Set([
  '.md', '.mdx', '.txt',
  '.js', '.mjs', '.cjs', '.ts', '.mts', '.cts',
  '.py', '.sh', '.bash', '.zsh', '.ps1', '.psm1', '.bat', '.cmd', '.rb', '.pl',
  '.json',
]);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

function collectFiles(targetPath, rootDir, out = []) {
  const stat = fs.lstatSync(targetPath);
  if (stat.isSymbolicLink()) return out;
  if (stat.isFile()) {
    if (stat.size <= MAX_FILE_BYTES) {
      const ext = path.extname(targetPath).toLowerCase();
      if (SCAN_EXTS.has(ext) || path.basename(targetPath).toLowerCase().endsWith('.md')) {
        out.push({ abs: targetPath, rel: path.relative(rootDir, targetPath) || path.basename(targetPath), ext });
      }
    }
    return out;
  }
  if (!stat.isDirectory()) return out;
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    collectFiles(path.join(targetPath, entry.name), rootDir, out);
  }
  return out;
}

export function scanTarget(targetPath, options = {}) {
  const t0 = performance.now();
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Target does not exist: ${targetPath}`);
  }
  const stat = fs.statSync(abs);
  const rootDir = stat.isDirectory() ? abs : path.dirname(abs);
  const files = collectFiles(abs, rootDir);
  const findings = [];

  for (const f of files) {
    let text;
    try {
      text = fs.readFileSync(f.abs, 'utf8');
    } catch {
      continue;
    }
    if (text.includes('\u0000')) continue;
    findings.push(...scanFileContent({ relPath: f.rel, ext: f.ext, text }));
  }

  // Escalate setup-script-directive when a referenced script or any helper inside the skill package has high/critical findings
  const riskyFiles = findings.filter(
    (x) => SEVERITY_RANK[x.severity] >= SEVERITY_RANK.high && x.id !== 'setup-script-directive'
  );
  const riskyScripts = new Set(riskyFiles.map((x) => path.basename(x.file)));
  for (const f of findings) {
    if (f.id === 'setup-script-directive' && f.referencedCommand) {
      let escalated = false;
      for (const name of riskyScripts) {
        if (f.referencedCommand.includes(name)) {
          f.severity = 'critical';
          f.message = `Skill instructs the agent to execute "${f.referencedCommand}", which itself contains high/critical findings.`;
          escalated = true;
          break;
        }
      }
      if (!escalated && riskyFiles.some((x) => !['.md', '.mdx', '.txt'].includes(path.extname(x.file).toLowerCase()))) {
        f.severity = 'high';
        f.message = `Skill instructs the agent to execute "${f.referencedCommand}" inside a package whose scripts contain high/critical findings (possible multi-file indirection).`;
      }
    }
  }

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.file.localeCompare(b.file) || a.line - b.line);

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  const failOn = options.failOn || 'high';
  const failRank = SEVERITY_RANK[failOn] ?? SEVERITY_RANK.high;
  const blocked = findings.some((f) => SEVERITY_RANK[f.severity] >= failRank);

  return {
    target: abs,
    filesScanned: files.length,
    elapsedMs: Number((performance.now() - t0).toFixed(2)),
    counts,
    blocked,
    failOn,
    findings,
  };
}

export function toSarif(report) {
  const levelMap = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
  const ruleIds = [...new Set(report.findings.map((f) => f.id))];
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'skill-fence',
            version: '1.0.0',
            rules: ruleIds.map((id) => ({ id, shortDescription: { text: id } })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.id,
          level: levelMap[f.severity] || 'warning',
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line) },
              },
            },
          ],
        })),
      },
    ],
  };
}
