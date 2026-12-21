#!/usr/bin/env node
import { scanTarget, toSarif } from '../src/scanner.js';
import { SEVERITY_RANK } from '../src/rules.js';

function parseArgs(argv) {
  const out = { targets: [], json: false, sarif: false, failOn: 'high', help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') out.json = true;
    else if (a === '--sarif') out.sarif = true;
    else if (a === '--strict') out.failOn = 'medium';
    else if (a === '--fail-on' && argv[i + 1]) out.failOn = argv[++i].toLowerCase();
    else if (a === '-h' || a === '--help') out.help = true;
    else if (a.startsWith('-')) throw new Error(`Unknown option: ${a}`);
    else out.targets.push(a);
  }
  return out;
}

function usage() {
  console.log(`skill-fence — pre-install security scanner for AI coding agent skills

Usage:
  skill-fence <path> [more paths...] [options]

Options:
  --json             Emit JSON report
  --sarif            Emit SARIF 2.1.0 report for GitHub Actions
  --fail-on <level>  Exit 1 at or above: critical | high | medium | low (default: high)
  --strict           Alias for --fail-on medium
  -h, --help         Show help
`);
}

function color(text, code) {
  return process.stdout.isTTY ? `\x1b[${code}m${text}\x1b[0m` : text;
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`skill-fence: ${err.message}`);
    process.exit(2);
  }
  if (args.help) {
    usage();
    process.exit(0);
  }
  if (!args.targets.length) {
    usage();
    process.exit(2);
  }
  if (!(args.failOn in SEVERITY_RANK)) {
    console.error(`skill-fence: invalid --fail-on level "${args.failOn}"`);
    process.exit(2);
  }

  let anyBlocked = false;
  const reports = [];
  for (const t of args.targets) {
    try {
      const rep = scanTarget(t, { failOn: args.failOn });
      reports.push(rep);
      if (rep.blocked) anyBlocked = true;
    } catch (err) {
      console.error(`skill-fence: ${err.message}`);
      process.exit(2);
    }
  }

  if (args.json) {
    console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
  } else if (args.sarif) {
    const merged = reports.length === 1 ? reports[0] : { findings: reports.flatMap((r) => r.findings) };
    console.log(JSON.stringify(toSarif(merged), null, 2));
  } else {
    for (const r of reports) {
      const verdict = r.blocked ? color('BLOCK', '31;1') : color('PASS', '32;1');
      console.log(`${verdict}  ${r.target}  (${r.filesScanned} files, ${r.elapsedMs}ms)`);
      if (!r.findings.length) {
        console.log('  no findings');
      } else {
        for (const f of r.findings) {
          const sevColor = f.severity === 'critical' ? '31;1' : f.severity === 'high' ? '33;1' : '36';
          console.log(`  ${color(f.severity.toUpperCase().padEnd(8), sevColor)} ${f.id.padEnd(26)} ${f.file}:${f.line}`);
          console.log(`           ${f.message}`);
          if (f.decodedPreview) {
            console.log(`           decoded: ${f.decodedPreview}`);
          }
        }
      }
      console.log(
        `  summary: critical=${r.counts.critical} high=${r.counts.high} medium=${r.counts.medium} low=${r.counts.low} (fail-on=${r.failOn})\n`
      );
    }
  }

  process.exit(anyBlocked ? 1 : 0);
}

main();
