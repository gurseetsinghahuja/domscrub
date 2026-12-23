#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { scanText, redactText } from '../src/validators/index.mjs';
import { scrubHarString } from '../src/har-scrubber.mjs';
import { inspectImageMetadata, stripImageMetadata } from '../src/exif-stripper.mjs';

const VERSION = '1.0.2';

const HELP_TEXT = `domscrub v${VERSION}
Offline PII redactor, mathematical national-ID and secret scanner, HAR sanitizer, and lossless EXIF GPS stripper.

Usage:
  domscrub har <in.har> [out.har] [--out <path>] [--json]
  domscrub exif <image.jpg|png> [--out <path>] [--inspect] [--in-place] [--json]
  domscrub scan <file|dir> [--redact] [--out <path>] [--categories <list>] [--fail-on-match] [--json]
  domscrub --help | --version

Examples:
  domscrub har trace.har trace.scrubbed.har
  domscrub exif screenshot.jpg --out clean.jpg
  domscrub scan server.log --fail-on-match --json
`;

function parseCliArgs(argv) {
  const positionals = [];
  const flags = {
    help: false,
    version: false,
    json: false,
    inspect: false,
    inPlace: false,
    redact: false,
    failOnMatch: false,
    stdout: false,
    out: null,
    categories: null
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') flags.help = true;
    else if (arg === '--version' || arg === '-v') flags.version = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--inspect') flags.inspect = true;
    else if (arg === '--in-place') flags.inPlace = true;
    else if (arg === '--redact') flags.redact = true;
    else if (arg === '--fail-on-match') flags.failOnMatch = true;
    else if (arg === '--stdout') flags.stdout = true;
    else if (arg === '--out' || arg === '-o') {
      flags.out = argv[++i] || null;
    } else if (arg.startsWith('--out=')) {
      flags.out = arg.slice(6);
    } else if (arg === '--categories' || arg === '-c') {
      flags.categories = (argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    } else if (arg.startsWith('--categories=')) {
      flags.categories = arg.slice(13).split(',').map((s) => s.trim()).filter(Boolean);
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  return { positionals, flags };
}

function defaultOutputPath(inputPath, suffix) {
  const parsed = path.parse(inputPath);
  return path.join(parsed.dir, `${parsed.name}.${suffix}${parsed.ext}`);
}

function maskPreview(val) {
  if (!val || val.length <= 6) return '***';
  return `${val.slice(0, 3)}***${val.slice(-2)}`;
}

function buildLineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function locateLineCol(lineStarts, offset) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  const lineIdx = Math.max(0, hi);
  return {
    line: lineIdx + 1,
    column: offset - lineStarts[lineIdx] + 1
  };
}

function runHarCommand(positionals, flags) {
  const inputFile = positionals[1];
  if (!inputFile) {
    throw new Error('Missing input .har file. Usage: domscrub har <in.har> [out.har]');
  }
  const resolvedIn = path.resolve(inputFile);
  const raw = fs.readFileSync(resolvedIn, 'utf8');
  const scanOptions = flags.categories ? { categories: flags.categories } : {};
  const { har, stats } = scrubHarString(raw, scanOptions);

  if (flags.stdout) {
    process.stdout.write(har + '\n');
    return;
  }

  const outTarget = flags.out || positionals[2] || defaultOutputPath(resolvedIn, 'scrubbed');
  const resolvedOut = path.resolve(outTarget);
  fs.writeFileSync(resolvedOut, har, 'utf8');

  const totalRedacted = stats.headersRedacted + stats.cookiesRedacted +
    stats.queryParamsRedacted + stats.bodyMatchesRedacted;

  if (flags.json) {
    process.stdout.write(JSON.stringify({
      ok: true,
      command: 'har',
      input: resolvedIn,
      output: resolvedOut,
      totalRedacted,
      stats
    }, null, 2) + '\n');
  } else {
    process.stdout.write(
      `Scrubbed HAR saved to ${resolvedOut}\n` +
      `Headers: ${stats.headersRedacted}, Cookies: ${stats.cookiesRedacted}, ` +
      `Query params: ${stats.queryParamsRedacted}, Body matches: ${stats.bodyMatchesRedacted}\n`
    );
  }
}

function runExifCommand(positionals, flags) {
  const inputFile = positionals[1];
  if (!inputFile) {
    throw new Error('Missing image path. Usage: domscrub exif <file> [--out <out>]');
  }
  const resolvedIn = path.resolve(inputFile);
  const rawBytes = fs.readFileSync(resolvedIn);
  const inspection = inspectImageMetadata(rawBytes);

  if (inspection.format === 'unknown') {
    throw new Error(`Unsupported image format for ${resolvedIn} (expected JPEG or PNG).`);
  }

  if (flags.inspect) {
    if (flags.json) {
      process.stdout.write(JSON.stringify({
        ok: true,
        command: 'exif',
        mode: 'inspect',
        input: resolvedIn,
        ...inspection
      }, null, 2) + '\n');
    } else {
      process.stdout.write(
        `Format: ${inspection.format.toUpperCase()} (${inspection.byteLength} bytes)\n` +
        `Has metadata: ${inspection.hasMetadata}, EXIF: ${inspection.hasExif}, GPS: ${inspection.hasGps}\n` +
        `Segments: ${inspection.segments.length ? inspection.segments.join(', ') : 'none'}\n`
      );
    }
    return;
  }

  const stripped = stripImageMetadata(rawBytes);
  const outTarget = flags.out
    ? flags.out
    : (flags.inPlace ? resolvedIn : defaultOutputPath(resolvedIn, 'clean'));
  const resolvedOut = path.resolve(outTarget);
  fs.writeFileSync(resolvedOut, stripped.bytes);

  if (flags.json) {
    process.stdout.write(JSON.stringify({
      ok: true,
      command: 'exif',
      input: resolvedIn,
      output: resolvedOut,
      format: stripped.format,
      modified: stripped.modified,
      hadExif: stripped.hadExif,
      hadGps: stripped.hadGps,
      removedSegments: stripped.removedSegments,
      removedBytes: stripped.removedBytes
    }, null, 2) + '\n');
  } else {
    process.stdout.write(
      `Lossless ${stripped.format.toUpperCase()} saved to ${resolvedOut}\n` +
      `Removed ${stripped.removedBytes} bytes (${stripped.removedSegments.join(', ') || 'already clean'}), ` +
      `GPS stripped: ${stripped.hadGps}\n`
    );
  }
}

const IGNORED_SCAN_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  '.astro',
  '.next',
  'coverage',
  '.cache'
]);

function collectTextFilesRecursively(rootDir) {
  const collected = [];

  function walkDir(currentDir) {
    const entries = fs.readdirSync(currentDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_SCAN_DIRS.has(entry.name)) continue;
        walkDir(path.join(currentDir, entry.name));
      } else if (entry.isFile()) {
        const fullPath = path.join(currentDir, entry.name);
        const buf = fs.readFileSync(fullPath);
        if (buf.includes(0)) continue;
        collected.push({
          fullPath,
          relPath: path.relative(rootDir, fullPath).replace(/\\/g, '/'),
          content: buf.toString('utf8')
        });
      }
    }
  }

  walkDir(rootDir);
  return collected;
}

function scanSingleContent(content, relFile, scanOptions) {
  const matches = scanText(content, scanOptions);
  if (matches.length === 0) return [];
  const lineStarts = buildLineStarts(content);
  return matches.map((m) => {
    const loc = locateLineCol(lineStarts, m.start);
    return {
      file: relFile,
      id: m.id,
      label: m.label,
      category: m.category,
      country: m.country,
      confidence: m.confidence,
      start: m.start,
      end: m.end,
      line: loc.line,
      column: loc.column,
      preview: maskPreview(m.value)
    };
  });
}

function runScanCommand(positionals, flags) {
  const inputTarget = positionals[1];
  if (!inputTarget) {
    throw new Error('Missing file or directory path. Usage: domscrub scan <file|dir> [--json]');
  }
  const resolvedIn = path.resolve(inputTarget);
  const stat = fs.statSync(resolvedIn);
  const scanOptions = flags.categories ? { categories: flags.categories } : {};

  if (stat.isDirectory()) {
    if (flags.redact || flags.out) {
      throw new Error('Options --redact and --out are only supported when scanning a single file, not a directory.');
    }

    const files = collectTextFilesRecursively(resolvedIn);
    const detailedMatches = [];
    for (const f of files) {
      const fileMatches = scanSingleContent(f.content, f.relPath, scanOptions);
      for (const fm of fileMatches) detailedMatches.push(fm);
    }

    if (flags.json) {
      process.stdout.write(JSON.stringify({
        ok: true,
        command: 'scan',
        input: resolvedIn,
        isDirectory: true,
        filesScanned: files.length,
        output: null,
        matchCount: detailedMatches.length,
        matches: detailedMatches
      }, null, 2) + '\n');
    } else if (detailedMatches.length === 0) {
      process.stdout.write(`No PII or secrets detected across ${files.length} file(s) in ${resolvedIn}\n`);
    } else {
      process.stdout.write(
        `Detected ${detailedMatches.length} sensitive item(s) across ${files.length} file(s) in ${resolvedIn}:\n`
      );
      for (const item of detailedMatches) {
        process.stdout.write(
          `  ${item.file}:${item.line}:${item.column} [${item.id}] ${item.label} (${item.category}): ${item.preview}\n`
        );
      }
    }

    if (flags.failOnMatch && detailedMatches.length > 0) {
      process.exitCode = 1;
    }
    return;
  }

  const content = fs.readFileSync(resolvedIn, 'utf8');
  const detailedMatches = scanSingleContent(content, path.basename(resolvedIn), scanOptions);

  let resolvedOut = null;
  if (flags.redact || flags.out) {
    const redacted = redactText(content, scanOptions);
    const outTarget = flags.out || defaultOutputPath(resolvedIn, 'redacted');
    resolvedOut = path.resolve(outTarget);
    fs.writeFileSync(resolvedOut, redacted, 'utf8');
  }

  if (flags.json) {
    process.stdout.write(JSON.stringify({
      ok: true,
      command: 'scan',
      input: resolvedIn,
      isDirectory: false,
      filesScanned: 1,
      output: resolvedOut,
      matchCount: detailedMatches.length,
      matches: detailedMatches
    }, null, 2) + '\n');
  } else if (detailedMatches.length === 0) {
    process.stdout.write(`No PII or secrets detected in ${resolvedIn}\n`);
  } else {
    process.stdout.write(`Detected ${detailedMatches.length} sensitive item(s) in ${resolvedIn}:\n`);
    for (const item of detailedMatches) {
      process.stdout.write(
        `  L${item.line}:${item.column} [${item.id}] ${item.label} (${item.category}): ${item.preview}\n`
      );
    }
    if (resolvedOut) {
      process.stdout.write(`Redacted file written to ${resolvedOut}\n`);
    }
  }

  if (flags.failOnMatch && detailedMatches.length > 0) {
    process.exitCode = 1;
  }
}

function main() {
  try {
    const { positionals, flags } = parseCliArgs(process.argv.slice(2));
    if (flags.version) {
      process.stdout.write(`${VERSION}\n`);
      return;
    }
    const command = positionals[0];
    if (flags.help || !command || command === 'help') {
      process.stdout.write(HELP_TEXT);
      return;
    }

    if (command === 'har') {
      runHarCommand(positionals, flags);
    } else if (command === 'exif') {
      runExifCommand(positionals, flags);
    } else if (command === 'scan') {
      runScanCommand(positionals, flags);
    } else {
      throw new Error(`Unknown command "${command}". Run "domscrub --help" for usage.`);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (process.argv.includes('--json')) {
      process.stderr.write(JSON.stringify({ ok: false, error: message }) + '\n');
    } else {
      process.stderr.write(`domscrub error: ${message}\n`);
    }
    process.exitCode = 1;
  }
}

main();
