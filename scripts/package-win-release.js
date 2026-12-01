#!/usr/bin/env node
'use strict';

/**
 * Package a self-contained Windows Release zip (`antigravity-hakimi-win-<tag>.zip`)
 * and `SHA256SUMS.txt` without bundling any proprietary Antigravity binaries.
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');

const INCLUDE_FILES = [
  'build-hakimi.ps1',
  'install-hakimi.bat',
  'package.json',
  'README.md',
  'docs/WINDOWS_GUIDE.md',
  'scripts/build-renderer.js',
  'scripts/build-hakimi-win.js',
  'scripts/pack-hakimi-asar.js',
  'scripts/region-unlock.js',
  'scripts/cli-unlock.js',
  'scripts/doctor.js',
  'scripts/account-switch.js',
];

const INCLUDE_DIRS = [
  'payload/dist',
  'src/renderer',
];

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) copyDir(s, d);
    else if (entry.isFile()) fs.copyFileSync(s, d);
  }
}

function sha256File(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function getGitValue(args, fallback = '') {
  try {
    return execFileSync('git', ['-C', ROOT, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5000,
    }).trim();
  } catch {
    return fallback;
  }
}

function parseArgs(argv) {
  const opts = { tag: '', outDir: path.join(ROOT, 'dist-release') };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--tag' && argv[i + 1]) opts.tag = argv[++i];
    else if (argv[i] === '--out-dir' && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
  }
  if (!opts.tag) {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    opts.tag = `v${pkg.version || '1.0.0'}-win.1`;
  }
  return opts;
}

function packageWinRelease(opts) {
  // 1. Ensure renderer bundle is fresh
  execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'build-renderer.js')], {
    cwd: ROOT,
    stdio: 'inherit',
  });

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const commit = getGitValue(['rev-parse', 'HEAD'], '');
  const remoteUrl = getGitValue(['remote', 'get-url', 'origin'], '');
  const branch = getGitValue(['branch', '--show-current'], 'main') || 'main';
  const m = remoteUrl.match(/github\.com[:/]([^/]+)\/([^/.]+?)(?:\.git)?$/i);
  const githubOwner = m ? m[1] : 'zhangga';
  const githubRepo = m ? m[2] : 'antigravity-hakimi';

  const bundleName = `antigravity-hakimi-win-${opts.tag}`;
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-release-pkg-'));
  const stageRoot = path.join(workDir, bundleName);
  fs.mkdirSync(stageRoot, { recursive: true });
  fs.mkdirSync(opts.outDir, { recursive: true });

  try {
    for (const rel of INCLUDE_FILES) {
      const src = path.join(ROOT, rel);
      if (!fs.existsSync(src)) throw new Error(`Missing release file: ${rel}`);
      const dst = path.join(stageRoot, rel);
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(src, dst);
    }
    for (const relDir of INCLUDE_DIRS) {
      const srcDir = path.join(ROOT, relDir);
      if (!fs.existsSync(srcDir)) throw new Error(`Missing release dir: ${relDir}`);
      copyDir(srcDir, path.join(stageRoot, relDir));
    }

    const releaseMeta = {
      releaseTag: opts.tag,
      hakimiVersion: pkg.version || '1.0.0',
      hakimiCommit: commit || null,
      githubOwner,
      githubRepo,
      githubBranch: branch,
      packagedAt: new Date().toISOString(),
    };
    fs.writeFileSync(
      path.join(stageRoot, 'release-meta.json'),
      JSON.stringify(releaseMeta, null, 2) + '\n',
      'utf8'
    );

    const zipName = `${bundleName}.zip`;
    const zipPath = path.join(opts.outDir, zipName);
    if (fs.existsSync(zipPath)) fs.unlinkSync(zipPath);

    if (process.platform === 'win32') {
      const esc = (s) => String(s).replace(/'/g, "''");
      execFileSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-Command',
          `Compress-Archive -Path '${esc(stageRoot)}' -DestinationPath '${esc(zipPath)}' -CompressionLevel Optimal`,
        ],
        { stdio: 'pipe', windowsHide: true }
      );
    } else {
      execFileSync('zip', ['-r', '-q', zipPath, bundleName], { cwd: workDir, stdio: 'pipe' });
    }

    const zipSha = sha256File(zipPath);
    const sumsPath = path.join(opts.outDir, 'SHA256SUMS.txt');
    fs.writeFileSync(sumsPath, `${zipSha}  ${zipName}\n`, 'utf8');

    const stat = fs.statSync(zipPath);
    return {
      ok: true,
      tag: opts.tag,
      zipPath,
      zipName,
      zipSize: stat.size,
      zipSha256: zipSha,
      sumsPath,
      releaseMeta,
    };
  } finally {
    try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {}
  }
}

if (require.main === module) {
  const opts = parseArgs(process.argv.slice(2));
  const res = packageWinRelease(opts);
  console.log(JSON.stringify(res, null, 2));
}

module.exports = { packageWinRelease };
