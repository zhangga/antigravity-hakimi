'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');

const ROOT = path.resolve(__dirname, '..');
const asarEngine = require(path.join(ROOT, 'payload', 'dist', 'asar-engine'));
const modulesConfig = require(path.join(ROOT, 'payload', 'dist', 'modules-config'));
const upgradeHelper = require(path.join(ROOT, 'payload', 'dist', 'hakimi-upgrade-helper'));
const coldHelper = require(path.join(ROOT, 'payload', 'dist', 'meter-account-cold-helper'));
const enhance = require(path.join(ROOT, 'payload', 'dist', 'meter-enhance'));
const switcher = require(path.join(ROOT, 'payload', 'dist', 'meter-account-switcher'));
const shellRunner = require(path.join(ROOT, 'payload', 'dist', 'meter-shell-runner'));
const builder = require(path.join(ROOT, 'payload', 'dist', 'hakimi-builder'));
const updaterMod = require(path.join(ROOT, 'payload', 'dist', 'hakimi-updater'));
const { buildRenderer } = require(path.join(ROOT, 'scripts', 'build-renderer'));
const buildWin = require(path.join(ROOT, 'scripts', 'build-hakimi-win'));
const doctor = require(path.join(ROOT, 'scripts', 'doctor'));
const binaryUtils = require(path.join(ROOT, 'payload', 'dist', 'binary-utils'));
const regionUnlock = require(path.join(ROOT, 'payload', 'dist', 'meter-region-unlock'));
const cliUnlock = require(path.join(ROOT, 'payload', 'dist', 'meter-cli-unlock'));

function withTempDir(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return fn(dir);
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  }
}

async function withTempDirAsync(prefix, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  }
}

function createSyntheticExeBuffer({ runAsNode = 1, integrity = 0, onlyAsar = 0 } = {}) {
  const prefix = Buffer.from('MZ\x90\x00SYNTHETIC_PE_PREFIX');
  const sentinel = buildWin.FUSE_SENTINEL;
  const header = Buffer.from([1, 8]); // version 1, 8 fuses
  const flags = Buffer.from([
    runAsNode ? 0x31 : 0x30,
    0x30,
    0x31,
    0x31,
    integrity ? 0x31 : 0x30,
    onlyAsar ? 0x31 : 0x30,
    0x30,
    0x31,
  ]);
  return Buffer.concat([prefix, sentinel, header, flags, Buffer.from('TRAILER')]);
}

function initSyntheticPe32Plus(buf, options = {}) {
  const textOff = options.textOff ?? 0x600;
  const textRawSize = options.textRawSize ?? 0x1000;
  const textRva = options.textRva ?? 0x1000;
  const rdataOff = options.rdataOff ?? 0x1600;
  const rdataRawSize = options.rdataRawSize ?? 0x1000;
  const rdataRva = options.rdataRva ?? 0x2000;
  buf.fill(0);
  buf.write('MZ', 0, 'ascii');
  buf.writeUInt32LE(0x80, 0x3c);
  buf.writeUInt32LE(0x00004550, 0x80);
  buf.writeUInt16LE(0x8664, 0x84); // IMAGE_FILE_MACHINE_AMD64
  buf.writeUInt16LE(2, 0x86);
  buf.writeUInt16LE(0xf0, 0x94);
  buf.writeUInt16LE(0x0022, 0x96);
  const opt = 0x98;
  buf.writeUInt16LE(0x20b, opt); // PE32+
  buf.writeBigUInt64LE(0x140000000n, opt + 24); // ImageBase
  buf.writeUInt32LE(0x1000, opt + 32);
  buf.writeUInt32LE(0x200, opt + 36);
  const sect = opt + 0xf0;
  buf.write('.text\0\0\0', sect, 'ascii');
  buf.writeUInt32LE(textRawSize, sect + 8);
  buf.writeUInt32LE(textRva, sect + 12);
  buf.writeUInt32LE(textRawSize, sect + 16);
  buf.writeUInt32LE(textOff, sect + 20);
  buf.writeUInt32LE(0x60000020, sect + 36);
  const sect2 = sect + 40;
  buf.write('.rdata\0\0', sect2, 'ascii');
  buf.writeUInt32LE(rdataRawSize, sect2 + 8);
  buf.writeUInt32LE(rdataRva, sect2 + 12);
  buf.writeUInt32LE(rdataRawSize, sect2 + 16);
  buf.writeUInt32LE(rdataOff, sect2 + 20);
  buf.writeUInt32LE(0x40000040, sect2 + 36);
}

function writeSyntheticPeGopclntab(buf, pclnBase, functions, options = {}) {
  const minLC = options.minLC ?? 0x01;
  const textStart = options.textStart ?? 0n;
  const sentinelEndOff = options.sentinelEndOff ?? 0x900;
  const fnOff = 0x100;
  const pclnOff = 0x400;

  Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]).copy(buf, pclnBase);
  buf.writeBigUInt64LE(BigInt(functions.length), pclnBase + 8);
  buf.writeBigUInt64LE(BigInt(textStart), pclnBase + 24);
  buf.writeBigUInt64LE(BigInt(fnOff), pclnBase + 32);
  buf.writeBigUInt64LE(BigInt(pclnOff), pclnBase + 64);

  const fnstart = pclnBase + fnOff;
  const pcln = pclnBase + pclnOff;
  const recBaseRelToPcln = (functions.length + 1) * 8 + 16;
  let nameCursor = 0;
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    const nameBytes = Buffer.from(`${fn.name}\0`, 'ascii');
    nameBytes.copy(buf, fnstart + nameCursor);
    const funcoff = recBaseRelToPcln + i * 8;
    buf.writeUInt32LE(fn.entryoff, pcln + i * 8);
    buf.writeUInt32LE(funcoff, pcln + i * 8 + 4);
    buf.writeUInt32LE(fn.entryoff, pcln + funcoff);
    buf.writeInt32LE(nameCursor, pcln + funcoff + 4);
    nameCursor += nameBytes.length;
  }
  buf.writeUInt32LE(sentinelEndOff, pcln + functions.length * 8);
}

function writeJcc8(buf, off, opcode, target) {
  buf[off] = opcode;
  buf[off + 1] = (target - (off + 2)) & 0xff;
}

function writeJcc32(buf, off, opcode, target) {
  buf.writeUInt8(0x0f, off);
  buf.writeUInt8(opcode, off + 1);
  buf.writeInt32LE(target - (off + 6), off + 2);
}

/**
 * Build a hermetic Windows PE32+ x86-64 Go binary fixture that mirrors the real
 * official `language_server.exe` layout: PE headers + .text/.rdata + Go .gopclntab
 * + an allowedTiers (BREAK_ONLY) and an ineligibleTiers (HAS_MATCH_BODY) loop.
 */
function buildSyntheticPeRegionFixture() {
  const buf = Buffer.alloc(0x4000, 0);
  initSyntheticPe32Plus(buf);
  writeSyntheticPeGopclntab(
    buf,
    0x1800,
    [
      { entryoff: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
      {
        entryoff: 0x100,
        name: 'google3/third_party/jetski/language_server/auth_client/authclient.ValidateAndOnboardAccount',
      },
      { entryoff: 0x500, name: 'google3/third_party/jetski/language_server/auth_client.afterFn' },
    ],
    { sentinelEndOff: 0x900 }
  );

  const textOff = 0x600;
  const fnStart = textOff + 0x100;
  buf.fill(0x90, fnStart, fnStart + 0x400);

  // ---- allowedTiers loop (BREAK_ONLY) ----
  const loopTopA = fnStart + 0x30;
  const pA = fnStart + 0x40;
  const breakA = loopTopA + 0x32;
  writeJcc8(buf, loopTopA, 0x7e, breakA); // jle breakA
  Buffer.from([0x49, 0x83, 0xfa, 0x09]).copy(buf, pA); // cmp r10, 9
  writeJcc8(buf, pA + 4, 0x75, loopTopA + 0x60); // jne (anywhere)
  Buffer.from([0x49, 0xba, 0x66, 0x72, 0x65, 0x65, 0x2d, 0x74, 0x69, 0x65]).copy(buf, pA + 6); // movabs r10, "free-tie"
  const tailA = pA + 0x17;
  Buffer.from([0x41, 0x80, 0x7a, 0x08, 0x72]).copy(buf, pA + 0x10); // cmp byte [r10+8], 'r'
  writeJcc8(buf, pA + 0x15, 0x75, loopTopA); // jne loopTopA
  buf[tailA] = 0xeb;
  buf[tailA + 1] = (breakA - (tailA + 2)) & 0xff; // jmp breakA

  // ---- ineligibleTiers loop (HAS_MATCH_BODY) ----
  const loopTopB = fnStart + 0xc0;
  const pB = fnStart + 0xe0;
  const farB = fnStart + 0x1c0;
  writeJcc32(buf, loopTopB, 0x8e, farB); // jle farB (past match body)
  Buffer.from([0x49, 0x83, 0xfb, 0x09]).copy(buf, pB); // cmp r11, 9
  writeJcc32(buf, pB + 4, 0x85, loopTopB); // jne loopTopB
  Buffer.from([0x49, 0xbb, 0x66, 0x72, 0x65, 0x65, 0x2d, 0x74, 0x69, 0x65]).copy(buf, pB + 10); // movabs r11, "free-tie"
  Buffer.from([0x41, 0x80, 0x7a, 0x08, 0x72]).copy(buf, pB + 0x1a); // cmp byte [r10+8], 'r'
  writeJcc32(buf, pB + 0x1f, 0x85, loopTopB); // jne loopTopB
  Buffer.from([0x4d, 0x85, 0xe4]).copy(buf, pB + 0x25); // test r12, r12 (no immediate break)

  return { buf, textOff, fnStart, pA, pB, loopTopA, loopTopB, tailA };
}

function createSyntheticWindowsApp(appDir, options = {}) {
  const version = options.version ?? '2.35.1';
  const integrityFuse = options.integrityFuse ?? 0;
  fs.mkdirSync(path.join(appDir, 'resources', 'bin'), { recursive: true });
  fs.writeFileSync(
    path.join(appDir, 'Antigravity.exe'),
    createSyntheticExeBuffer({ runAsNode: 1, integrity: integrityFuse })
  );
  fs.writeFileSync(path.join(appDir, 'Uninstall Antigravity.exe'), Buffer.from('UNINSTALLER'));
  fs.writeFileSync(
    path.join(appDir, 'resources', 'bin', 'language_server.exe'),
    options.languageServer || buildSyntheticPeRegionFixture().buf
  );

  const asarSrc = fs.mkdtempSync(path.join(os.tmpdir(), 'hakimi-win-asar-src-'));
  try {
    fs.mkdirSync(path.join(asarSrc, 'dist', 'remote'), { recursive: true });
    fs.mkdirSync(path.join(asarSrc, 'node_modules', 'chrome-devtools-mcp', 'bin'), { recursive: true });
    fs.writeFileSync(
      path.join(asarSrc, 'package.json'),
      JSON.stringify({ name: 'antigravity', version }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(asarSrc, 'dist', 'utils.js'),
      [
        "'use strict';",
        'const constants_1 = { WINDOW_ORIGIN: "http://127.0.0.1" };',
        'function setupNodeWrapper(env) { return env; }',
        'function createWindow(url, storageManager) {',
        '    const win = { loadURL() {}, focus() {} };',
        '    void win.loadURL(url);',
        '    return win;',
        '}',
        'function showOrCreateWindow(port) {',
        '    const wins = [];',
        '    if (wins.length > 0) {',
        '        wins[0].focus();',
        '    } else {',
        '        createWindow(`${constants_1.WINDOW_ORIGIN}:${port}/`);',
        '    }',
        '}',
        'module.exports = { setupNodeWrapper, createWindow, showOrCreateWindow };',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(asarSrc, 'dist', 'preload.js'),
      "'use strict';\nconst { contextBridge } = require('electron');\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(asarSrc, 'dist', 'updater.js'),
      "'use strict';\nexports.initAutoUpdater = function() {};\n",
      'utf8'
    );
    fs.writeFileSync(
      path.join(asarSrc, 'dist', 'remote', 'bootstrapScript.js'),
      [
        "'use strict';",
        'const SCRIPT_BODY = "echo ok\\n";',
        'function buildBootstrapScript(header) {',
        '    return header + SCRIPT_BODY;',
        '}',
        'module.exports = { buildBootstrapScript };',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(asarSrc, 'dist', 'remote', 'remoteManager.js'),
      [
        "'use strict';",
        'class RemoteManager {',
        '    onConnected(entry, sshSession) {',
        '        return { entry, sshSession };',
        '    }',
        '    disposeHost(entry) {',
        '        return entry;',
        '    }',
        '}',
        'module.exports = { RemoteManager };',
      ].join('\n'),
      'utf8'
    );
    fs.writeFileSync(
      path.join(asarSrc, 'node_modules', 'chrome-devtools-mcp', 'bin', 'cli.js'),
      '#!/usr/bin/env node\nconsole.log("ok");\n',
      'utf8'
    );

    const destAsar = path.join(appDir, 'resources', 'app.asar');
    asarEngine.builtinAsar.createPackageWithOptions(asarSrc, destAsar, {
      unpackDir: '**/chrome-devtools-mcp',
      preserveExecutable: new Set(['node_modules/chrome-devtools-mcp/bin/cli.js']),
    });
  } finally {
    fs.rmSync(asarSrc, { recursive: true, force: true });
  }
}

test('official Antigravity guards block both macOS and Windows official install paths while allowing Hakimi and userData', () => {
  const blocked = [
    '/Applications/Antigravity.app',
    '/Applications/Antigravity.app/Contents/Resources/app.asar',
    '/Applications/Antigravity.app.orig',
    'C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity',
    'C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\resources\\app.asar',
    'C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity.orig',
    'C:\\Program Files\\Antigravity',
    'C:\\Program Files (x86)\\Antigravity\\Antigravity.exe',
  ];
  for (const p of blocked) {
    assert.equal(asarEngine.isOfficialAntigravityPath(p), true, `asarEngine should block ${p}`);
    assert.equal(upgradeHelper.isOfficialAntigravityBundle(p), true, `upgradeHelper should block ${p}`);
    assert.equal(coldHelper.isOfficialAntigravityBundle(p), true, `coldHelper should block ${p}`);
  }

  const allowed = [
    '/Applications/哈基米.app',
    'C:\\Users\\Alice\\AppData\\Local\\Programs\\Hakimi',
    'C:\\Users\\Alice\\AppData\\Local\\Programs\\Hakimi\\resources\\app.asar',
    'C:\\Users\\Alice\\AppData\\Roaming\\Antigravity',
    'C:\\work\\github\\antigravity-hakimi',
  ];
  for (const p of allowed) {
    assert.equal(asarEngine.isOfficialAntigravityPath(p), false, `asarEngine should allow ${p}`);
    assert.equal(upgradeHelper.isOfficialAntigravityBundle(p), false, `upgradeHelper should allow ${p}`);
    assert.equal(coldHelper.isOfficialAntigravityBundle(p), false, `coldHelper should allow ${p}`);
  }
});

test('inspectElectronFuses parses RunAsNode and EnableEmbeddedAsarIntegrityValidation accurately', () => {
  withTempDir('hakimi-fuses-', (dir) => {
    const exe0 = path.join(dir, 'ok.exe');
    fs.writeFileSync(exe0, createSyntheticExeBuffer({ runAsNode: 1, integrity: 0 }));
    const r0 = buildWin.inspectElectronFuses(exe0);
    assert.equal(r0.found, true);
    assert.equal(r0.flags.runAsNode, true);
    assert.equal(r0.flags.enableEmbeddedAsarIntegrityValidation, false);

    const exe1 = path.join(dir, 'locked.exe');
    fs.writeFileSync(exe1, createSyntheticExeBuffer({ runAsNode: 1, integrity: 1 }));
    const r1 = buildWin.inspectElectronFuses(exe1);
    assert.equal(r1.found, true);
    assert.equal(r1.flags.enableEmbeddedAsarIntegrityValidation, true);
  });
});

test('buildHakimiWin --stage-only builds and passes doctor verification without touching official dir', () => {
  withTempDir('hakimi-win-e2e-', (dir) => {
    const fakeOfficial = path.join(dir, 'OfficialSource');
    const fakeDest = path.join(dir, 'HakimiDest');
    createSyntheticWindowsApp(fakeOfficial, { version: '2.35.1', integrityFuse: 0 });

    const res = buildWin.buildHakimiWin({
      from: fakeOfficial,
      dest: fakeDest,
      stageOnly: true,
      keepStage: true,
      quiet: true,
    });

    try {
      assert.equal(res.ok, true);
      assert.equal(res.stageOnly, true);
      assert.equal(res.antigravityVersion, '2.35.1');
      assert.ok(res.stageDir && fs.existsSync(res.stageDir));
      // Windows region unlock applied to the staged copy only
      assert.equal(res.regionUnlock && res.regionUnlock.status, 'patched');
      const stagedLs = path.join(res.stageDir, 'resources', 'bin', 'language_server.exe');
      assert.equal(regionUnlock.analyzeRegionUnlock(stagedLs).status, 'patched');
      const officialLs = path.join(fakeOfficial, 'resources', 'bin', 'language_server.exe');
      assert.equal(regionUnlock.analyzeRegionUnlock(officialLs).status, 'unpatched');
      // Uninstaller excluded, dest untouched
      assert.equal(fs.existsSync(path.join(res.stageDir, 'Uninstall Antigravity.exe')), false);
      assert.equal(fs.existsSync(fakeDest), false);
      assert.equal(fs.existsSync(path.join(res.stageDir, 'resources', 'hakimi-build-meta.json')), true);

      // Version sync check on Windows layout
      const vs = modulesConfig.checkAppVersionSync({
        officialApp: fakeOfficial,
        hakimiApp: res.stageDir,
      });
      assert.equal(vs.officialVersion, '2.35.1');
      assert.equal(vs.hakimiVersion, '2.35.1');
      assert.equal(vs.outdated, false);

      // Doctor verification passes cleanly
      const report = doctor.runDoctor({
        officialApp: fakeOfficial,
        appPath: res.stageDir,
        skipProcess: true,
        skipCodesign: true,
      });
      assert.equal(report.ok, true, `Doctor failed: ${JSON.stringify(report.checks, null, 2)}`);
    } finally {
      if (res.stageDir) fs.rmSync(res.stageDir, { recursive: true, force: true });
    }
  });
});

test('buildHakimiWin fails fast when EnableEmbeddedAsarIntegrityValidation fuse is enabled', () => {
  withTempDir('hakimi-win-fuse-fail-', (dir) => {
    const fakeOfficial = path.join(dir, 'OfficialLocked');
    const fakeDest = path.join(dir, 'HakimiDest');
    createSyntheticWindowsApp(fakeOfficial, { version: '2.99.0', integrityFuse: 1 });

    assert.throws(
      () =>
        buildWin.buildHakimiWin({
          from: fakeOfficial,
          dest: fakeDest,
          stageOnly: true,
          quiet: true,
        }),
      /EnableEmbeddedAsarIntegrityValidation/
    );
  });
});

test('binary-utils parses Windows PE32+ Go pclntab and region-unlock patches x86-64 free-tier branch', () => {
  const { buf, pA, pB } = buildSyntheticPeRegionFixture();

  const pe = binaryUtils.parsePe64(buf);
  assert.equal(pe.format, 'PE32+');
  assert.equal(pe.arch, 'x86-64');
  assert.equal(pe.textOff, 0x600);
  assert.equal(pe.textVA, 0x140001000);
  assert.ok(pe.sections.some((s) => s.name === '.rdata'));

  assert.throws(() => binaryUtils.parsePe64(Buffer.from('MZ_FAKE_LS')), /目标文件过小|PE/);
  assert.throws(() => binaryUtils.parsePe64(Buffer.from('not a pe file at all, just text')), /MZ|PE/);

  const analysis = regionUnlock.analyzeRegionUnlock(buf);
  assert.equal(analysis.ok, true);
  assert.equal(analysis.format, 'PE32+');
  assert.equal(analysis.arch, 'x86-64');
  assert.equal(analysis.status, 'unpatched');
  assert.equal(analysis.allowedTiersCount, 1);
  assert.equal(analysis.branchOffset, pB + 4);
  assert.equal(analysis.currentBytes.toString('hex'), '0f85d6ffffff');
  assert.equal(analysis.patchedBytes.toString('hex'), '90e9d6ffffff');

  withTempDir('hakimi-pe-region-', (dir) => {
    const targetBin = path.join(dir, 'Hakimi', 'resources', 'bin', 'language_server.exe');
    fs.mkdirSync(path.dirname(targetBin), { recursive: true });
    fs.writeFileSync(targetBin, buf);
    const allowedBefore = fs.readFileSync(targetBin).subarray(pA + 4, pA + 6);

    const applied = regionUnlock.applyRegionUnlock(targetBin);
    assert.equal(applied.ok, true);
    assert.equal(applied.status, 'patched');
    assert.equal(applied.alreadyPatched, false);

    const diskBuf = fs.readFileSync(targetBin);
    assert.equal(diskBuf.subarray(pB + 4, pB + 10).toString('hex'), '90e9d6ffffff');
    assert.deepEqual(diskBuf.subarray(pA + 4, pA + 6), allowedBefore, 'allowedTiers loop must stay untouched');
    assert.equal(regionUnlock.analyzeRegionUnlock(targetBin).status, 'patched');

    const idempotent = regionUnlock.applyRegionUnlock(targetBin);
    assert.equal(idempotent.ok, true);
    assert.equal(idempotent.alreadyPatched, true);

    assert.throws(
      () =>
        regionUnlock.applyRegionUnlock(
          'C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\resources\\bin\\language_server.exe'
        ),
      /Refusing to apply region unlock official Antigravity/
    );
  });
});

test('meter-cli-unlock supports Windows PE32+ agy.exe detection, analysis, patch and backup', () => {
  withTempDir('hakimi-win-cli-unlock-', (dir) => {
    const stateDir = path.join(dir, 'state');
    const backupDir = path.join(dir, 'backups');
    const localAppData = path.join(dir, 'AppData', 'Local');
    const cliPath = path.join(localAppData, 'agy', 'bin', 'agy.exe');
    fs.mkdirSync(path.dirname(cliPath), { recursive: true });
    const { buf, pB } = buildSyntheticPeRegionFixture();
    fs.writeFileSync(cliPath, buf);

    // Windows CLI candidate discovery: %LOCALAPPDATA%\agy\bin\agy.exe
    const detected = cliUnlock.detectAgyCliBinary({
      platform: 'win32',
      env: { LOCALAPPDATA: localAppData, PATH: '' },
    });
    assert.ok(
      detected.candidatePaths.some((p) => p.toLowerCase() === path.resolve(cliPath).toLowerCase()),
      'candidate paths should include %LOCALAPPDATA%\\agy\\bin\\agy.exe'
    );
    assert.equal(detected.found, true);
    assert.equal(path.resolve(detected.realPath).toLowerCase(), path.resolve(cliPath).toLowerCase());

    const pre = cliUnlock.analyzeAgyCli(cliPath, { stateDir });
    assert.equal(pre.ok, true);
    assert.equal(pre.found, true);
    assert.equal(pre.format, 'PE32+');
    assert.equal(pre.arch, 'x86-64');
    assert.equal(pre.status, 'unpatched');
    assert.equal(pre.regionUnlock.status, 'unpatched');

    const applied = cliUnlock.applyAgyCliUnlock({
      binaryPath: cliPath,
      stateDir,
      backupDir,
      skipCodesign: true,
    });
    assert.equal(applied.ok, true);
    assert.equal(applied.changed, true);
    assert.equal(applied.signed, false);
    assert.deepEqual(applied.patchedHooks, ['ValidateAndOnboardAccount']);
    assert.ok(applied.backupPath && fs.existsSync(applied.backupPath));
    assert.equal(fs.readFileSync(cliPath).subarray(pB + 4, pB + 10).toString('hex'), '90e9d6ffffff');

    const post = cliUnlock.analyzeAgyCli(cliPath, { stateDir });
    assert.equal(post.status, 'patched');
    assert.equal(post.regionUnlock.status, 'patched');

    const second = cliUnlock.applyAgyCliUnlock({
      binaryPath: cliPath,
      stateDir,
      backupDir,
      skipCodesign: true,
    });
    assert.equal(second.ok, true);
    assert.equal(second.changed, false);
    assert.equal(second.alreadyPatched, true);
  });
});

test('buildHakimiWin aborts on unpatchedable language_server.exe unless --skip-region-unlock', () => {
  withTempDir('hakimi-win-region-fail-', (dir) => {
    const fakeOfficial = path.join(dir, 'OfficialBadLs');
    const fakeDest = path.join(dir, 'HakimiDest');
    createSyntheticWindowsApp(fakeOfficial, { languageServer: Buffer.from('MZ_FAKE_LS') });

    assert.throws(
      () =>
        buildWin.buildHakimiWin({
          from: fakeOfficial,
          dest: fakeDest,
          stageOnly: true,
          quiet: true,
        }),
      /目标文件|language_server/
    );

    const skipped = buildWin.buildHakimiWin({
      from: fakeOfficial,
      dest: fakeDest,
      stageOnly: true,
      keepStage: true,
      quiet: true,
      skipRegionUnlock: true,
    });
    try {
      assert.equal(skipped.ok, true);
      assert.equal(skipped.regionUnlock, null);
    } finally {
      if (skipped.stageDir) fs.rmSync(skipped.stageDir, { recursive: true, force: true });
    }
  });
});

test('doctor reports Windows language_server.exe region unlock pass/fail and official read-only state', () => {
  withTempDir('hakimi-win-doctor-region-', (dir) => {
    const fakeOfficial = path.join(dir, 'Official');
    const hakimiApp = path.join(dir, 'Hakimi');
    createSyntheticWindowsApp(fakeOfficial, { version: '2.35.1' });
    createSyntheticWindowsApp(hakimiApp, { version: '2.35.1' });

    const before = doctor.runDoctor({
      officialApp: fakeOfficial,
      appPath: hakimiApp,
      skipProcess: true,
      skipCodesign: true,
    });
    const beforeCheck = before.checks.find((c) => c.id === 'hakimi_region_unlock');
    assert.equal(beforeCheck.level, 'FAIL');
    assert.match(beforeCheck.detail, /未处于已解锁状态/);
    assert.equal(
      before.checks.find((c) => c.id === 'official_region_unlock').level,
      'OK',
      'official fake source must stay unpatched'
    );

    regionUnlock.applyRegionUnlock(path.join(hakimiApp, 'resources', 'bin', 'language_server.exe'));

    const after = doctor.runDoctor({
      officialApp: fakeOfficial,
      appPath: hakimiApp,
      skipProcess: true,
      skipCodesign: true,
    });
    const afterCheck = after.checks.find((c) => c.id === 'hakimi_region_unlock');
    assert.equal(afterCheck.level, 'OK');
    assert.match(afterCheck.detail, /已生效 \(PE32\+ x86-64/);
  });
});

test('swapDirectoryWithRollback retries transient EBUSY and rolls back on fatal error', () => {
  withTempDir('hakimi-win-swap-', (dir) => {
    const dest = path.join(dir, 'Hakimi');
    const stage = path.join(dir, '.hakimi-stage');
    fs.mkdirSync(dest, { recursive: true });
    fs.mkdirSync(stage, { recursive: true });
    fs.writeFileSync(path.join(dest, 'marker.txt'), 'old', 'utf8');
    fs.writeFileSync(path.join(stage, 'marker.txt'), 'new', 'utf8');

    // Simulate 2 transient EBUSY failures before succeeding
    let attempts = 0;
    const flakyRename = (from, to) => {
      attempts++;
      if (attempts <= 2) {
        const err = new Error('EBUSY');
        err.code = 'EBUSY';
        throw err;
      }
      fs.renameSync(from, to);
    };

    const res = buildWin.swapDirectoryWithRollback(stage, dest, {
      renameSync: flakyRename,
      sleepSync: () => {},
      maxWaitMs: 5000,
    });
    assert.equal(res.ok, true);
    assert.equal(fs.readFileSync(path.join(dest, 'marker.txt'), 'utf8'), 'new');

    // Rollback test: fail second rename (moving stage -> dest)
    const stage2 = path.join(dir, '.hakimi-stage-2');
    fs.mkdirSync(stage2, { recursive: true });
    fs.writeFileSync(path.join(stage2, 'marker.txt'), 'broken', 'utf8');
    let callNum = 0;
    assert.throws(() => {
      buildWin.swapDirectoryWithRollback(stage2, dest, {
        renameSync: (from, to) => {
          callNum++;
          if (callNum === 2) {
            const err = new Error('fatal swap failure');
            err.code = 'EXDEV';
            throw err;
          }
          fs.renameSync(from, to);
        },
        sleepSync: () => {},
      });
    }, /fatal swap failure/);
    assert.equal(fs.readFileSync(path.join(dest, 'marker.txt'), 'utf8'), 'new');
  });
});

test('findMatchingWinLanguageServerPids matches only Hakimi language_server.exe and ignores official Antigravity', () => {
  const hakimiLs = 'C:\\Users\\Alice\\AppData\\Local\\Programs\\Hakimi\\resources\\bin\\language_server.exe';
  const officialLs = 'C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\resources\\bin\\language_server.exe';

  const mockJson = JSON.stringify([
    { ProcessId: 1001, ExecutablePath: officialLs },
    { ProcessId: 2002, ExecutablePath: hakimiLs.toUpperCase() },
  ]);

  const hits = enhance.findMatchingWinLanguageServerPids([hakimiLs, officialLs], {
    execFileSync: () => mockJson,
  });
  assert.equal(hits.length, 1);
  assert.equal(hits[0].pid, 2002);
});

// =========================================================================
// Phase 2: Windows Credential Manager & Cold Account Switching Tests
// =========================================================================

test('formatWindowsCredTarget and createWindowsKeychainAdapter pass secrets strictly via stdin', () => {
  assert.equal(coldHelper.formatWindowsCredTarget('gemini', 'antigravity'), 'gemini:antigravity');
  assert.throws(() => coldHelper.formatWindowsCredTarget('gemini', 'bad\naccount'), /非法控制字符/);

  const calls = [];
  const store = new Map();
  const mockExec = (bin, args, opts) => {
    calls.push({ bin, args, input: opts?.input });
    const req = JSON.parse(opts.input);
    if (req.action === 'set') {
      store.set(req.target, req.valueB64);
      return JSON.stringify({ ok: true });
    }
    if (req.action === 'has') {
      return JSON.stringify({ ok: true, found: store.has(req.target) });
    }
    if (req.action === 'hasMany') {
      const foundMap = {};
      for (const t of req.targets) foundMap[t] = store.has(t);
      return JSON.stringify({ ok: true, foundMap });
    }
    if (req.action === 'get') {
      if (!store.has(req.target)) return JSON.stringify({ ok: true, found: false });
      return JSON.stringify({ ok: true, found: true, valueB64: store.get(req.target) });
    }
    if (req.action === 'delete') {
      const deleted = store.delete(req.target);
      return JSON.stringify({ ok: true, deleted });
    }
    throw new Error('unexpected action');
  };

  const kc = coldHelper.createWindowsKeychainAdapter(mockExec);
  const secret = JSON.stringify({ id_token_email: 'win@example.com', refresh_token: 'SECRET_WIN_TOKEN_123' });
  kc.set('antigravity-hakimi-accounts', 'win@example.com', secret);

  // Verify secret NEVER appeared in CLI arguments
  assert.equal(calls.length, 1);
  assert.equal(calls[0].bin, 'powershell.exe');
  assert.equal(calls[0].args.join(' ').includes('SECRET_WIN_TOKEN_123'), false);

  assert.equal(kc.has('antigravity-hakimi-accounts', 'win@example.com'), true);
  assert.deepEqual(kc.hasMany('antigravity-hakimi-accounts', ['win@example.com', 'missing@example.com']), {
    'win@example.com': true,
    'missing@example.com': false,
  });
  assert.equal(kc.get('antigravity-hakimi-accounts', 'win@example.com'), secret);
  assert.equal(kc.delete('antigravity-hakimi-accounts', 'win@example.com'), true);
  assert.equal(kc.get('antigravity-hakimi-accounts', 'win@example.com'), null);

  // Rejects blobs exceeding Windows Credential Manager limit
  assert.throws(
    () => kc.set('antigravity-hakimi-accounts', 'huge@example.com', 'x'.repeat(3000)),
    /超出 Windows 凭据管理器上限/
  );
});

test('live Windows Credential Manager round-trip (isolated test target)', { skip: process.platform !== 'win32' }, () => {
  const kc = coldHelper.createWindowsKeychainAdapter();
  const testService = 'antigravity-hakimi-unit-test';
  const testAccount = `probe-${process.pid}-${Date.now()}`;
  const sampleSecret = JSON.stringify({
    id_token_email: 'probe@example.com',
    tier_display_name: '测试 Pro 中文',
    refresh_token: 'fake-unit-test-token-value',
  });

  try {
    assert.equal(kc.has(testService, testAccount), false);
    assert.equal(kc.set(testService, testAccount, sampleSecret), true);
    assert.equal(kc.has(testService, testAccount), true);
    assert.deepEqual(kc.hasMany(testService, [testAccount, 'nonexistent-probe']), {
      [testAccount]: true,
      'nonexistent-probe': false,
    });
    assert.equal(kc.get(testService, testAccount), sampleSecret);
    assert.equal(kc.delete(testService, testAccount), true);
    assert.equal(kc.has(testService, testAccount), false);
  } finally {
    try {
      kc.delete(testService, testAccount);
    } catch {}
  }
});

test('Windows process detection and cold account switch job enforce isolation, cleanup, and clean relaunch', () => {
  withTempDir('hakimi-win-cold-acc-', (dir) => {
    const stateDir = path.join(dir, 'state');
    const homeDir = path.join(dir, 'home');
    const userDataDir = path.join(dir, 'AppData', 'Roaming', 'Antigravity');
    const geminiDir = path.join(homeDir, '.gemini');
    const agDir = path.join(geminiDir, 'antigravity');
    const hakimiDir = path.join(dir, 'Programs', 'Hakimi');
    fs.mkdirSync(userDataDir, { recursive: true });
    fs.mkdirSync(agDir, { recursive: true });
    fs.mkdirSync(path.join(hakimiDir, 'resources', 'bin'), { recursive: true });

    // Detect agy.exe and agy language_server.exe without false positives
    const winProcsJson = JSON.stringify([
      {
        ProcessId: 3001,
        Name: 'Antigravity.exe',
        ExecutablePath: path.join(hakimiDir, 'Antigravity.exe'),
        CommandLine: `"${path.join(hakimiDir, 'Antigravity.exe')}"`,
      },
      {
        ProcessId: 3002,
        Name: 'language_server.exe',
        ExecutablePath: path.join(hakimiDir, 'resources', 'bin', 'language_server.exe'),
        CommandLine: `"${path.join(hakimiDir, 'resources', 'bin', 'language_server.exe')}" --app_data_dir antigravity`,
      },
      {
        ProcessId: 3003,
        Name: 'Antigravity.exe',
        ExecutablePath: 'C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe',
        CommandLine: '"C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe"',
      },
      {
        ProcessId: 4001,
        Name: 'agy.exe',
        ExecutablePath: 'C:\\Users\\Alice\\bin\\agy.exe',
        CommandLine: '"C:\\Users\\Alice\\bin\\agy.exe" chat',
      },
      {
        ProcessId: 4002,
        Name: 'language_server.exe',
        ExecutablePath: 'C:\\Users\\Alice\\bin\\language_server.exe',
        CommandLine: '"C:\\Users\\Alice\\bin\\language_server.exe" --app_data_dir antigravity-cli',
      },
    ]);

    const agyHits = coldHelper.detectRunningAgyCliProcesses({
      platform: 'win32',
      execFileSync: () => winProcsJson,
    });
    assert.deepEqual(
      agyHits.map((h) => h.pid).sort(),
      [4001, 4002]
    );

    const mainPids = coldHelper.findRunningTargetPids(hakimiDir, 'main', {
      platform: 'win32',
      execFileSync: () => winProcsJson,
    });
    assert.deepEqual(mainPids, [3001]);

    const allPids = coldHelper.findRunningTargetPids(hakimiDir, 'all', {
      platform: 'win32',
      execFileSync: () => winProcsJson,
    });
    assert.deepEqual(allPids.sort(), [3001, 3002]);

    // End-to-end Windows cold switch job
    fs.writeFileSync(path.join(userDataDir, 'credential-user-scope'), 'old-scope', 'utf8');
    fs.writeFileSync(path.join(userDataDir, 'lockfile'), 'stale-lock', 'utf8');
    fs.writeFileSync(
      path.join(userDataDir, 'app_storage.json'),
      JSON.stringify({
        keepWindowBounds: true,
        'agy.onboarding.lastLoginUsername': 'old@work.com',
        'agy.onboarding.lastLoginIsGcpTos': 'false',
        'enable-wcv-three-layer-stack': 'true',
      }),
      'utf8'
    );
    fs.writeFileSync(path.join(geminiDir, 'jetski-standalone-oauth-token'), 'stale-fallback', 'utf8');
    fs.writeFileSync(path.join(agDir, 'installation_id'), 'preserve-install-id', 'utf8');

    const secretOld = JSON.stringify({ id_token_email: 'old@work.com', refresh_token: 'RT_OLD_WIN' });
    const secretTarget = JSON.stringify({ id_token_email: 'new@home.com', refresh_token: 'RT_NEW_WIN' });
    const store = new Map([
      ['gemini:antigravity', secretOld],
      ['antigravity-hakimi-accounts:new@home.com', secretTarget],
    ]);
    const mockKc = {
      has: (s, a) => store.has(`${s}:${a}`),
      hasMany: (s, list) => Object.fromEntries(list.map((a) => [a, store.has(`${s}:${a}`)])),
      get: (s, a) => store.get(`${s}:${a}`) || null,
      set: (s, a, v) => {
        store.set(`${s}:${a}`, v);
        return true;
      },
      delete: (s, a) => store.delete(`${s}:${a}`),
    };

    coldHelper.saveProfilesRegistry(
      {
        profiles: [
          { id: 'new@home.com', email: 'new@home.com', label: '个人号', tierName: 'Pro' },
        ],
      },
      { stateDir }
    );

    const relaunches = [];
    const jobRes = coldHelper.executeColdAccountJob(
      {
        action: 'switch',
        targetId: 'new@home.com',
        currentEmail: 'old@work.com',
        appBundlePath: hakimiDir,
        stateDir,
        userDataDir,
        geminiDir,
        homeDir,
      },
      {
        platform: 'win32',
        keychain: mockKc,
        skipStop: false,
        findPidsImpl: () => [],
        detectAgyCliImpl: () => [],
        sleepImpl: () => {},
        spawnImpl: (bin, args, opts) => {
          relaunches.push({ bin, args, opts });
          return { pid: 9999, unref() {} };
        },
      }
    );

    assert.equal(jobRes.ok, true);
    assert.equal(jobRes.switchedTo.id, 'new@home.com');
    assert.equal(jobRes.autoSavedPrevious, true);
    assert.equal(store.get('gemini:antigravity'), secretTarget);
    assert.equal(store.get('antigravity-hakimi-accounts:old@work.com'), secretOld);
    assert.equal(fs.existsSync(path.join(userDataDir, 'credential-user-scope')), false);
    assert.equal(fs.existsSync(path.join(geminiDir, 'jetski-standalone-oauth-token')), false);
    assert.equal(fs.readFileSync(path.join(agDir, 'installation_id'), 'utf8'), 'preserve-install-id');
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(userDataDir, 'app_storage.json'), 'utf8')), {
      keepWindowBounds: true,
      'agy.onboarding.lastLoginUsername': 'new@home.com',
      'agy.onboarding.lastLoginIsGcpTos': 'false',
    });

    // Clean Windows relaunch directly targeting Hakimi\Antigravity.exe
    assert.equal(relaunches.length, 1);
    assert.equal(relaunches[0].bin, path.join(hakimiDir, 'Antigravity.exe'));
    assert.deepEqual(relaunches[0].args, []);

    // Switcher getAccountsStatus works on win32 using hasMany batching
    const status = switcher.getAccountsStatus({
      platform: 'win32',
      stateDir,
      keychain: mockKc,
      currentEmail: 'new@home.com',
      detectAgyCliImpl: () => [],
    });
    assert.equal(status.ok, true);
    assert.equal(status.supported, true);
    assert.equal(status.activeProfileId, 'new@home.com');
    assert.equal(status.profiles.length, 2);
  });
});

test('meter-account-cold-helper runs standalone outside repo on Windows with zero external deps', () => {
  withTempDir('hakimi-standalone-helper-', (dir) => {
    const src = path.join(ROOT, 'payload', 'dist', 'meter-account-cold-helper.js');
    const dst = path.join(dir, 'cold-switch-helper.js');
    fs.copyFileSync(src, dst);
    const mod = require(dst);
    assert.equal(mod.isSupportedPlatform('win32'), true);
    assert.equal(mod.isSupportedPlatform('darwin'), true);
    assert.equal(mod.isSupportedPlatform('linux'), false);
    assert.equal(typeof mod.createWindowsKeychainAdapter, 'function');
  });
});

// =========================================================================
// Phase 4: Windows Dual-Source Silent Auto-Updater & Atomic Cold Swap Tests
// =========================================================================

test('Windows official manifest parser selects Antigravity-x64.exe and verifies Google Authenticode', async () => {
  const sampleYml = [
    'version: 2.35.2',
    'files:',
    '  - url: https://storage.googleapis.com/antigravity-public/antigravity-hub/2.35.2/windows-x64/Antigravity-x64.exe',
    '    sha512: TEST_WIN_SHA512==',
    '    size: 170273968',
    'path: Antigravity-x64.exe',
    'sha512: TEST_WIN_SHA512==',
  ].join('\n');

  let requestedUrl = '';
  const manifest = await builder.fetchOfficialLatestManifest({
    platform: 'win32',
    arch: 'x64',
    feedUrl: 'https://antigravity-hub-auto-updater-974169037036.us-central1.run.app/manifest/',
    httpRequest: async (url) => {
      requestedUrl = url;
      return { status: 200, text: sampleYml };
    },
  });
  assert.equal(requestedUrl.endsWith('/latest-x64-win.yml'), true);
  assert.equal(manifest.version, '2.35.2');
  assert.equal(manifest.sha512, 'TEST_WIN_SHA512==');
  assert.equal(manifest.url.endsWith('Antigravity-x64.exe'), true);

  // Authenticode verifier checks Valid + Google LLC
  withTempDir('hakimi-win-sig-', (dir) => {
    const fakeExe = path.join(dir, 'Antigravity-x64.exe');
    fs.writeFileSync(fakeExe, 'MZ');

    const okRes = builder.verifyOfficialWindowsInstallerSignature(fakeExe, {
      execFileSync: () => JSON.stringify({ Status: 'Valid', Subject: 'CN=Google LLC, O=Google LLC, C=US' }),
    });
    assert.equal(okRes.ok, true);

    assert.throws(
      () =>
        builder.verifyOfficialWindowsInstallerSignature(fakeExe, {
          execFileSync: () => JSON.stringify({ Status: 'NotSigned', Subject: '' }),
        }),
      /签名状态无效/
    );

    assert.throws(
      () =>
        builder.verifyOfficialWindowsInstallerSignature(fakeExe, {
          execFileSync: () => JSON.stringify({ Status: 'Valid', Subject: 'CN=Evil Corp, O=Evil Corp' }),
        }),
      /不是 Google LLC/
    );
  });
});

test('Windows dual-source updater stages, verifies anti-lock detached runtime, and atomically cold-swaps with single-slot clean-base', async () => {
  await withTempDirAsync('hakimi-win-updater-e2e-', async (dir) => {
    const stateDir = path.join(dir, 'state');
    const homeDir = path.join(dir, 'home');
    const userDataDir = path.join(dir, 'AppData', 'Roaming', 'Antigravity');
    const officialV2 = path.join(dir, 'OfficialV2');
    const hakimiInstalled = path.join(dir, 'Programs', 'Hakimi');
    const fake7zBin = path.join(dir, '7z.exe');
    fs.mkdirSync(userDataDir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    fs.writeFileSync(fake7zBin, 'FAKE_7Z');

    // Create installed Hakimi v2.35.1 + clean official v2.35.2 source
    createSyntheticWindowsApp(hakimiInstalled, { version: '2.35.1', integrityFuse: 0 });
    createSyntheticWindowsApp(officialV2, { version: '2.35.2', integrityFuse: 0 });
    const oldCommit = '1'.repeat(40);
    builder.writeBuildMeta(hakimiInstalled, {
      antigravityVersion: '2.35.1',
      hakimiVersion: '1.0.0',
      hakimiCommit: oldCommit,
      githubOwner: 'zhangga',
      githubRepo: 'antigravity-hakimi',
      githubBranch: 'feat/windows-support',
    });

    // Seed old clean-base slot to confirm single-slot GC deletes it upon promotion
    const paths = builder.getUpdaterPaths({ stateDir, homeDir, platform: 'win32' });
    fs.mkdirSync(paths.cleanBaseDir, { recursive: true });
    fs.writeFileSync(path.join(paths.cleanBaseDir, 'Antigravity-2.35.1.exe'), 'old-installer');

    const fakeExePayload = Buffer.from('FAKE_WINDOWS_NSIS_INSTALLER_V2352');
    const fakeExeSha512 = require('crypto').createHash('sha512').update(fakeExePayload).digest('base64');
    const ymlV2 = [
      'version: 2.35.2',
      'files:',
      '  - url: https://storage.googleapis.com/antigravity-public/antigravity-hub/2.35.2/windows-x64/Antigravity-x64.exe',
      `    sha512: ${fakeExeSha512}`,
      `    size: ${fakeExePayload.length}`,
      'path: Antigravity-x64.exe',
      `sha512: ${fakeExeSha512}`,
    ].join('\n');

    const atomSameCommit = `<?xml version="1.0"?><feed><entry><id>tag:github.com,2008:Grit::Commit/${oldCommit}</id><title>current</title><updated>2026-11-26T00:00:00Z</updated></entry></feed>`;
    let trackedGithubUrl = '';

    const updater = updaterMod.createHakimiUpdater({
      platform: 'win32',
      arch: 'x64',
      stateDir,
      homeDir,
      userDataDir,
      targetAppPath: hakimiInstalled,
      officialAppPath: path.join(dir, 'MissingOfficial'), // Force official-feed path
      skipGoogleSignatureCheck: true,
      skipOfficialRunningCheck: true,
      httpRequest: async (url, reqOpts = {}) => {
        if (url.includes('latest-x64-win.yml')) {
          return { status: 200, text: ymlV2 };
        }
        if (url.includes('Antigravity-x64.exe') && reqOpts.destFilePath) {
          fs.mkdirSync(path.dirname(reqOpts.destFilePath), { recursive: true });
          fs.writeFileSync(reqOpts.destFilePath, fakeExePayload);
          return { status: 200, filePath: reqOpts.destFilePath, sha512: fakeExeSha512 };
        }
        if (url.includes('github.com/zhangga/antigravity-hakimi/commits/feat%2Fwindows-support.atom')) {
          trackedGithubUrl = url;
          return { status: 200, text: atomSameCommit };
        }
        throw new Error(`Unexpected URL: ${url}`);
      },
      // Simulate extracting officialV2 contents into extractDir
      execFileSync: (bin, args) => {
        if (String(bin).toLowerCase().includes('7z') || String(bin).toLowerCase().includes('tar')) {
          const outArg = args.find((a) => String(a).startsWith('-o'));
          const cIdx = args.indexOf('-C');
          const outDir = outArg ? outArg.slice(2) : cIdx >= 0 ? args[cIdx + 1] : '';
          upgradeHelper.copyDirRecursiveSync(officialV2, outDir);
          return '';
        }
        throw new Error(`Unexpected execFileSync: ${bin}`);
      },
      stageBuildImpl: (spec) => builder.stageBuildHakimiWinApp(spec),
    });

    // Use mock 7z bin so test runs deterministically even on machines without 7-Zip
    const snap = await updater.checkAndStageUpgrade({ manual: true, sevenZipBin: fake7zBin });
    assert.equal(snap.supported, true);
    assert.equal(snap.status, 'ready', `Expected ready, got: ${JSON.stringify(snap)}`);
    assert.equal(snap.staged.targetAntigravityVersion, '2.35.2');
    assert.equal(snap.staged.antigravityChanged, true);
    assert.ok(trackedGithubUrl.includes('zhangga/antigravity-hakimi'), 'should track repo from hakimi-build-meta.json');

    // Verify installStagedUpgrade picks detached runtime OUTSIDE hakimiInstalled (anti-lock!)
    const spawnedCalls = [];
    const installRes = updater.installStagedUpgrade({
      quitAfterHandoff: false,
      spawnImpl: (bin, args, opts) => {
        spawnedCalls.push({ bin, args, opts });
        return { pid: 5555, unref() {} };
      },
    });
    assert.equal(installRes.ok, true);
    assert.equal(installRes.coldInstalling, true);
    assert.equal(spawnedCalls.length, 1);
    assert.equal(
      path.resolve(spawnedCalls[0].bin).toLowerCase().startsWith(path.resolve(hakimiInstalled).toLowerCase()),
      false,
      'detached swap worker runtime MUST NOT live inside targetAppPath on Windows'
    );
    assert.equal(spawnedCalls[0].opts.windowsHide, true);

    // Execute the actual job JSON written by installStagedUpgrade!
    const jobArgIdx = spawnedCalls[0].args.indexOf('--job');
    const jobPath = spawnedCalls[0].args[jobArgIdx + 1];
    const jobData = JSON.parse(fs.readFileSync(jobPath, 'utf8'));
    const relaunches = [];
    let renameCalls = 0;
    const coldRes = upgradeHelper.executeColdUpgradeJob(jobData, {
      platform: 'win32',
      findPidsImpl: () => [],
      sleepImpl: () => {},
      renameSync: (from, to) => {
        renameCalls++;
        if (renameCalls === 1) {
          const e = new Error('transient NTFS lock');
          e.code = 'EBUSY';
          throw e;
        }
        fs.renameSync(from, to);
      },
      spawnImpl: (bin, args, opts) => {
        relaunches.push({ bin, args, opts });
        return { pid: 6666, unref() {} };
      },
    });

    assert.equal(coldRes.ok, true, `Cold swap failed: ${JSON.stringify(coldRes)}`);
    assert.equal(coldRes.swapped, true);
    assert.equal(coldRes.cleanBasePromoted, true);
    assert.equal(modulesConfig.readAppVersion(hakimiInstalled), '2.35.2');
    assert.equal(fs.existsSync(path.join(paths.cleanBaseDir, 'Antigravity-2.35.2.exe')), true);
    assert.equal(fs.existsSync(path.join(paths.cleanBaseDir, 'Antigravity-2.35.1.exe')), false);
    assert.equal(relaunches.length, 1);
    assert.equal(relaunches[0].bin, path.join(hakimiInstalled, 'Antigravity.exe'));
    assert.equal(
      regionUnlock.analyzeRegionUnlock(path.join(hakimiInstalled, 'resources', 'bin', 'language_server.exe')).status,
      'patched',
      'in-app staged upgrade must apply Windows language_server region unlock'
    );
  });
});

test('hakimi-upgrade-helper runs standalone outside repo on Windows with zero external deps', () => {
  withTempDir('hakimi-standalone-upgrade-helper-', (dir) => {
    const src = path.join(ROOT, 'payload', 'dist', 'hakimi-upgrade-helper.js');
    const dst = path.join(dir, 'hakimi-upgrade-helper.js');
    fs.copyFileSync(src, dst);
    const mod = require(dst);
    assert.equal(typeof mod.isWindowsAppPath, 'function');
    assert.equal(typeof mod.renameWithRetrySync, 'function');
    assert.equal(typeof mod.copyDirRecursiveSync, 'function');
  });
});

test(
  'live official cached Antigravity-x64.exe passes Google Authenticode and embedded 7z probe',
  { skip: process.platform !== 'win32' },
  () => {
    const candidates = [
      path.join(process.env.LOCALAPPDATA || '', 'antigravity-updater', 'pending', 'Antigravity-x64.exe'),
      path.join(process.env.LOCALAPPDATA || '', 'antigravity-updater', 'installer.exe'),
    ];
    const cachedExe = candidates.find((p) => fs.existsSync(p));
    if (!cachedExe) return;
    const sig = builder.verifyOfficialWindowsInstallerSignature(cachedExe);
    assert.equal(sig.ok, true);
    assert.equal(sig.status, 'Valid');
    const slice = builder.locateEmbedded7zSlice(cachedExe);
    assert.ok(slice && slice.offset > 0 && slice.length > 1024 * 1024);
  }
);

test('packPngFramesToIco and buildWindowsIconAssets produce valid multi-size ICO and PNG assets', { skip: process.platform !== 'win32' }, () => {
  withTempDir('hakimi-win-ico-', (dir) => {
    // 1. Verify ICO container structure from synthetic PNG frames
    const fakePng = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);
    const ico = buildWin.packPngFramesToIco([
      { size: 256, png: fakePng },
      { size: 48, png: fakePng },
    ]);
    assert.equal(ico.readUInt16LE(0), 0);
    assert.equal(ico.readUInt16LE(2), 1); // ICO type
    assert.equal(ico.readUInt16LE(4), 2); // 2 entries
    assert.equal(ico.readUInt8(6), 0); // 256 encoded as 0
    assert.equal(ico.readUInt8(22), 48); // 48px entry

    // 2. Live PNG -> multi-size ICO conversion via Windows built-in System.Drawing
    const samplePng = path.join(dir, 'sample.png');
    // Minimal valid 1x1 red PNG
    const red1x1Png = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
      'base64'
    );
    fs.writeFileSync(samplePng, red1x1Png);
    const outDir = path.join(dir, 'out');
    const assets = buildWin.buildWindowsIconAssets(samplePng, outDir);
    assert.equal(assets.format, 'converted');
    assert.equal(fs.existsSync(assets.icoPath), true);
    assert.equal(fs.existsSync(assets.pngPath), true);
    const icoBuf = fs.readFileSync(assets.icoPath);
    assert.equal(icoBuf.readUInt16LE(0), 0);
    assert.equal(icoBuf.readUInt16LE(2), 1);
    assert.equal(icoBuf.readUInt16LE(4), 3); // 256, 48, 32
  });
});

test('Windows shell runner routes PowerShell/CMD/GitBash, detects host restarts, and launches external terminal via wt or start', () => {
  // 1. Shell resolution on win32 by language and command heuristics
  const psRes = shellRunner.resolveLoginShell({
    platform: 'win32',
    language: 'powershell',
    powershellBin: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
  });
  assert.equal(psRes.kind, 'powershell');
  const psArgs = psRes.argsFor('Write-Output "你好"');
  assert.ok(psArgs.includes('-EncodedCommand'));
  const decodedPs = Buffer.from(psArgs[psArgs.length - 1], 'base64').toString('utf16le');
  assert.ok(decodedPs.includes('UTF8Encoding'));
  assert.ok(decodedPs.includes('Write-Output "你好"'));

  const cmdRes = shellRunner.resolveLoginShell({
    platform: 'win32',
    language: 'cmd',
    env: { ComSpec: 'C:\\Windows\\System32\\cmd.exe' },
  });
  assert.equal(cmdRes.kind, 'cmd');
  assert.ok(cmdRes.argsFor('dir').join(' ').includes('chcp 65001'));

  const bashRes = shellRunner.resolveLoginShell({
    platform: 'win32',
    language: 'bash',
    gitBashBin: 'C:\\Program Files\\Git\\bin\\bash.exe',
  });
  assert.equal(bashRes.kind, 'git-bash');
  assert.equal(bashRes.shell, 'C:\\Program Files\\Git\\bin\\bash.exe');
  assert.deepEqual(bashRes.argsFor('git status'), ['-c', 'git status']);

  const heuristicPs = shellRunner.resolveLoginShell({
    platform: 'win32',
    language: 'shell',
    command: '.\\build-hakimi.ps1 --stage-only',
    powershellBin: 'powershell.exe',
  });
  assert.equal(heuristicPs.kind, 'powershell');

  const multilineFallback = shellRunner.resolveLoginShell({
    platform: 'win32',
    language: '',
    command: 'echo line1\necho line2',
    powershellBin: 'powershell.exe',
  });
  assert.equal(multilineFallback.kind, 'powershell');

  // 2. External terminal launching on win32 (wt.exe preferred, fallback cmd /c start, plus .cmd mode)
  withTempDir('hakimi-win-ext-term-', (tmp) => {
    const wtCalls = [];
    const wtRes = shellRunner.startCodeBlockRun(
      { command: '.\\build-hakimi.ps1', language: 'powershell', mode: 'auto' },
      {
        platform: 'win32',
        cwd: tmp,
        cwdSource: 'workspace',
        tmpDir: tmp,
        wtBin: 'C:\\Users\\dev\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe',
        powershellBin: 'powershell.exe',
        spawn: (bin, args, opts) => {
          wtCalls.push({ bin, args, opts });
          return { unref() {} };
        },
      }
    );
    assert.equal(wtRes.ok, true);
    assert.equal(wtRes.mode, 'terminal');
    assert.ok(wtRes.autoTerminalReason);
    assert.equal(wtCalls.length, 1);
    assert.ok(wtCalls[0].bin.endsWith('wt.exe'));
    assert.equal(wtCalls[0].args[0], '-d');
    assert.equal(wtCalls[0].args[1], tmp);
    assert.ok(wtCalls[0].args.includes('-NoExit'));
    const psFile = wtCalls[0].args[wtCalls[0].args.length - 1];
    assert.ok(psFile.endsWith('.ps1'));
    const psContent = fs.readFileSync(psFile, 'utf8');
    assert.ok(psContent.startsWith('\uFEFF'), 'Windows .ps1 launcher must include UTF-8 BOM for PowerShell 5.1');
    assert.ok(psContent.includes('.\\build-hakimi.ps1'));

    const startCalls = [];
    const startRes = shellRunner.launchInExternalTerminal('dir /b', tmp, {
      platform: 'win32',
      language: 'cmd',
      tmpDir: tmp,
      wtBin: null,
      env: { ComSpec: 'cmd.exe' },
      spawn: (bin, args, opts) => {
        startCalls.push({ bin, args, opts });
        return { unref() {} };
      },
    });
    assert.equal(startRes.ok, true);
    assert.equal(startRes.launcher, 'start');
    assert.ok(startRes.scriptPath.endsWith('.cmd'));
    assert.equal(startCalls.length, 1);
    assert.equal(startCalls[0].bin, 'cmd.exe');
    assert.ok(startCalls[0].args.includes('start'));
    assert.ok(fs.readFileSync(startRes.scriptPath, 'utf8').includes('chcp 65001'));
  });
});

test(
  'live Windows inline execution streams UTF-8 PowerShell and multiline CMD blocks cleanly',
  { skip: process.platform !== 'win32' },
  async () => {
    await withTempDirAsync('hakimi-win-live-run-', async (tmp) => {
      // 1. Multi-line PowerShell block with UTF-8 Chinese text and non-zero exit propagation
      const psEvents = [];
      const psDone = new Promise((resolve) => {
        const res = shellRunner.startCodeBlockRun(
          {
            command: 'Write-Output "哈基米-UTF8-正常"\nexit 7',
            language: 'powershell',
            mode: 'inline',
          },
          {
            cwd: tmp,
            cwdSource: 'workspace',
            ownerKey: 'win-live-1',
            emit: (ev) => {
              psEvents.push(ev);
              if (ev.type === 'exit') resolve(ev);
            },
          }
        );
        assert.equal(res.ok, true);
      });
      const psExit = await psDone;
      assert.equal(psExit.exitCode, 7);
      const psOut = psEvents.filter((e) => e.type === 'chunk' && e.stream === 'stdout').map((e) => e.text).join('');
      assert.ok(psOut.includes('哈基米-UTF8-正常'), `Unexpected PowerShell UTF-8 output: ${psOut}`);

      // 2. Multi-line CMD block runs via auto-cleaned temporary .cmd script
      const cmdEvents = [];
      const cmdDone = new Promise((resolve) => {
        const res = shellRunner.startCodeBlockRun(
          {
            command: 'echo cmd-line-one\necho cmd-line-two',
            language: 'cmd',
            mode: 'inline',
          },
          {
            cwd: tmp,
            cwdSource: 'workspace',
            tmpDir: tmp,
            ownerKey: 'win-live-1',
            emit: (ev) => {
              cmdEvents.push(ev);
              if (ev.type === 'exit') resolve(ev);
            },
          }
        );
        assert.equal(res.ok, true);
      });
      const cmdExit = await cmdDone;
      assert.equal(cmdExit.exitCode, 0);
      const cmdOut = cmdEvents.filter((e) => e.type === 'chunk' && e.stream === 'stdout').map((e) => e.text).join('');
      assert.ok(cmdOut.includes('cmd-line-one') && cmdOut.includes('cmd-line-two'), `Unexpected cmd output: ${cmdOut}`);
      const leftoverCmd = fs.readdirSync(tmp).filter((f) => f.endsWith('.cmd'));
      assert.equal(leftoverCmd.length, 0, 'Temporary inline .cmd script must be cleaned up on exit');
    });
  }
);

test('renderer code-block runner recognizes PowerShell/CMD/BAT on Windows, passes language, and shortens C:\\Users paths', async () => {
  buildRenderer();
  const coreCode = fs.readFileSync(path.join(ROOT, 'payload', 'dist', 'meter-core.js'), 'utf8');
  const rendererCode = fs.readFileSync(path.join(ROOT, 'payload', 'dist', 'meter-renderer.js'), 'utf8');

  class TextNode {
    constructor(v) { this.nodeType = 3; this.nodeValue = String(v ?? ''); this.parentNode = null; this.parentElement = null; }
  }
  class El {
    constructor(tag) {
      this.tagName = String(tag || 'div').toUpperCase();
      this.nodeType = 1;
      this.id = '';
      this.className = '';
      this.attributes = new Map();
      this.childNodes = [];
      this.parentElement = null;
      this.parentNode = null;
      this.hidden = false;
      this.style = { setProperty() {}, getPropertyValue: () => '', removeProperty() {} };
      this.listeners = new Map();
      this._innerHTML = '';
      this.scrollHeight = 100;
      this.scrollTop = 0;
      this.clientHeight = 100;
      this.classList = {
        add: (...c) => { this.className = [...new Set([...this.className.split(/\s+/).filter(Boolean), ...c])].join(' '); },
        remove: (...c) => { this.className = this.className.split(/\s+/).filter((x) => x && !c.includes(x)).join(' '); },
        contains: (c) => this.className.split(/\s+/).includes(c),
      };
    }
    get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
    get firstChild() { return this.childNodes[0] || null; }
    get nextSibling() {
      const i = this.parentNode ? this.parentNode.childNodes.indexOf(this) : -1;
      return i >= 0 ? (this.parentNode.childNodes[i + 1] || null) : null;
    }
    get isConnected() {
      for (let c = this; c; c = c.parentNode) if (c === doc.documentElement || c === doc.body) return true;
      return false;
    }
    get textContent() { return this.childNodes.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join(''); }
    set textContent(v) {
      this.childNodes = [];
      if (v) this.appendChild(new TextNode(v));
    }
    get innerHTML() { return this._innerHTML; }
    set innerHTML(v) {
      this._innerHTML = String(v ?? '');
      this.childNodes = [];
      for (const m of this._innerHTML.matchAll(/<([a-zA-Z0-9-]+)([^>]*)>([^<]*)/g)) {
        if (m[1].toLowerCase() === 'style') continue;
        const c = new El(m[1]);
        for (const a of m[2].matchAll(/([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g)) {
          c.setAttribute(a[1], a[2] ?? '');
          if (a[1] === 'hidden') c.hidden = true;
        }
        if (m[3]) c.textContent = m[3];
        c.parentElement = c.parentNode = this;
        this.childNodes.push(c);
      }
    }
    getBoundingClientRect() { return { left: 100, top: 100, width: 60, height: 22, right: 160, bottom: 122 }; }
    hasAttribute(k) { return this.attributes.has(k); }
    contains(n) { for (let c = n; c; c = c.parentNode) if (c === this) return true; return false; }
    replaceChildren(...nodes) { this.childNodes = []; nodes.forEach((n) => n && this.appendChild(n)); }
    setAttribute(k, v) { this.attributes.set(k, String(v)); if (k === 'id') this.id = String(v); if (k === 'class') this.className = String(v); }
    getAttribute(k) { if (k === 'id' && this.id) return this.id; if (k === 'class' && this.className) return this.className; return this.attributes.has(k) ? this.attributes.get(k) : null; }
    removeAttribute(k) { this.attributes.delete(k); }
    appendChild(c) { return this.insertBefore(c, null); }
    insertBefore(c, ref) {
      if (!c) return c;
      if (c.parentNode) c.remove();
      const idx = ref ? this.childNodes.indexOf(ref) : -1;
      c.parentElement = c.parentNode = this;
      if (idx >= 0) this.childNodes.splice(idx, 0, c);
      else this.childNodes.push(c);
      return c;
    }
    remove() {
      if (!this.parentNode) return;
      const i = this.parentNode.childNodes.indexOf(this);
      if (i >= 0) this.parentNode.childNodes.splice(i, 1);
      this.parentElement = this.parentNode = null;
    }
    addEventListener(t, fn) { if (!this.listeners.has(t)) this.listeners.set(t, new Set()); this.listeners.get(t).add(fn); }
    removeEventListener(t, fn) { this.listeners.get(t)?.delete(fn); }
    click() {
      const evt = { type: 'click', target: this, preventDefault() {}, stopPropagation() {} };
      for (const fn of [...(this.listeners.get('click') || [])]) fn(evt);
    }
    attachShadow() {
      const sh = new El('shadow-root');
      sh.getElementById = (id) => sh._walk((n) => n.id === id)[0] || null;
      return (this.shadowRoot = sh);
    }
    _walk(pred, out = []) {
      for (const c of this.children) { if (pred(c)) out.push(c); c._walk(pred, out); }
      return out;
    }
    _matchOne(sel) {
      let rem = sel.trim();
      const idM = rem.match(/^#([a-zA-Z0-9_-]+)/);
      if (idM) { if (this.id !== idM[1]) return false; rem = rem.slice(idM[0].length); }
      const tag = rem.match(/^([a-zA-Z0-9_-]+)/);
      if (tag) { if (this.tagName !== tag[1].toUpperCase()) return false; rem = rem.slice(tag[0].length); }
      for (const cm of rem.matchAll(/\.([a-zA-Z0-9_-]+)/g)) {
        if (!this.className.split(/\s+/).includes(cm[1])) return false;
      }
      for (const am of rem.matchAll(/\[([a-zA-Z0-9_-]+)(?:([\^*]?=)"([^"]*)")?\]/g)) {
        const v = this.getAttribute(am[1]);
        if (am[2] === '=' && v !== am[3]) return false;
        if (am[2] === '*=' && (typeof v !== 'string' || !v.includes(am[3]))) return false;
        if (!am[2] && v === null) return false;
      }
      return true;
    }
    matches(sel) { return String(sel || '').split(',').some((p) => this._matchOne(p)); }
    closest(sel) { for (let c = this; c; c = c.parentElement) if (c.matches(sel)) return c; return null; }
    querySelectorAll(sel) { return this._walk((n) => n.matches(sel)); }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  }
  const doc = {
    documentElement: new El('html'),
    head: new El('head'),
    body: new El('body'),
    hidden: false,
    createElement: (t) => new El(t),
    createTextNode: (v) => new TextNode(v),
    getElementById: (id) => doc.documentElement._walk((n) => n.id === id)[0] || null,
    querySelectorAll: (s) => doc.documentElement.querySelectorAll(s),
    querySelector: (s) => doc.documentElement.querySelector(s),
    addEventListener() {},
    removeEventListener() {},
  };
  doc.documentElement.appendChild(doc.head);
  doc.documentElement.appendChild(doc.body);

  const mkCard = (lang, code) => {
    const card = new El('div');
    card.className = 'code-block';
    const header = new El('div');
    const lbl = new El('span');
    lbl.textContent = lang;
    const copy = new El('button');
    copy.setAttribute('aria-label', 'Copy code');
    header.appendChild(lbl);
    header.appendChild(copy);
    const pre = new El('pre');
    const codeEl = new El('code');
    codeEl.className = `language-${lang}`;
    codeEl.appendChild(new TextNode(code));
    pre.appendChild(codeEl);
    card.appendChild(header);
    card.appendChild(pre);
    doc.body.appendChild(card);
    return card;
  };

  const psCard = mkCard('powershell', '.\\build-hakimi.ps1 --stage-only');
  const cmdCard = mkCard('cmd', 'dir /b');
  const jsonCard = mkCard('json', '{"a":1}');

  const runCalls = [];
  const ctx = vm.createContext({
    console, Math, Date, JSON, Map, Set, WeakMap, Promise, URL, URLSearchParams,
    setTimeout: () => 1, clearTimeout() {}, setInterval: () => 1, clearInterval() {},
    requestAnimationFrame: (fn) => { fn(); return 1; }, cancelAnimationFrame() {},
    document: doc,
    location: { protocol: 'https:', hostname: '127.0.0.1', pathname: '/c/11111111-2222-3333-4444-555555555555', search: '' },
    navigator: { platform: 'Win32', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)', clipboard: { writeText() {} } },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    MutationObserver: class { observe() {} disconnect() {} },
    ResizeObserver: class { observe() {} disconnect() {} },
    fetch: async () => ({ ok: true, json: async () => ({}) }),
    AbortController: class { constructor() { this.signal = {}; } abort() {} },
    window: null,
  });
  ctx.window = ctx;
  ctx.globalThis = ctx;
  ctx.innerWidth = 1280;
  ctx.innerHeight = 800;
  ctx.addEventListener = () => {};
  ctx.removeEventListener = () => {};
  ctx.contextMeterAPI = {
    getSettings: async () => ({}),
    saveSettings: async () => ({ ok: true }),
    getTokenHistory: async () => ({ ok: true, data: null }),
    getModulesStatus: async () => ({ ok: true }),
    getCliUnlockStatus: async () => ({ ok: true }),
    resolveCodeBlockCwd: async () => ({ ok: true, cwd: 'C:\\Users\\dev\\antigravity-hakimi', cwdSource: 'workspace' }),
    runCodeBlock: async (payload) => {
      runCalls.push(payload);
      return { ok: true, runId: 'win-run-1', mode: 'inline', cwd: 'C:\\Users\\dev\\antigravity-hakimi', cwdSource: 'workspace' };
    },
    stopCodeBlockRun: async () => ({ ok: true }),
    onCodeBlockRunEvent: () => () => {},
  };

  vm.runInContext(coreCode, ctx);
  vm.runInContext(rendererCode, ctx);
  const api = ctx.__AGContextMeter;
  const count = api.syncCodeBlockRunButtonsForTest();
  assert.equal(count, 2, 'Both powershell and cmd blocks must mount Run buttons on Windows while json stays excluded');
  const psBtn = psCard.querySelector('button[data-hakimi-code-run="true"]');
  const cmdBtn = cmdCard.querySelector('button[data-hakimi-code-run="true"]');
  assert.ok(psBtn && cmdBtn);
  assert.equal(jsonCard.querySelector('button[data-hakimi-code-run="true"]'), null);

  psBtn.click();
  await new Promise((r) => setImmediate(r));
  assert.equal(runCalls.length, 1);
  assert.equal(runCalls[0].language, 'powershell');
  assert.equal(runCalls[0].command, '.\\build-hakimi.ps1 --stage-only');
  const drawer = psCard.querySelector('[data-hakimi-code-output="true"]');
  assert.ok(drawer && drawer.textContent.includes('~\\antigravity-hakimi'));
  api.dispose();
});

test('Windows Remote SSH read-only Vault cold account switch and VAULT_IDENTITY_MISMATCH guards work with Credential Manager adapter', () => {
  withTempDir('hakimi-win-ssh-acc-', (dir) => {
    const stateDir = path.join(dir, 'state');
    const appDataDir = path.join(dir, 'AppData', 'Roaming');
    const homeDir = path.join(dir, 'home');
    const agDir = path.join(homeDir, '.gemini', 'antigravity');
    const userDataDir = path.join(appDataDir, 'Antigravity');
    fs.mkdirSync(stateDir, { recursive: true });
    fs.mkdirSync(agDir, { recursive: true });
    fs.mkdirSync(userDataDir, { recursive: true });

    const encodeSecret = (obj) =>
      `go-keyring-base64:${Buffer.from(JSON.stringify(obj), 'utf8').toString('base64')}`;

    const aliceSecret = encodeSecret({
      id_token_email: 'alice@example.com',
      token: { refresh_token: 'rt-alice', access_token: 'at-alice' },
    });
    const bobSecret = encodeSecret({
      id_token_email: 'bob@example.com',
      token: { refresh_token: 'rt-bob', access_token: 'at-bob' },
    });

    const store = new Map([
      ['gemini::antigravity', aliceSecret],
      ['antigravity-hakimi-accounts::alice@example.com', aliceSecret],
      ['antigravity-hakimi-accounts::bob@example.com', bobSecret],
      ['antigravity-hakimi-accounts::spoofed@example.com', bobSecret], // intentional mismatch
    ]);
    let hasManyCalls = 0;
    let singleHasCalls = 0;
    let getCalls = 0;
    const kc = {
      has(svc, acc) {
        singleHasCalls++;
        return store.has(`${svc}::${acc}`);
      },
      hasMany(svc, accs) {
        hasManyCalls++;
        const out = {};
        for (const a of accs) out[a] = store.has(`${svc}::${a}`);
        return out;
      },
      get(svc, acc) {
        getCalls++;
        return store.get(`${svc}::${acc}`) || null;
      },
      set(svc, acc, val) {
        store.set(`${svc}::${acc}`, val);
        return true;
      },
      delete(svc, acc) {
        return store.delete(`${svc}::${acc}`);
      },
    };

    coldHelper.saveProfilesRegistry(
      {
        version: 1,
        profiles: [
          { id: 'alice@example.com', email: 'alice@example.com', label: '主力', tierName: 'Google AI Pro' },
          { id: 'bob@example.com', email: 'bob@example.com', label: '备用', tierName: 'Google AI Ultra 20x' },
          { id: 'spoofed@example.com', email: 'spoofed@example.com', label: '异常', tierName: '' },
        ],
      },
      { stateDir }
    );

    // 1. Remote SSH status uses batched hasMany on win32 with zero plaintext reads
    const remoteSt = switcher.getRemoteAccountsStatus({
      platform: 'win32',
      stateDir,
      keychain: kc,
      remoteHostId: 'a1b2c3d4e5f6',
      remoteLabel: 'dev-linux',
      currentEmail: 'alice@example.com',
      currentTierName: 'Google AI Pro',
    });
    assert.equal(remoteSt.ok, true);
    assert.equal(remoteSt.supported, true);
    assert.equal(remoteSt.scope, 'ssh');
    assert.equal(hasManyCalls, 1, 'Windows Remote SSH status must batch Vault existence checks via hasMany');
    assert.equal(singleHasCalls, 0);
    assert.equal(getCalls, 0, 'Remote SSH status refresh must not read plaintext secrets');
    assert.equal(remoteSt.profiles.filter((p) => p.vaultPresent).length, 3);

    // 2. Prepare Remote SSH switch payload unwraps Windows Credential Manager secret cleanly
    const prepOk = switcher.prepareRemoteSwitchAccountPayload(
      { targetId: 'bob@example.com', currentEmail: 'alice@example.com' },
      { platform: 'win32', stateDir, keychain: kc }
    );
    assert.equal(prepOk.ok, true);
    assert.ok(prepOk.tokenJsonB64);
    const decodedRemoteToken = JSON.parse(Buffer.from(prepOk.tokenJsonB64, 'base64').toString('utf8'));
    assert.equal(decodedRemoteToken.id_token_email, 'bob@example.com');
    assert.equal(decodedRemoteToken.token.refresh_token, 'rt-bob');

    // 3. Prepare Remote SSH switch aborts on VAULT_IDENTITY_MISMATCH
    const prepMismatch = switcher.prepareRemoteSwitchAccountPayload(
      { targetId: 'spoofed@example.com', currentEmail: 'alice@example.com' },
      { platform: 'win32', stateDir, keychain: kc }
    );
    assert.equal(prepMismatch.ok, false);
    assert.equal(prepMismatch.code, 'VAULT_IDENTITY_MISMATCH');

    // 4. syncRemoteHostOnboardingStorage writes into Windows %APPDATA%\Antigravity\app_storage.ssh-<hostId>.json
    const syncRes = switcher.syncRemoteHostOnboardingStorage(
      'a1b2c3d4e5f6',
      { username: 'bob@example.com', isGcpTos: 'false' },
      { platform: 'win32', homeDir, env: { APPDATA: appDataDir } }
    );
    assert.equal(syncRes.ok, true);
    assert.equal(syncRes.hostStoragePath, path.join(userDataDir, 'app_storage.ssh-a1b2c3d4e5f6.json'));
    const writtenHostStorage = JSON.parse(fs.readFileSync(syncRes.hostStoragePath, 'utf8'));
    assert.equal(writtenHostStorage['agy.onboarding.lastLoginUsername'], 'bob@example.com');

    // 5. Local Windows cold switch aborts on VAULT_IDENTITY_MISMATCH without mutating active slot,
    //    and cleanupAccountLocalResidue clears stale planStatus in token_usage_archive_v2.json
    const archivePath = path.join(agDir, 'token_usage_archive_v2.json');
    fs.writeFileSync(archivePath, JSON.stringify({ planStatus: { email: 'alice@example.com', tierName: 'Pro' }, daily: {} }), 'utf8');
    const hakimiDir = path.join(dir, 'Hakimi');
    fs.mkdirSync(hakimiDir, { recursive: true });
    fs.writeFileSync(path.join(hakimiDir, 'Antigravity.exe'), 'stub', 'utf8');

    const abortRes = coldHelper.executeColdAccountJob(
      {
        action: 'switch',
        targetId: 'spoofed@example.com',
        appBundlePath: hakimiDir,
        stateDir,
        homeDir,
        userDataDir,
        currentEmail: 'alice@example.com',
      },
      { platform: 'win32', keychain: kc, skipStop: true, relaunch: false, detectAgyCliImpl: () => [] }
    );
    assert.equal(abortRes.ok, false);
    assert.equal(abortRes.code, 'VAULT_IDENTITY_MISMATCH');
    assert.equal(store.get('gemini::antigravity'), aliceSecret, 'Active Windows credential must remain untouched on mismatch abort');

    const cleanRes = coldHelper.cleanupAccountLocalResidue({
      platform: 'win32',
      homeDir,
      userDataDir,
      agDir,
      onboardingTarget: { username: 'bob@example.com', isGcpTos: 'false' },
    });
    assert.equal(cleanRes.clearedArchivePlanStatus, true);
    assert.equal(JSON.parse(fs.readFileSync(archivePath, 'utf8')).planStatus, null);
  });
});
