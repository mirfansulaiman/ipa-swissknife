'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const explorer = require('../src/explorer');
const { tmpDir, hasClang, buildFixtureApp, zipDir } = require('./helpers');

const skip = hasClang ? false : 'needs macOS with clang';

function buildFixtureIpa() {
  const root = tmpDir('ipaswissknife-explorer-src-');
  const app = buildFixtureApp(root);
  fs.writeFileSync(path.join(app, 'notes.txt'), 'hello from the fixture app\n');
  fs.writeFileSync(path.join(app, 'config.json'), '{"ok":true}');
  fs.mkdirSync(path.join(app, 'Resources'));
  fs.writeFileSync(path.join(app, 'Resources', 'icon.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0, 0, 0]));
  const ipaFile = path.join(root, 'fixture.ipa');
  zipDir(root, ipaFile);
  return ipaFile;
}

test('explorer: categoryOf classifies libraries, resources, and everything else', () => {
  assert.equal(explorer.categoryOf('Payload/App.app/Frameworks/libfixture.dylib'), 'lib');
  assert.equal(explorer.categoryOf('Payload/App.app/PlugIns/Share.appex/Share'), 'lib');
  assert.equal(explorer.categoryOf('Payload/App.app/Info.plist'), 'resource');
  assert.equal(explorer.categoryOf('Payload/App.app/Resources/icon.png'), 'resource');
  assert.equal(explorer.categoryOf('Payload/App.app/Fixture'), 'other');
});

test('explorer: open + listTree reports accurate counts and sorted entries', { skip }, async () => {
  const ipaFile = buildFixtureIpa();
  const root = await explorer.open(ipaFile);
  try {
    const { entries, counts } = explorer.listTree(root);
    assert.ok(counts.total > 0);
    assert.equal(counts.lib, 1, 'libfixture.dylib');
    assert.ok(counts.resource >= 3, 'Info.plist, config.json, icon.png');
    const sorted = entries.map((e) => e.path);
    assert.deepEqual(sorted, [...sorted].sort((a, b) => a.localeCompare(b)));
  } finally {
    explorer.close(root);
  }
});

test('explorer: read detects plist, json, text and binary content', { skip }, async () => {
  const ipaFile = buildFixtureIpa();
  const root = await explorer.open(ipaFile);
  try {
    const plistRes = await explorer.read(root, 'Payload/Fixture.app/Info.plist');
    assert.equal(plistRes.kind, 'plist');
    assert.equal(plistRes.data.CFBundleIdentifier, 'com.example.fixture');

    const jsonRes = await explorer.read(root, 'Payload/Fixture.app/config.json');
    assert.equal(jsonRes.kind, 'json');
    assert.deepEqual(JSON.parse(jsonRes.text), { ok: true });

    const textRes = await explorer.read(root, 'Payload/Fixture.app/notes.txt');
    assert.equal(textRes.kind, 'text');
    assert.match(textRes.text, /hello from the fixture app/);

    const binRes = await explorer.read(root, 'Payload/Fixture.app/Fixture');
    assert.equal(binRes.kind, 'binary');
    assert.ok(binRes.size > 0);
  } finally {
    explorer.close(root);
  }
});

test('explorer: read refuses a path that escapes the opened .ipa', { skip }, async () => {
  const ipaFile = buildFixtureIpa();
  const root = await explorer.open(ipaFile);
  try {
    await assert.rejects(explorer.read(root, '../../../etc/passwd'), (e) => e.code === 'UNSAFE_PATH');
  } finally {
    explorer.close(root);
  }
});

test('explorer: write round-trips json and xml plist content', { skip }, async () => {
  const ipaFile = buildFixtureIpa();
  const root = await explorer.open(ipaFile);
  try {
    await explorer.write(root, 'Payload/Fixture.app/config.json', '{"ok":false,"n":2}');
    const after = await explorer.read(root, 'Payload/Fixture.app/config.json');
    assert.deepEqual(JSON.parse(after.text), { ok: false, n: 2 });

    const before = await explorer.read(root, 'Payload/Fixture.app/Info.plist');
    const edited = { ...before.data, CFBundleShortVersionString: '9.9.9' };
    await explorer.write(root, 'Payload/Fixture.app/Info.plist', JSON.stringify(edited));
    const reread = await explorer.read(root, 'Payload/Fixture.app/Info.plist');
    assert.equal(reread.data.CFBundleShortVersionString, '9.9.9');
    assert.equal(reread.data.CFBundleIdentifier, 'com.example.fixture');
  } finally {
    explorer.close(root);
  }
});

test('explorer: write rejects invalid JSON instead of corrupting the file', { skip }, async () => {
  const ipaFile = buildFixtureIpa();
  const root = await explorer.open(ipaFile);
  try {
    await assert.rejects(explorer.write(root, 'Payload/Fixture.app/config.json', '{not json'), (e) => e.code === 'INVALID_JSON');
    const untouched = await explorer.read(root, 'Payload/Fixture.app/config.json');
    assert.deepEqual(JSON.parse(untouched.text), { ok: true });
  } finally {
    explorer.close(root);
  }
});

test('explorer: deleteEntry and addEntry modify the tree', { skip }, async () => {
  const ipaFile = buildFixtureIpa();
  const root = await explorer.open(ipaFile);
  try {
    explorer.deleteEntry(root, 'Payload/Fixture.app/notes.txt');
    assert.ok(!fs.existsSync(path.join(root, 'Payload/Fixture.app/notes.txt')));

    const srcDir = tmpDir('ipaswissknife-explorer-add-');
    const srcFile = path.join(srcDir, 'extra.txt');
    fs.writeFileSync(srcFile, 'added later\n');
    const relPath = explorer.addEntry(root, 'Payload/Fixture.app', srcFile);
    assert.equal(relPath, 'Payload/Fixture.app/extra.txt');
    assert.equal(fs.readFileSync(path.join(root, relPath), 'utf8'), 'added later\n');
  } finally {
    explorer.close(root);
  }
});

test('explorer: read detects a SQLite database by content, not extension, and previews tables', { skip }, async () => {
  const root = tmpDir('ipaswissknife-explorer-src-');
  const app = buildFixtureApp(root);
  const dbFile = path.join(app, 'cache.db');
  execFileSync('sqlite3', [dbFile, 'CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items(name) VALUES ("a"), ("b");']);
  const ipaFile = path.join(root, 'fixture.ipa');
  zipDir(root, ipaFile);

  const extracted = await explorer.open(ipaFile);
  try {
    const res = await explorer.read(extracted, 'Payload/Fixture.app/cache.db');
    assert.equal(res.kind, 'sqlite');
    assert.equal(res.tables.length, 1);
    assert.equal(res.tables[0].name, 'items');
    assert.deepEqual(res.tables[0].columns.map((c) => c.name), ['id', 'name']);
    assert.equal(res.tables[0].rows.length, 2);
  } finally {
    explorer.close(extracted);
  }
});

test('explorer: a hostile SQLite database cannot run code through views, and table names keep their spaces', { skip }, async () => {
  const root = tmpDir('ipaswissknife-explorer-src-');
  const app = buildFixtureApp(root);
  const dbFile = path.join(app, 'hostile.db');
  const marker = path.join(root, 'written-by-view.txt');
  execFileSync('sqlite3', [dbFile, [
    'CREATE TABLE "my items"(id INTEGER);',
    'INSERT INTO "my items" VALUES (1);',
    `CREATE VIEW writer AS SELECT writefile('${marker}', 'x') AS w;`,
    'CREATE VIEW endless AS WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) SELECT n FROM c;',
  ].join(' ')]);
  const ipaFile = path.join(root, 'fixture.ipa');
  zipDir(root, ipaFile);

  const extracted = await explorer.open(ipaFile);
  try {
    const res = await explorer.read(extracted, 'Payload/Fixture.app/hostile.db');
    assert.deepEqual(res.tables.map((t) => t.name), ['my items'], 'only real tables are previewed, never views');
    assert.equal(res.tables[0].rows.length, 1);
    assert.equal(fs.existsSync(marker), false);
  } finally {
    explorer.close(extracted);
  }
});

test('explorer: repackage produces a valid, re-extractable .ipa after edits', { skip }, async () => {
  const ipaFile = buildFixtureIpa();
  const root = await explorer.open(ipaFile);
  const outDir = tmpDir('ipaswissknife-explorer-out-');
  try {
    await explorer.write(root, 'Payload/Fixture.app/config.json', '{"ok":false}');
    const outFile = await explorer.repackage(root, outDir, 'fixture');
    assert.ok(fs.existsSync(outFile));

    const checkDir = tmpDir('ipaswissknife-explorer-check-');
    execFileSync('unzip', ['-q', outFile, '-d', checkDir]);
    const content = fs.readFileSync(path.join(checkDir, 'Payload/Fixture.app/config.json'), 'utf8');
    assert.deepEqual(JSON.parse(content), { ok: false });
  } finally {
    explorer.close(root);
  }
});
