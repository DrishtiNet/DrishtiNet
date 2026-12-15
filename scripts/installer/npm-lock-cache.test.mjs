// [INPUT]: Uses synthetic v3 locks, local npm tarballs and in-memory HTTP responses.
// [OUTPUT]: Verifies native filtering, cache errors, archive admission and clean offline installation.
// [POS]: Runs the installer dependency preflight without contacting a package registry.
// [PROTOCOL]: Update this header on change, then check AGENTS.md

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { auditCache, downloadArchive, readLockedArchives } from "./npm-lock-cache.mjs";

const name = "drishtinet-cache-fixture";
const fixtureLockPath = `node_modules/${name}`;
const version = "1.0.0";
const tarball = `${name}-${version}.tgz`;
const resolved = `https://registry.npmjs.org/${name}/-/${tarball}`;
const integrityOf = bytes => `sha512-${createHash("sha512").update(bytes).digest("base64")}`;

async function writeFixtureLock(directory, entries) {
  const fixtureRoot = { name: "drishtinet-cache-root", version, dependencies: { [name]: version } };
  const packages = { "": fixtureRoot, ...entries };
  const lock = { ...fixtureRoot, lockfileVersion: 3, requires: true, packages };
  const lockfile = join(directory, "package-lock.json");
  await writeFile(join(directory, "package.json"), JSON.stringify(fixtureRoot));
  await writeFile(lockfile, JSON.stringify(lock));
  return lockfile;
}

test("admits exact lock URLs and omits inapplicable and bundled packages", async t => {
  const fixture = await mkdtemp(join(tmpdir(), "drishtinet-lock-test-"));
  t.after(() => rm(fixture, { force: true, recursive: true }));
  const integrity = integrityOf("example");
  const entry = { version, resolved, integrity };
  const lockfile = await writeFixtureLock(fixture, {
    [fixtureLockPath]: entry,
    "node_modules/other-platform": { os: [`!${process.platform}`] },
    [`${fixtureLockPath}/node_modules/bundled`]: { inBundle: true },
  });
  const { records } = await readLockedArchives(lockfile);
  assert.deepEqual(records, [{ lockPath: fixtureLockPath, name, version, resolved, integrity }]);
  await writeFixtureLock(fixture, { [fixtureLockPath]: { ...entry, resolved: `${resolved}?redirect=1` } });
  await assert.rejects(readLockedArchives(lockfile), /Unsupported registry archive record/);
  await writeFixtureLock(fixture, { [fixtureLockPath]: { ...entry, resolved: resolved.replace("registry.npmjs.org", "mirror.invalid") } });
  await assert.rejects(readLockedArchives(lockfile), /Unsupported registry archive record/);
});

test("requires applicable optional archives and reports missing and corrupt bytes via the CLI", async t => {
  const fixture = await mkdtemp(join(tmpdir(), "drishtinet-lock-platform-"));
  t.after(() => rm(fixture, { force: true, recursive: true }));
  const cache = join(fixture, "cache");
  const integrity = integrityOf("expected cache content");
  const entry = { version, resolved, integrity, optional: true, os: [process.platform], cpu: [process.arch] };
  const lockfile = await writeFixtureLock(fixture, {
    [fixtureLockPath]: entry,
    "node_modules/other-cpu": { optional: true, cpu: [`!${process.arch}`] },
    "node_modules/other-os": { optional: true, os: [process.platform === "linux" ? "win32" : "linux"] },
  });
  const verify = expected => {
    const result = spawnSync(process.execPath, [
      join(import.meta.dirname, "npm-lock-cache.mjs"), "verify", lockfile, cache,
    ], { encoding: "utf8" });
    assert.equal(result.status, 1, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.checkedRecords, 1);
    assert.equal(report.verifiedRecords, 0);
    assert.deepEqual(report.unavailable.map(row => [row.lockPath, row.status]), [[fixtureLockPath, expected]]);
  };
  verify("missing");
  const digest = createHash("sha512").update("expected cache content").digest("hex");
  const dir = join(cache, "_cacache", "content-v2", "sha512", digest.slice(0, 2), digest.slice(2, 4));
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, digest.slice(4)), "corrupt");
  verify("integrity_mismatch");
});

test("verifies the acquired bytes without following redirects", async t => {
  const fixture = await mkdtemp(join(tmpdir(), "drishtinet-lock-download-"));
  t.after(() => rm(fixture, { force: true, recursive: true }));
  const record = { name, version, resolved, integrity: integrityOf("expected archive") };
  const mock = t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, resolved);
    assert.equal(options.redirect, "error");
    assert.equal(options.credentials, "omit");
    return new Response("expected archive");
  });
  const destination = join(fixture, "verified.tgz");
  await downloadArchive(record, destination);
  assert.equal(await readFile(destination, "utf8"), "expected archive");
  mock.mock.mockImplementation(async () => new Response("different archive"));
  await assert.rejects(downloadArchive(record, join(fixture, "altered.tgz")), /SHA-512 integrity mismatch/);
});

test("checks actual cache bytes and npm ci installs the verified archive offline without scripts", async t => {
  const fixture = await mkdtemp(join(tmpdir(), "drishtinet-lock-install-"));
  t.after(() => rm(fixture, { force: true, recursive: true }));
  const packageDir = join(fixture, "package");
  const installDir = join(fixture, "install");
  const cache = join(fixture, "cache");
  await mkdir(packageDir);
  await mkdir(installDir);
  await writeFile(join(packageDir, "package.json"), JSON.stringify({ name, version, scripts: { install: "exit 29" } }));
  const npm = (args, cwd) => execFileSync("npm", [...args, "--offline", "--ignore-scripts", "--no-audit", "--no-fund", "--cache", cache], { cwd });
  execFileSync("npm", ["pack", "--silent", "--offline", "--ignore-scripts", "--cache", join(fixture, "pack-cache")], { cwd: packageDir });
  const tarballPath = join(packageDir, tarball);
  const archive = await readFile(tarballPath);
  const integrity = integrityOf(archive);
  const lockfile = await writeFixtureLock(installDir, { [fixtureLockPath]: { version, resolved, integrity, hasInstallScript: true } });
  const { records } = await readLockedArchives(lockfile);
  assert.deepEqual((await auditCache(cache, records)).map(record => record.status), ["missing"]);
  npm(["cache", "add", tarballPath], fixture);
  assert.deepEqual(await auditCache(cache, records), []);
  npm(["ci", "--include=dev"], installDir);
  const installed = JSON.parse(await readFile(join(installDir, fixtureLockPath, "package.json")));
  assert.equal(installed.name, name);
  const digest = createHash("sha512").update(archive).digest("hex");
  await writeFile(join(cache, "_cacache", "content-v2", "sha512", digest.slice(0, 2), digest.slice(2, 4), digest.slice(4)), "bad archive");
  assert.deepEqual((await auditCache(cache, records)).map(record => record.status), ["integrity_mismatch"]);
});
