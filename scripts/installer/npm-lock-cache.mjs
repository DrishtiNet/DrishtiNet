#!/usr/bin/env node
// [INPUT]: Reads one npm v3 lockfile, the Linux, macOS or Windows host platform and an explicit npm cache directory.
// [OUTPUT]: Reports archive integrity and optionally seeds the cache from exact registry tarballs.
// [POS]: Installer dependency preflight. Acquisition and clean offline installation are separate steps.
// [PROTOCOL]: Update this header on change, then check AGENTS.md

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { fileURLToPath } from "node:url";

const REGISTRY = "https://registry.npmjs.org";
const CACHE_SCHEMA = ["_cacache", "content-v2", "sha512"];
const MAX_ARCHIVE_BYTES = 64 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 60_000;

function matchesPlatform(choices, current) {
  return !choices || (!choices.includes(`!${current}`) &&
    (choices.includes("any") || choices.includes(current) || choices.every(choice => choice.startsWith("!"))));
}

function archiveRecord(lockPath, entry) {
  const name = entry.name ?? lockPath.split("node_modules/").at(-1);
  const integrity = /^sha512-([A-Za-z0-9+/]{86}==)$/.exec(entry.integrity ?? "");
  const validName = /^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/.test(name);
  const validVersion = /^\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(entry.version);
  const basename = name.split("/").at(-1);
  const archiveUrl = `${REGISTRY}/${name}/-/${basename}-${entry.version}.tgz`;
  if (!integrity || !validName || !validVersion || entry.resolved !== archiveUrl) {
    throw new Error(`Unsupported registry archive record at ${lockPath}`);
  }
  const digest = Buffer.from(integrity[1], "base64");
  if (digest.toString("base64") !== integrity[1]) {
    throw new Error(`Invalid SHA-512 digest at ${lockPath}`);
  }
  return { lockPath, name, version: entry.version, resolved: archiveUrl, integrity: entry.integrity };
}

export async function readLockedArchives(lockfile) {
  const bytes = await readFile(lockfile);
  const lock = JSON.parse(bytes);
  if (lock.lockfileVersion !== 3 || !lock.packages || !lock.packages[""]) {
    throw new Error("Expected an npm v3 package-lock with a root package");
  }
  if (!["darwin", "win32", "linux"].includes(process.platform)) {
    throw new Error("Verify on Linux, macOS or Windows");
  }

  const records = [];
  for (const [lockPath, entry] of Object.entries(lock.packages)) {
    // The verified parent tarball carries bundled dependencies.
    if (!lockPath || entry.inBundle) continue;
    if (!matchesPlatform(entry.os, process.platform) || !matchesPlatform(entry.cpu, process.arch)) continue;
    records.push(archiveRecord(lockPath, entry));
  }
  return { lockfileSha256: createHash("sha256").update(bytes).digest("hex"), records };
}

async function archiveCacheStatus(cache, record) {
  const hexDigest = Buffer.from(record.integrity.slice("sha512-".length), "base64").toString("hex");
  const content = join(cache, ...CACHE_SCHEMA, hexDigest.slice(0, 2), hexDigest.slice(2, 4), hexDigest.slice(4));
  const hash = createHash("sha512");
  try {
    for await (const bytes of createReadStream(content)) hash.update(bytes);
  } catch (error) {
    if (error.code === "ENOENT") return "missing";
    throw error;
  }
  return hash.digest("hex") === hexDigest ? "verified" : "integrity_mismatch";
}

export async function auditCache(cache, records) {
  const unavailable = [];
  for (const record of records) {
    const status = await archiveCacheStatus(cache, record);
    if (status !== "verified") unavailable.push({ ...record, status });
  }
  return unavailable;
}

export async function downloadArchive(record, destination) {
  const response = await fetch(record.resolved, {
    redirect: "error",
    credentials: "omit",
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (response.status !== 200 || !response.body) {
    await response.body?.cancel();
    throw new Error(`Registry returned HTTP ${response.status} for ${record.name}@${record.version}`);
  }

  const hash = createHash("sha512");
  let receivedBytes = 0;
  const digestReader = new Transform({
    transform(chunk, _encoding, callback) {
      receivedBytes += chunk.length;
      if (receivedBytes > MAX_ARCHIVE_BYTES) {
        callback(new Error(`Archive exceeds the byte limit for ${record.name}@${record.version}`));
        return;
      }
      hash.update(chunk);
      callback(null, chunk);
    },
  });
  await pipeline(Readable.fromWeb(response.body), digestReader, createWriteStream(destination, { flags: "wx", mode: 0o600 }));
  if (`sha512-${hash.digest("base64")}` !== record.integrity) {
    throw new Error(`SHA-512 integrity mismatch for ${record.name}@${record.version}`);
  }
}

function addTarball(cache, filename) {
  const npmCache = spawnSync("npm", ["cache", "add", "--offline", "--ignore-scripts", "--no-audit", "--no-fund",
    "--cache", cache, filename], { stdio: ["ignore", "ignore", "inherit"] });
  if (npmCache.error) throw npmCache.error;
  if (npmCache.status !== 0) throw new Error(`npm cache add failed with status ${npmCache.status}`);
}

async function acquireMissing(cache, records) {
  const uniqueArchives = new Map(records.map(record => [record.integrity, record]));
  if (!uniqueArchives.size) return;
  if (process.platform !== "darwin") throw new Error("Run registry acquisition on the native macOS build host");
  await mkdir(cache, { recursive: true, mode: 0o700 });
  const scratch = await mkdtemp(join(tmpdir(), "drishtinet-npm-archives-"));
  try {
    let remaining = uniqueArchives.size;
    for (const record of uniqueArchives.values()) {
      const filename = join(scratch, `${remaining}.tgz`);
      await downloadArchive(record, filename);
      addTarball(cache, filename);
      await rm(filename);
      remaining -= 1;
    }
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}

async function run() {
  const [mode, lockfileArg, cacheArg] = process.argv.slice(2);
  if (!["verify", "acquire"].includes(mode) || !lockfileArg || !cacheArg || process.argv.length !== 5) {
    throw new Error("Usage: node scripts/installer/npm-lock-cache.mjs <verify|acquire> <package-lock.json> <npm-cache-dir>");
  }

  const lockfile = resolve(lockfileArg);
  const cache = resolve(cacheArg);
  const { records, lockfileSha256 } = await readLockedArchives(lockfile);
  let unavailable = await auditCache(cache, records);
  if (mode === "acquire") {
    await acquireMissing(cache, unavailable);
    unavailable = await auditCache(cache, records);
  }
  console.log(JSON.stringify({
    lockfileSha256,
    platform: process.platform,
    arch: process.arch,
    checkedRecords: records.length,
    verifiedRecords: records.length - unavailable.length,
    unavailable,
  }, null, 2));
  if (unavailable.length) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await run().catch(error => {
    console.error(`npm-lock-cache: ${error.message}`);
    process.exitCode = 2;
  });
}
