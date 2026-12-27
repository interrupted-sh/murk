#!/usr/bin/env node
// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

"use strict";

// Decide whether a bot's dependency update may merge without a human reading
// it. Both workflows that auto-merge use it, each from the base branch:
//
//   .github/workflows/dependabot-automerge.yaml (Dependabot PRs)
//     node scripts/automerge-policy.cjs
//     Reads UPDATED_DEPENDENCIES (dependabot/fetch-metadata's
//     updated-dependencies-json) and appends automerge=true|false to
//     $GITHUB_OUTPUT. Only an update in which every dependency is a
//     semver-patch bump qualifies. fetch-metadata's own update-type output is
//     not enough for a grouped PR: it reports the highest known type and skips
//     a dependency whose type it could not tell.
//
//   .github/workflows/advisories.yaml (lockfile-only RustSec fixes)
//     node scripts/automerge-policy.cjs --lockfiles OLD NEW [OLD NEW]...
//     Compares each pair of Cargo.lock files. Exits 0 if the update may merge,
//     10 if it must wait for review, anything else on error.
//     Each NEW comes from a job that ran the updated crates' build scripts,
//     so it is read strictly: only lines Cargo writes, every new or changed
//     crate from crates.io with a checksum, no source changed, the same
//     checksum for a crate version both lockfiles have, no workspace crate
//     added, dropped or changed, and no crate moved down or to a
//     pre-release. Anything else waits for review.
//
// Either way, an update that touches a dependency murk's security rests on
// waits for review: encryption, signing, hashing, randomness, key encoding,
// secret handling in memory, TLS for key fetches, the parsers that read the
// untrusted vault file, and the MCP server agents talk to. A compromised
// release of one of those would otherwise reach main, and the next release,
// unread. CI only blocks known advisories.

const fs = require("node:fs");

const HOLD = 10;

const NEEDS_REVIEW = [
  /^age(-|$)/, // age, age-core, age-plugin
  /^ssh-/, // ssh-key, ssh-encoding, ssh-cipher
  /^(ed|x|curve)25519/, // ed25519, ed25519-dalek, x25519-dalek, curve25519-dalek
  /^(ml-kem|kem|hpke|hybrid-array|generic-array|cpufeatures)$/,
  /^(chacha20(poly1305)?|poly1305|salsa20|aead|cipher|aes(-gcm)?|ctr|cbc|blowfish|block-padding|inout)$/,
  /^(ghash|polyval|universal-hash|opaque-debug)$/,
  /^(blake3|sha1|sha2|sha3|keccak|digest|block-buffer|hmac|hkdf|scrypt|pbkdf2|bcrypt-pbkdf|signature)$/,
  /^(rsa|p256|elliptic-curve|crypto-bigint|crypto-common|der|spki|pkcs1|pkcs8|pem-rfc7468|base16ct|base64ct|const-oid)$/,
  /^(fiat-crypto|ff|group|sec1|primeorder|num-bigint-dig)$/,
  /^(rand|rand_core|rand_chacha|ppv-lite86|getrandom)$/,
  /^(subtle|zeroize|zeroize_derive|secrecy|constant_time_eq|bip39|bitcoin_hashes|bech32)$/,
  /^(ring|untrusted|rustls|rustls-pki-types|rustls-webpki|webpki-roots|ureq|ureq-proto)$/,
  /^(rpassword|pinentry)$/, // read secrets and passphrases
  /^serde(_core|_derive|_json)?$/,
  /^rmcp(-|$)/, // rmcp, rmcp-macros
];

function needsReview(name) {
  return NEEDS_REVIEW.some((re) => re.test(name));
}

// held(names) -> the names that need a human review.
const held = (names) => names.filter(needsReview);

// Dependabot directories whose updates always wait for review. The bb
// plugin's check (.github/workflows/bb-plugin.yaml) is not required by branch
// protection, so auto-merge would not wait for it.
const REVIEW_DIRECTORIES = ["/integrations/bb"];

const inReviewDirectory = (d) => REVIEW_DIRECTORIES.includes((d.directory || "").replace(/\/+$/, ""));

// decide(dependencies) -> { automerge, reason } for Dependabot, where
// dependencies is fetch-metadata's list of { dependencyName, updateType,
// directory }. A dependency updated in several directories appears once per
// directory.
function decide(dependencies) {
  if (!Array.isArray(dependencies) || dependencies.length === 0) {
    return { automerge: false, reason: "no dependencies reported; needs review" };
  }
  const inDirectory = dependencies.filter(inReviewDirectory);
  if (inDirectory.length) {
    const list = [...new Set(inDirectory.map((d) => `${d.dependencyName || "unnamed"} in ${d.directory}`))];
    return { automerge: false, reason: `update in a directory without a required check, needs review: ${list.join(", ")}` };
  }
  const notPatch = dependencies.filter((d) => d.updateType !== "version-update:semver-patch");
  if (notPatch.length) {
    const list = notPatch.map((d) => `${d.dependencyName || "unnamed"} (${d.updateType || "unknown update type"})`);
    return { automerge: false, reason: `not a patch update, needs review: ${list.join(", ")}` };
  }
  const names = [...new Set(dependencies.map((d) => (d.dependencyName || "").trim()))];
  if (names.includes("")) {
    return { automerge: false, reason: "unnamed dependency; needs review" };
  }
  const h = held(names);
  if (h.length) {
    return { automerge: false, reason: `security-relevant dependency needs review: ${h.join(", ")}` };
  }
  return { automerge: true, reason: `patch update of ${names.join(", ")}` };
}

// parseDependencies(json) -> the list decide() takes, or null if unreadable.
function parseDependencies(json) {
  try {
    return JSON.parse(json);
  } catch {
    return null;
  }
}

const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index";

// parseLock(text) -> [{ name, version, source, checksum }]. Throws on any line
// Cargo does not write in a version 4 lockfile, so nothing can hide from the
// checks below in a form they do not read.
function parseLock(text) {
  const pkgs = [];
  let pkg = null;
  let inDeps = false;
  text.split("\n").forEach((line, i) => {
    const bad = () => {
      throw new Error(`line ${i + 1} is not one Cargo writes: ${JSON.stringify(line.slice(0, 80))}`);
    };
    if (inDeps) {
      if (line === "]") inDeps = false;
      else if (!/^ "[^"\\]+",$/.test(line)) bad();
      return;
    }
    if (line === "" || (!pkg && (/^#( .*)?$/.test(line) || /^version = \d+$/.test(line)))) return;
    if (line === "[[package]]") {
      pkg = { name: "", version: "", source: "", checksum: "" };
      pkgs.push(pkg);
      return;
    }
    const m = pkg && line.match(/^(name|version|source|checksum) = "([^"\\]*)"$/);
    if (m && !pkg[m[1]]) {
      pkg[m[1]] = m[2];
      return;
    }
    if (pkg && line === "dependencies = [") {
      inDeps = true;
      return;
    }
    bad();
  });
  if (inDeps) throw new Error("unterminated dependencies list");
  for (const p of pkgs) if (!p.name || !p.version) throw new Error("package without a name or version");
  return pkgs;
}

// lockIssues(oldText, newText) -> reasons the new lockfile must wait for review.
function lockIssues(oldText, newText) {
  let before;
  let after;
  try {
    before = parseLock(oldText);
    after = parseLock(newText);
  } catch (e) {
    return [`unreadable lockfile: ${e.message}`];
  }
  const key = (p) => `${p.name} ${p.version} ${p.source}`;
  const oldSums = new Map(before.map((p) => [key(p), p.checksum]));
  const issues = [];
  for (const p of after) {
    const known = oldSums.has(key(p)) && oldSums.get(key(p)) === p.checksum;
    if (p.source && p.source !== CRATES_IO && !known) issues.push(`${p.name} ${p.version} from ${p.source}`);
    if (p.source === CRATES_IO && !/^[0-9a-f]{64}$/.test(p.checksum)) issues.push(`${p.name} ${p.version} without a checksum`);
    if (oldSums.has(key(p)) && !known) issues.push(`${p.name} ${p.version} with a changed checksum`);
  }
  const local = (pkgs) => pkgs.filter((p) => !p.source).map(key).sort().join(", ");
  if (local(before) !== local(after)) issues.push(`workspace crates changed: ${local(after)}`);
  // A fix only moves crates up to releases. A new version that is a
  // pre-release waits for review. Otherwise it is compared within its
  // compatible line (same major, or same 0.minor), so a fix may patch two
  // lines of one crate at once: it waits if it is below a version of its line
  // that it replaces, or, when it replaces none, below every version the
  // crate had.
  const versions = (pkgs, name) => pkgs.filter((p) => p.name === name).map((p) => p.version);
  for (const name of new Set(after.map((p) => p.name))) {
    const [was, now] = [versions(before, name), versions(after, name)];
    const added = now.filter((v) => !was.includes(v));
    const removed = was.filter((v) => !now.includes(v));
    const down = (v) => {
      const same = removed.filter((r) => compatLine(r) === compatLine(v));
      return same.length ? same.some((r) => versionBelow(v, r)) : was.length > 0 && was.every((r) => versionBelow(v, r));
    };
    if (added.some((v) => v.split("+")[0].includes("-"))) issues.push(`${name} goes to a pre-release`);
    else if (added.some(down)) issues.push(`${name} goes down`);
  }
  return issues;
}

// compatLine(v) -> the semver-compatible line of release v: "1" for 1.y.z,
// "0.3" for 0.3.z, "0.0.4" for 0.0.4.
function compatLine(v) {
  const [major, minor, patch] = v.split(/[-+]/)[0].split(".").map(Number);
  if (major > 0) return `${major}`;
  return minor > 0 ? `0.${minor}` : `0.0.${patch}`;
}

// versionBelow(a, b) -> whether release a sorts below release b, by major,
// minor and patch. Pre-releases are held before they get here.
function versionBelow(a, b) {
  const core = (v) => v.split(/[-+]/)[0].split(".").map(Number);
  const [x, y] = [core(a), core(b)];
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return x[i] < y[i];
  }
  return false;
}

// lockPackages(text) -> Map of package name to its sorted "version source
// checksum" list.
function lockPackages(text) {
  const pkgs = new Map();
  for (const p of parseLock(text)) {
    pkgs.set(p.name, [...(pkgs.get(p.name) || []), `${p.version} ${p.source} ${p.checksum}`].sort());
  }
  return pkgs;
}

// changedCrates(oldText, newText) -> names added, removed or changed.
function changedCrates(oldText, newText) {
  const before = lockPackages(oldText);
  const after = lockPackages(newText);
  const names = new Set([...before.keys(), ...after.keys()]);
  return [...names]
    .filter((n) => JSON.stringify(before.get(n)) !== JSON.stringify(after.get(n)))
    .sort();
}

function selfTest() {
  let ok = true;
  const check = (label, got, want) => {
    if (got !== want) {
      console.error(`self-test FAIL: ${label} -> ${got}, want ${want}`);
      ok = false;
    }
  };

  const patch = "version-update:semver-patch";
  const minor = "version-update:semver-minor";
  // deps(type, "a, b") -> one dependency per name, all of the given type.
  const deps = (type, names) =>
    names
      .split(",")
      .map((n) => n.trim())
      .filter(Boolean)
      .map((dependencyName) => ({ dependencyName, updateType: type }));
  const dependabot = [
    // [label, dependencies, expected automerge]
    ["clap", deps(patch, "clap"), true],
    ["clap, colored", deps(patch, "clap, colored"), true],
    ["actions/checkout", deps(patch, "actions/checkout"), true],
    ["tempfile,walkdir", deps(patch, "tempfile,walkdir"), true],
    ["sharded-slab", deps(patch, "sharded-slab"), true],
    ...[
      "age", "age-core", "blake3", "ed25519-dalek", "x25519-dalek", "curve25519-dalek", "ml-kem", "kem",
      "ghash", "polyval", "keccak", "hpke", "fiat-crypto", "rpassword", "ssh-key", "chacha20poly1305",
      "sha2", "rand_core", "zeroize", "serde_json", "rmcp", "rustls-webpki",
    ].map((n) => [n, deps(patch, n), false]),
    ["clap, age", deps(patch, "clap, age"), false],
    ["nothing", [], false],
    ["minor clap", deps(minor, "clap"), false],
    ["major clap", deps("version-update:semver-major", "clap"), false],
    ["untyped clap", deps("", "clap"), false],
    ["unnamed", deps(patch, "clap").concat([{ dependencyName: "", updateType: patch }]), false],
    ["not a list", null, false],
    // One crate bumped in / and /fuzz: fetch-metadata lists it per directory.
    ["libc in two directories", deps(patch, "libc, libc"), true],
    ["rmcp in two directories", deps(patch, "rmcp, rmcp"), false],
    // Grouped Actions PRs: every dependency must qualify, not just the highest.
    ["actions group, all patch", deps(patch, "actions/setup-python, astral-sh/setup-uv"), true],
    ["actions group, one minor", deps(patch, "astral-sh/setup-uv").concat(deps(minor, "actions/setup-python")), false],
    ["actions group, one untyped", deps(patch, "astral-sh/setup-uv").concat(deps("", "dtolnay/rust-toolchain")), false],
    // The bb plugin's npm tree waits for review: its check is not required.
    ["bb plugin patch", deps(patch, "zod").map((d) => ({ ...d, directory: "/integrations/bb" })), false],
    ["bb plugin patch, trailing slash", deps(patch, "zod").map((d) => ({ ...d, directory: "/integrations/bb/" })), false],
    ["docs-site patch", deps(patch, "astro").map((d) => ({ ...d, directory: "/docs-site" })), true],
    ["root and bb plugin", deps(patch, "clap").concat(deps(patch, "zod").map((d) => ({ ...d, directory: "/integrations/bb" }))), false],
  ];
  for (const [label, list, want] of dependabot) {
    check(`dependabot ${label}`, decide(list).automerge, want);
  }
  check("parse fetch-metadata output", decide(parseDependencies(JSON.stringify(deps(patch, "clap")))).automerge, true);
  check("parse empty output", decide(parseDependencies("")).automerge, false);

  const sum = (s) => require("node:crypto").createHash("sha256").update(s).digest("hex");
  const pkg = (name, version, source = CRATES_IO, checksum = sum(`${name}@${version}`)) =>
    `[[package]]\nname = "${name}"\nversion = "${version}"\n` +
    (source ? `source = "${source}"\n` : "") +
    (checksum && source ? `checksum = "${checksum}"\n` : "");
  const lock = (...pkgs) => "# This file is automatically @generated by Cargo.\nversion = 4\n\n" + pkgs.map(([n, v]) => pkg(n, v)).join("\n");
  const base = lock(["clap", "4.6.1"], ["keccak", "0.1.5"], ["tempfile", "3.27.0"]);
  const lockfiles = [
    // [label, new lockfile, expected changed crates, expected held]
    ["clap bump", lock(["clap", "4.6.2"], ["keccak", "0.1.5"], ["tempfile", "3.27.0"]), "clap", ""],
    ["keccak bump", lock(["clap", "4.6.1"], ["keccak", "0.1.6"], ["tempfile", "3.27.0"]), "keccak", "keccak"],
    ["ghash added", lock(["clap", "4.6.1"], ["ghash", "0.5.1"], ["keccak", "0.1.5"], ["tempfile", "3.27.0"]), "ghash", "ghash"],
    ["second ml-kem copy", lock(["clap", "4.6.1"], ["keccak", "0.1.5"], ["ml-kem", "0.2.1"], ["ml-kem", "0.3.0"], ["tempfile", "3.27.0"]), "ml-kem", "ml-kem"],
    ["tempfile removed", lock(["clap", "4.6.1"], ["keccak", "0.1.5"]), "tempfile", ""],
    ["unchanged", base, "", ""],
  ];
  // Two lines of one crate: both patched at once may merge; one going down
  // waits.
  const twoLines = lock(["clap", "4.6.1"], ["rand_core", "0.6.4"], ["rand_core", "0.9.3"]);
  check("lockfile both lines patched: strict",
    lockIssues(twoLines, lock(["clap", "4.6.1"], ["rand_core", "0.6.5"], ["rand_core", "0.9.4"])).length, 0);
  check("lockfile one line down: waits for review",
    lockIssues(twoLines, lock(["clap", "4.6.1"], ["rand_core", "0.6.5"], ["rand_core", "0.9.2"])).length > 0, true);
  for (const [label, next, wantChanged, wantHeld] of lockfiles) {
    const changed = changedCrates(base, next);
    check(`lockfile ${label}: changed`, changed.join(","), wantChanged);
    check(`lockfile ${label}: held`, held(changed).join(","), wantHeld);
    check(`lockfile ${label}: strict`, lockIssues(base, next).length, 0);
  }
  const git = "git+https://github.com/x/clap?rev=1#0123456789abcdef";
  const strict = [
    // [label, new lockfile] — each must wait for review
    ["git source", base.replace(/(name = "clap"\nversion = "4.6.1"\n)source = "[^"]*"\nchecksum = "[^"]*"\n/, `$1source = "${git}"\n`)],
    ["other registry", base.replace(/(name = "clap"[^[]*source = ")[^"]*/, "$1registry+https://example.com/index")],
    ["changed checksum", base.replace(sum("clap@4.6.1"), sum("evil"))],
    ["no checksum", base.replace(`checksum = "${sum("clap@4.6.1")}"\n`, "")],
    ["new workspace crate", `${base}\n${pkg("evil", "0.1.0", "")}`],
    ["patch table", `${base}\n[[patch.unused]]\nname = "clap"\nversion = "9.9.9"\n`],
    ["second source line", base.replace(/(name = "clap"\n)/, `$1source = "${git}"\n`)],
    ["loose spacing", base.replace('source = "', 'source  = "')],
    ["clap goes down", lock(["clap", "4.6.0"], ["keccak", "0.1.5"], ["tempfile", "3.27.0"])],
    ["tempfile to a pre-release", lock(["clap", "4.6.1"], ["keccak", "0.1.5"], ["tempfile", "3.27.0-rc.1"])],
    ["clap to a later pre-release", lock(["clap", "4.7.0-rc.2"], ["keccak", "0.1.5"], ["tempfile", "3.27.0"])],
  ];
  for (const [label, next] of strict) {
    check(`lockfile ${label}: waits for review`, lockIssues(base, next).length > 0, true);
  }

  if (!ok) process.exit(1);
  console.log(`self-test OK (${dependabot.length} Dependabot cases, ${lockfiles.length + strict.length + 2} lockfile cases)`);
}

function lockfileMode(paths) {
  if (paths.length === 0 || paths.length % 2 !== 0) {
    console.error("usage: automerge-policy.cjs --lockfiles OLD NEW [OLD NEW]...");
    process.exit(2);
  }
  const changed = new Set();
  const issues = [];
  for (let i = 0; i < paths.length; i += 2) {
    const [oldText, newText] = [fs.readFileSync(paths[i], "utf8"), fs.readFileSync(paths[i + 1], "utf8")];
    const found = lockIssues(oldText, newText);
    issues.push(...found.map((s) => `${paths[i + 1]}: ${s}`));
    if (found.length) continue;
    for (const n of changedCrates(oldText, newText)) changed.add(n);
  }
  if (issues.length) {
    console.log(`no auto-merge: lockfile needs review: ${issues.join("; ")}`);
    process.exit(HOLD);
  }
  const h = held([...changed]);
  if (h.length) {
    console.log(`no auto-merge: security-relevant dependency needs review: ${h.join(", ")}`);
    process.exit(HOLD);
  }
  console.log(`auto-merge: lockfile update of ${[...changed].join(", ") || "nothing"}`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes("--self-test")) {
    selfTest();
    return;
  }
  if (args[0] === "--lockfiles") {
    lockfileMode(args.slice(1));
    return;
  }
  const { automerge, reason } = decide(parseDependencies(process.env.UPDATED_DEPENDENCIES || ""));
  console.log(`${automerge ? "auto-merge" : "no auto-merge"}: ${reason}`);
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `automerge=${automerge}\n`);
  }
}

main();
