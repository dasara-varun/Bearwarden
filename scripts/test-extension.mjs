#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Offline checks for the built MV3 extension. Run `npm run build` in
// extension/ first. This validates the manifest and CSP, icon files, popup
// asset wiring, least-privilege permissions, content-script static safety,
// URL matching rules, and the storage wrapper. It does not launch a browser;
// the manual checklist lives in docs/extension.md.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ext = join(root, "extension");
const dist = join(ext, "dist");
let passed = 0;

function ok(label) {
	passed += 1;
	console.log(`ok ${passed} - ${label}`);
}

function read(path) {
	return readFileSync(path, "utf8");
}

function pngSize(path) {
	const bytes = readFileSync(path);
	assert.deepEqual([...bytes.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10], "PNG signature");
	return { width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20) };
}

function bundle(entry, outfile) {
	const esbuild = join(ext, "node_modules", "esbuild", "bin", "esbuild");
	execFileSync(
		esbuild,
		[join(ext, "src", entry), "--bundle", "--format=esm", "--platform=neutral", `--outfile=${outfile}`, "--log-level=silent"],
		{ cwd: root, stdio: "pipe" },
	);
	return import(pathToFileURL(outfile).href);
}

assert.ok(existsSync(dist), "extension/dist is missing; run npm run build in extension/ first");
const manifest = JSON.parse(read(join(dist, "manifest.json")));
assert.equal(manifest.manifest_version, 3);
assert.equal(manifest.name, "Bearwarden");
assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
assert.equal(manifest.action.default_popup, "popup.html");
assert.equal(manifest.offline_enabled, true);
ok("manifest is MV3 with a popup action and offline flag");

// Least privilege: no broad host permissions, no persistent content scripts.
// Autofill is injected only into the active tab on user action (activeTab).
assert.equal(manifest.host_permissions, undefined);
assert.equal(manifest.content_scripts, undefined);
assert.equal(manifest.web_accessible_resources, undefined);
for (const permission of ["storage", "unlimitedStorage", "activeTab", "scripting"]) {
	assert.ok(manifest.permissions.includes(permission), `missing permission ${permission}`);
}
for (const forbidden of ["tabs", "<all_urls>", "clipboardRead", "webRequest", "cookies", "history"]) {
	assert.ok(!manifest.permissions.includes(forbidden), `unexpected permission ${forbidden}`);
}
assert.deepEqual(manifest.optional_host_permissions, ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"]);
assert.ok(!manifest.optional_host_permissions.includes("<all_urls>"));
ok("permissions are least-privilege: activeTab + scripting, optional server origin permission only");

const csp = manifest.content_security_policy.extension_pages;
assert.match(csp, /script-src 'self' 'wasm-unsafe-eval'/);
assert.ok(!/unsafe-eval(?!\w)/.test(csp.replace("'wasm-unsafe-eval'", "")), "no broad unsafe-eval");
assert.ok(!/unsafe-inline/.test(csp), "no inline script/style allowance");
assert.match(csp, /object-src 'self'/);
ok("extension CSP allows same-origin scripts and WASM only");

for (const [size, file] of [
	[16, "icons/icon16.png"],
	[32, "icons/icon32.png"],
	[48, "icons/icon48.png"],
	[128, "icons/icon128.png"],
]) {
	const dims = pngSize(join(dist, file));
	assert.deepEqual(dims, { width: size, height: size });
	assert.ok(statSync(join(dist, file)).size > 200);
}
assert.equal(manifest.icons["128"], "icons/icon128.png");
assert.equal(manifest.action.default_icon["16"], "icons/icon16.png");
ok("all four PNG icon sizes exist with matching manifest entries");

const html = read(join(dist, "popup.html"));
assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), "no inline scripts in popup.html");
assert.ok(!/<script[^>]*src=["']https?:/i.test(html), "no remote scripts");
assert.ok(!/<link[^>]*href=["']https?:/i.test(html), "no remote stylesheets");
assert.ok(!/\son\w+=/i.test(html), "no inline event handlers");
const assetRefs = [...html.matchAll(/(?:src|href)="\.\/([^"]+)"/g)].map((match) => match[1]);
assert.ok(assetRefs.length >= 2, "popup references built JS and CSS assets");
for (const ref of assetRefs) {
	assert.ok(existsSync(join(dist, ref)), `missing popup asset ${ref}`);
}
const jsRef = assetRefs.find((ref) => ref.endsWith(".js"));
const cssRef = assetRefs.find((ref) => ref.endsWith(".css"));
assert.ok(jsRef && cssRef, "popup has both a script and stylesheet");
const js = read(join(dist, jsRef));
const css = read(join(dist, cssRef));
assert.ok(!/https?:\/\/(?!www\.w3\.org)/.test(html), "popup.html is fully local");
assert.ok(!/sourceMappingURL/.test(js), "no source map URLs in production bundle");
assert.ok(assetRefs.some((ref) => ref.endsWith(".js")));
const wasmAsset = [...js.matchAll(/(bearwarden_wasm_bg-[\w-]+\.wasm)/g)].map((m) => m[1]);
assert.ok(wasmAsset.length >= 1, "bundle references the compiled WASM core");
for (const file of new Set(wasmAsset)) {
	assert.ok(existsSync(join(dist, "assets", file)), `missing wasm asset ${file}`);
	assert.ok(statSync(join(dist, "assets", file)).size > 100_000);
}
assert.ok(css.length > 5_000, "popup CSS is present");
assert.ok(js.includes("openai") === false && js.includes("googleapis.com") === false, "no third-party services bundled");
ok("popup.html has only local assets, no inline script, and loads the shared WASM core");

// Content script: injected on demand, messaging only, no network or storage.
const content = read(join(dist, "content.js"));
assert.ok(content.includes("__bearwardenAutofillLoaded"), "content script has an idempotency guard");
assert.ok(content.includes("bw:ping") && content.includes("bw:fill"));
for (const forbidden of ["fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket", "eval(", "new Function", "localStorage", "chrome.storage", "document.cookie"]) {
	assert.ok(!content.includes(forbidden), `content script must not contain ${forbidden}`);
}
assert.ok(!/\b(?:https?:)?\/\//.test(content.replace(/^\s*\/\/.*$/gm, "")), "content script has no remote URLs");
ok("content script is messaging-only with no network, storage, or eval");

const tmp = mkdtempSync(join(tmpdir(), "bearwarden-extension-test-"));
try {
	const match = await bundle("match.ts", join(tmp, "match.mjs"));
	const cases = [
		["https://www.GitHub.com/login?next=1", "github.com"],
		["github.com", "github.com"],
		["http://localhost:8080/path", "localhost"],
		["chrome://extensions", ""],
		["about:blank", ""],
		["javascript:alert(1)", ""],
		["file:///tmp/index.html", ""],
		["", ""],
		["not a url", ""],
	];
	for (const [input, expected] of cases) {
		assert.equal(match.hostFromUrl(input), expected, `hostFromUrl(${JSON.stringify(input)})`);
	}
	const matchCases = [
		["https://github.com", "github.com", true],
		["https://www.github.com/login", "github.com", true],
		["https://github.com", "gist.github.com", true],
		["https://github.com", "www.github.com", true],
		["https://gist.github.com", "github.com", false],
		["https://accounts.google.com", "mail.google.com", false],
		["https://alice.github.io", "bob.github.io", false],
		["https://github.io", "bob.github.io", true],
		["https://example.com", "evil-example.com", false],
		["https://example.com", "example.com.evil.com", false],
		["https://example.com/path", "sub.example.com", true],
		["", "example.com", false],
		["https://example.com", "", false],
		["javascript:alert(1)", "example.com", false],
	];
	for (const [itemUrl, pageHost, expected] of matchCases) {
		assert.equal(match.pageHostMatches(itemUrl, pageHost), expected, `pageHostMatches(${itemUrl}, ${pageHost})`);
	}
	ok("URL matching is exact-host or saved-host subdomain only, never widened");

	const storage = await bundle("storage.ts", join(tmp, "storage.mjs"));
	// localStorage fallback (browser preview / tests without chrome.storage).
	globalThis.localStorage = {
		store: new Map(),
		getItem(key) {
			return this.store.has(key) ? this.store.get(key) : null;
		},
		setItem(key, value) {
			this.store.set(key, String(value));
		},
		removeItem(key) {
			this.store.delete(key);
		},
	};
	delete globalThis.chrome;
	assert.equal(await storage.loadVault(), null);
	await storage.saveVault('{"v":4}');
	assert.equal(await storage.loadVault(), '{"v":4}');
	await storage.deleteVault();
	assert.equal(await storage.loadVault(), null);
	assert.equal(await storage.loadAutoLockMinutes(), 5);
	await storage.saveAutoLockMinutes(15);
	assert.equal(await storage.loadAutoLockMinutes(), 15);
	await storage.saveAutoLockMinutes(999);
	assert.equal(await storage.loadAutoLockMinutes(), 5);

	// chrome.storage.local branch (real extension).
	const chromeStore = {};
	globalThis.chrome = {
		storage: {
			local: {
				async get(keys) {
					const list = Array.isArray(keys) ? keys : [keys];
					return Object.fromEntries(list.filter((key) => key in chromeStore).map((key) => [key, chromeStore[key]]));
				},
				async set(items) {
					Object.assign(chromeStore, items);
				},
				async remove(keys) {
					for (const key of Array.isArray(keys) ? keys : [keys]) delete chromeStore[key];
				},
			},
		},
	};
	await storage.saveVault("ciphertext-only");
	assert.equal(chromeStore["bearwarden.vault"], "ciphertext-only");
	assert.equal(await storage.loadVault(), "ciphertext-only");
	await storage.saveAutoLockMinutes(1);
	assert.equal(await storage.loadAutoLockMinutes(), 1);
	assert.equal(await storage.loadSyncState(), null);
	await storage.saveSyncState({
		server: "https://vault.example.com",
		email: "alice@example.com",
		items: { item1: "cipher1" },
	});
	assert.equal(chromeStore["bearwarden.sync"], JSON.stringify({
		server: "https://vault.example.com",
		email: "alice@example.com",
		items: { item1: "cipher1" },
	}));
	const loadedSync = await storage.loadSyncState();
	assert.equal(loadedSync.server, "https://vault.example.com");
	assert.equal(loadedSync.items.item1, "cipher1");
	await storage.deleteVault();
	assert.equal(await storage.loadVault(), null);
	assert.equal(chromeStore["bearwarden.vault"], undefined);
	assert.equal(await storage.loadSyncState(), null);
	assert.equal(chromeStore["bearwarden.sync"], undefined);
	ok("storage wrapper persists vault, sync link, and preferences via chrome.storage.local with fallback");

	const permissions = await bundle("permissions.ts", join(tmp, "permissions.mjs"));
	assert.equal(permissions.originPatternFor("https://vault.example.com:8443/path"), "https://vault.example.com/*");
	assert.equal(permissions.originPatternFor("http://localhost:8080"), "http://localhost/*");
	assert.equal(permissions.originPatternFor("http://127.0.0.1:8080"), "http://127.0.0.1/*");
	assert.equal(permissions.originPatternFor("ftp://example.com"), null);
	assert.equal(permissions.originPatternFor("not a url"), null);
	const granted = new Set();
	const requests = [];
	globalThis.chrome = {
		permissions: {
			async contains({ origins }) {
				return origins.every((origin) => granted.has(origin));
			},
			async request({ origins }) {
				requests.push(...origins);
				for (const origin of origins) granted.add(origin);
				return true;
			},
			async remove({ origins }) {
				for (const origin of origins) granted.delete(origin);
			},
		},
	};
	assert.equal(await permissions.hasServerPermission("https://vault.example.com"), false);
	assert.equal(await permissions.ensureServerPermission("https://vault.example.com"), true);
	assert.deepEqual(requests, ["https://vault.example.com/*"]);
	assert.equal(await permissions.hasServerPermission("https://vault.example.com"), true);
	// A different server still requires its own grant.
	assert.equal(await permissions.hasServerPermission("https://other.example.com"), false);
	assert.equal(await permissions.ensureServerPermission("https://vault.example.com"), true);
	assert.equal(requests.length, 1);
	await permissions.releaseServerPermission("https://vault.example.com");
	assert.equal(await permissions.hasServerPermission("https://vault.example.com"), false);
	ok("server permission helper requests and removes exactly one origin pattern");
} finally {
	rmSync(tmp, { recursive: true, force: true });
}

console.log(`\nExtension checks: ${passed} passed.`);
