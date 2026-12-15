// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// End-to-end test for the browser sync client (`web/src/sync.ts`) and the WASM
// sync bindings. A small in-process HTTP server mimics the unmodified
// Vaultwarden endpoints, so no network or real server is required.

import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const requireFromWeb = createRequire(path.join(root, "web", "package.json"));
const requireFromRoot = createRequire(import.meta.url);

// Compile the TypeScript browser module without a build step.
const esbuild = requireFromWeb("esbuild");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bearwarden-web-sync-"));
const compiled = path.join(tmp, "sync.mjs");
esbuild.buildSync({
	entryPoints: [path.join(root, "web", "src", "sync.ts")],
	bundle: true,
	format: "esm",
	platform: "browser",
	outfile: compiled,
	logLevel: "silent",
});
const sync = await import(pathToFileURL(compiled).href);

const wasm = requireFromRoot(path.join(root, "target", "wasm-node", "bearwarden_wasm.js"));

const PASSWORD = "correct horse battery staple";
const EMAIL = "Web.Test@Example.com";
const NORMALIZED = "web.test@example.com";
const TOKEN = "test-access-token";

function fail(message) {
	throw new Error(message);
}

const accounts = new Map();
const ciphers = new Map();
let nextCipher = 1;
let registrations = 0;

function readBody(req) {
	return new Promise((resolve, reject) => {
		const chunks = [];
		req.on("data", (chunk) => chunks.push(chunk));
		req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
		req.on("error", reject);
	});
}

function json(res, status, value) {
	const body = JSON.stringify(value);
	res.writeHead(status, { "content-type": "application/json" });
	res.end(body);
}

const server = http.createServer(async (req, res) => {
	try {
		const body = await readBody(req);
		const url = new URL(req.url, "http://127.0.0.1");
		const route = `${req.method} ${url.pathname}`;

		if (route === "POST /identity/accounts/prelogin") {
			const email = sync.normalizeEmail(JSON.parse(body).email);
			const account = accounts.get(email);
			return json(res, 200, {
				kdf: account ? 0 : 1,
				kdfIterations: account ? account.iterations : 600000,
			});
		}

		if (route === "POST /identity/accounts/register/send-verification-email") {
			const payload = JSON.parse(body);
			assert.equal(payload.email, NORMALIZED);
			res.writeHead(200, { "content-type": "text/plain" });
			return res.end('"verification-token-1"');
		}

		if (route === "POST /identity/accounts/register/finish") {
			const payload = JSON.parse(body);
			assert.equal(payload.email, NORMALIZED);
			assert.equal(payload.kdf, 0);
			assert.equal(payload.kdfIterations, 600000);
			assert.equal(payload.emailVerificationToken, "verification-token-1");
			assert.ok(String(payload.key).startsWith("bw2."), "account key carries the v2 account envelope");
			assert.ok(payload.keys.publicKey.length > 100);
			assert.ok(payload.keys.encryptedPrivateKey.length > 20);
			assert.ok(!body.includes(PASSWORD), "registration never sends the master password");
			if (accounts.has(NORMALIZED)) {
				return json(res, 400, { ErrorModel: { Message: "Email already registered" } });
			}
			accounts.set(NORMALIZED, {
				iterations: payload.kdfIterations,
				hash: wasm.authHash(PASSWORD, NORMALIZED, payload.kdfIterations),
				key: payload.key,
				keys: payload.keys,
			});
			registrations += 1;
			return json(res, 200, { object: "registerFinish" });
		}

		if (route === "POST /identity/connect/token") {
			const form = new URLSearchParams(body);
			const email = form.get("username");
			const account = accounts.get(email);
			if (!account) {
				return json(res, 400, { error: "invalid_grant", error_description: "Unknown user" });
			}
			if (form.get("password") !== account.hash) {
				return json(res, 400, { error: "invalid_grant", error_description: "Invalid password" });
			}
			return json(res, 200, {
				access_token: TOKEN,
				refresh_token: "refresh-token",
				Kdf: 0,
				KdfIterations: account.iterations,
				Key: account.key,
				token_type: "Bearer",
			});
		}

		if (url.pathname.startsWith("/api/")) {
			if (req.headers.authorization !== `Bearer ${TOKEN}`) {
				return json(res, 401, { error: "unauthorized" });
			}
			if (req.headers["bitwarden-client-version"] !== "2026.12.0") {
				return json(res, 400, { error: "missing client version" });
			}
		}

		if (route === "GET /api/sync") {
			const account = accounts.get(NORMALIZED);
			return json(res, 200, {
				profile: { id: "profile-1", email: NORMALIZED, name: "Bearwarden user", key: account?.key ?? null },
				ciphers: [...ciphers.values()],
			});
		}

		if (route === "POST /api/ciphers") {
			const payload = JSON.parse(body);
			assert.equal(payload.type, 1);
			assert.equal(payload.name, null);
			assert.equal(payload.favorite, false);
			const blob = JSON.parse(payload.data);
			assert.equal(blob.format_version, 2);
			assert.ok(!payload.data.includes(PASSWORD));
			const id = `cipher-${nextCipher++}`;
			ciphers.set(id, { id, type: 1, data: payload.data, name: null, deletedDate: null });
			return json(res, 200, { id, object: "cipher" });
		}

		const put = route.match(/^PUT \/api\/ciphers\/([^/]+)$/);
		if (put) {
			const id = decodeURIComponent(put[1]);
			if (!ciphers.has(id)) return json(res, 404, { error: "not found" });
			const payload = JSON.parse(body);
			const stored = ciphers.get(id);
			stored.data = payload.data;
			return json(res, 200, { id, object: "cipher" });
		}

		json(res, 404, { error: "not found" });
	} catch (cause) {
		json(res, 500, { error: cause instanceof Error ? cause.message : String(cause) });
	}
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}`;
let checks = 0;
function ok(name) {
	checks += 1;
	console.log(`ok ${checks} - ${name}`);
}

try {
	// Existing vault created before connecting to a server.
	const store = wasm.createVault(PASSWORD, true);
	const session = wasm.unlockVault(store, PASSWORD);
	const item1 = session.addLogin("GitHub", "octocat", "s3cret", "https://github.com", "", "");
	const keys = JSON.parse(wasm.registrationKeys(session.storeJson()));
	assert.ok(keys.key.startsWith("bw2."));
	ok("creates a local vault, item, and registration keys before connecting");

	// Unregistered emails report non-PBKDF2 KDF and cannot log in.
	await assert.rejects(
		sync.login(base, NORMALIZED, PASSWORD, wasm.authHash),
		/does not use PBKDF2/,
	);

	ok("unregistered email is rejected as non-PBKDF2");

	const pre = await sync.prelogin(base, EMAIL);
	assert.equal(pre.kdf, 1);
	await sync.registerAccount(base, EMAIL, "Bearwarden user", PASSWORD, keys, wasm.authHash);
	assert.equal(registrations, 1);
	await assert.rejects(
		sync.registerAccount(base, EMAIL, "Bearwarden user", PASSWORD, keys, wasm.authHash),
		/Email already registered/,
	);
	ok("registers with verification token and opaque keys, rejects duplicates");

	const token = await sync.login(base, EMAIL, PASSWORD, wasm.authHash);
	assert.equal(token, TOKEN);
	await assert.rejects(
		sync.login(base, NORMALIZED, "wrong password that is long enough", wasm.authHash),
		/Invalid password/,
	);
	ok("signs in with PBKDF2 hash and rejects a wrong password");

	const remote = await sync.syncVault(base, token);
	assert.equal(remote.profile.id, "profile-1");
	assert.equal(remote.ciphers.length, 0);
	assert.equal(remote.profile.key, keys.key);

	session.rebindOwner(remote.profile.id);
	assert.equal(session.ownerId(), "profile-1");
	ok("syncs profile, exposes the account key, and rebinds the local vault owner");

	// Push the first item, then update it.
	const blob1 = session.blobForItem(item1);
	assert.ok(!blob1.includes("s3cret"));
	const cipher1 = await sync.createCipher(base, token, blob1);
	assert.equal(cipher1, "cipher-1");
	await sync.updateCipher(base, token, cipher1, blob1);
	await assert.rejects(
		sync.updateCipher(base, token, "missing-cipher", blob1),
		(error) => error instanceof sync.SyncError && error.status === 404,
	);
	ok("creates and updates v2 cipher blobs and propagates 404 errors");

	// A fresh device joins using only the server account key, then pulls items.
	const freshRemote = await sync.syncVault(base, token);
	assert.ok(freshRemote.profile.key?.startsWith("bw2."));
	const freshStore = wasm.vaultFromAccountKey(freshRemote.profile.key, freshRemote.profile.id);
	assert.equal(JSON.parse(wasm.vaultMeta(freshStore)).ownerId, "profile-1");
	const reader = wasm.unlockVault(freshStore, PASSWORD);
	const firstPull = JSON.parse(reader.pullCiphers(JSON.stringify(freshRemote.ciphers)));
	assert.equal(firstPull.added, 1);
	assert.deepEqual(firstPull.failed, []);
	assert.equal(JSON.parse(reader.getLogin(item1)).password, "s3cret");
	await assert.rejects(
		Promise.resolve().then(() => wasm.unlockVault(freshStore, "wrong password that is long enough")),
		/decrypt|authentication|password/i,
	);
	ok("joins a fresh device from the server account key and unlocks existing items");

	// The joined device pulls a new item created elsewhere.
	const item2 = session.addLogin("Mail", "me@example.com", "mail-pass", "https://mail.example.com", "", "");
	const blob2 = session.blobForItem(item2);
	const cipher2 = await sync.createCipher(base, token, blob2);
	assert.equal(cipher2, "cipher-2");

	const after = await sync.syncVault(base, token);
	const pull = JSON.parse(reader.pullCiphers(JSON.stringify(after.ciphers)));
	assert.equal(pull.added, 1);
	assert.equal(pull.present, 1);
	assert.deepEqual(pull.failed, []);
	assert.equal(pull.items.length, 2);
	assert.equal(JSON.parse(reader.getLogin(item2)).password, "mail-pass");
	assert.ok(!reader.storeJson().includes("mail-pass"), "pulled vault stays encrypted at rest");
	ok("pulls a new item into the joined device without storing plaintext");

	// A blob encrypted for another account fails closed during pull.
	const other = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	other.rebindOwner("profile-1");
	const cross = JSON.parse(other.pullCiphers(JSON.stringify(after.ciphers)));
	assert.equal(cross.added, 0);
	assert.equal(cross.failed.length, 2);
	ok("cross-account blobs fail closed during pull");

	// Client-side validation and URL handling.
	assert.equal(sync.normalizeServer(" https://vault.example.com/ "), "https://vault.example.com");
	assert.equal(
		sync.normalizeServer("http://127.0.0.1:8080/base/"),
		"http://127.0.0.1:8080/base",
	);
	assert.throws(() => sync.normalizeServer("vault.example.com"), /must start with/);
	assert.throws(() => sync.normalizeServer("ftp://vault.example.com"), /must use https/);
	assert.throws(() => sync.normalizeServer("https://user:pw@vault.example.com"), /must not include/);
	assert.equal(sync.normalizeEmail("  Alice@Example.COM "), "alice@example.com");
	ok("validates server URLs and normalizes emails");

	console.log(`\nWeb sync: ${checks} checks passed.`);
} finally {
	server.close();
	fs.rmSync(tmp, { recursive: true, force: true });
}
