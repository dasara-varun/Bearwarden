#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Real-browser end-to-end checks for the built MV3 extension.
//
// Requires the extension dependencies (which include Playwright) and a
// Chromium build:
//   (cd extension && npm install && npx playwright install chromium && npm run build)
//   node scripts/test-extension-e2e.mjs
// A global Playwright install or PLAYWRIGHT_MODULE override also works.
//
// The script launches Chromium with the unpacked extension, drives the popup
// through onboarding, unlock, items, TOTP, generator, settings, encrypted
// backup/restore, password change, and erase; exercises the real built
// content.js autofill script against a local form; and checks that secrets
// never appear in chrome.storage and no remote requests are made offline.

import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const ext = realpathSync(join(root, "extension", "dist"));
if (!existsSync(join(ext, "manifest.json"))) {
	console.error("extension/dist is missing; run `npm run build` in extension/ first.");
	process.exit(1);
}

function loadPlaywright() {
	const require = createRequire(import.meta.url);
	const candidates = [];
	if (process.env.PLAYWRIGHT_MODULE) candidates.push(process.env.PLAYWRIGHT_MODULE);
	candidates.push(join(root, "extension", "node_modules", "playwright"));
	candidates.push(join(root, "node_modules", "playwright"));
	try {
		const globalRoot = execSync("npm root -g", { encoding: "utf8" }).trim();
		candidates.push(join(globalRoot, "playwright"));
	} catch {
		// npm may be unavailable; try local resolution below.
	}
	candidates.push("playwright");
	for (const candidate of candidates) {
		try {
			return require(candidate);
		} catch {
			// try next
		}
	}
	console.error(
		"Playwright is not installed. Run `npm install` in extension/ and `npx playwright install chromium`.",
	);
	process.exit(1);
}

/** Chrome derives an unpacked extension ID from SHA-256 of its absolute path. */
function unpackedExtensionId(path) {
	const hex = createHash("sha256").update(path).digest("hex").slice(0, 32);
	return [...hex].map((char) => String.fromCharCode(97 + Number.parseInt(char, 16))).join("");
}

const { chromium } = loadPlaywright();
const extensionId = unpackedExtensionId(ext);
const popupUrl = `chrome-extension://${extensionId}/popup.html`;

const PASSWORD = "correct horse battery staple";
const NEW_PASSWORD = "a much longer replacement master passphrase";
const LOGIN_NAME = "GitHub work";
const LOGIN_USER = "alice@example.com";
const LOGIN_PASS = "S3cret!Passw0rd-For-Tests";
const LOGIN_URL = "https://github.com/login";
const TOTP_SECRET = "JBSWY3DPEHPK3PXP";

let passed = 0;
function ok(label) {
	passed += 1;
	console.log(`ok ${passed} - ${label}`);
}

const tmp = mkdtempSync(join(tmpdir(), "bearwarden-e2e-"));
const userDataDir = join(tmp, "profile");

// Local page with a realistic login form. Includes a hidden new-password decoy
// to verify the filler prefers current-password and does not auto-submit.
const pageHtml = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Test login</title></head>
<body>
<form id="login" onsubmit="window.__submitted = true; return false;">
  <input id="user" name="username" autocomplete="username">
  <input id="newpass" name="new_password" type="password" autocomplete="new-password">
  <input id="pass" name="password" type="password" autocomplete="current-password">
  <input id="otp" name="totp" autocomplete="one-time-code">
  <button type="submit">Sign in</button>
</form>
<script>
  window.__events = [];
  for (const id of ["user", "pass", "newpass", "otp"]) {
    const field = document.getElementById(id);
    field.addEventListener("input", () => window.__events.push("input:" + id));
    field.addEventListener("change", () => window.__events.push("change:" + id));
  }
</script>
</body></html>`;

const server = createServer((req, res) => {
	if (req.url === "/login") {
		res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
		res.end(pageHtml);
		return;
	}
	res.writeHead(404);
	res.end("not found");
});
await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
const port = server.address().port;
const testPageUrl = `http://127.0.0.1:${port}/login`;

const context = await chromium.launchPersistentContext(userDataDir, {
	headless: true,
	// The default headless shell cannot load extensions; use the full Chromium
	// binary that Playwright downloaded (or an explicit override).
	executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE || chromium.executablePath(),
	viewport: { width: 384, height: 580 },
	acceptDownloads: true,
	args: [
		`--disable-extensions-except=${ext}`,
		`--load-extension=${ext}`,
		"--no-sandbox",
	],
});

const consoleErrors = [];
const remoteRequests = [];

async function openPopup() {
	const page = await context.newPage();
	page.on("console", (message) => {
		if (message.type() === "error") consoleErrors.push(message.text());
	});
	page.on("pageerror", (error) => consoleErrors.push(`pageerror: ${error.message}`));
	page.on("request", (request) => {
		const url = request.url();
		if (url.startsWith("http://") || url.startsWith("https://")) remoteRequests.push(url);
	});
	await page.goto(popupUrl);
	await page.locator(".auth-screen, .app-screen").first().waitFor({ timeout: 20_000 });
	return page;
}

try {
	// 1. Onboarding and CSP.
	let page = await openPopup();
	assert.match(await page.locator("body").innerText(), /Create a vault/);
	assert.match(await page.locator("body").innerText(), /Passwords, quantum-ready/);
	const inlineRan = await page.evaluate(() => {
		const script = document.createElement("script");
		script.textContent = "window.__inlineRan = true";
		document.head.appendChild(script);
		return window.__inlineRan === true;
	});
	assert.equal(inlineRan, false, "inline script must be blocked by extension CSP");
	ok("popup boots on the onboarding screen and extension CSP blocks inline script");
	// The deliberate CSP probe above logs the expected violation; ignore it from
	// here on so any real application CSP error still fails the run.
	consoleErrors.length = 0;

	// 2. Create vault (client-side WASM).
	await page.locator("#create-password").fill(PASSWORD);
	await page.locator("#create-confirm").fill(PASSWORD);
	await page.getByRole("button", { name: "Create vault", exact: true }).click();
	await page.getByRole("button", { name: "Add login" }).waitFor({ timeout: 30_000 });
	assert.match(await page.locator("body").innerText(), /Your vault is empty/);
	ok("creates an encrypted local vault in WASM and reaches the unlocked vault");

	// 3. Add a login with TOTP.
	await page.getByRole("button", { name: "Add login" }).click();
	await page.locator("#item-name").fill(LOGIN_NAME);
	await page.locator("#item-username").fill(LOGIN_USER);
	await page.locator("#item-password").fill(LOGIN_PASS);
	await page.locator("#item-url").fill(LOGIN_URL);
	await page.locator("#item-totp").fill(TOTP_SECRET);
	await page.locator("#item-notes").fill("private note contents");
	await page.getByRole("button", { name: "Save login" }).click();
	await page.getByRole("heading", { name: LOGIN_NAME }).waitFor();
	const totpText = (await page.locator(".totp-code").innerText()).replace(/\s+/g, "");
	assert.match(totpText, /^\d{6}$/, "TOTP renders a 6-digit code");
	await page.getByRole("button", { name: "Back to vault" }).click();
	await page.getByText(LOGIN_NAME).waitFor();
	ok("adds a login with notes and renders a live 6-digit TOTP code");

	// 4. Storage contains only ciphertext, never plaintext secrets.
	const storage = await page.evaluate(() => chrome.storage.local.get(null));
	const serialized = JSON.stringify(storage);
	assert.deepEqual(Object.keys(storage).sort(), ["bearwarden.vault"]);
	for (const secret of [PASSWORD, LOGIN_NAME, LOGIN_USER, LOGIN_PASS, LOGIN_URL, "private note contents", TOTP_SECRET]) {
		assert.ok(!serialized.includes(secret), `chrome.storage must not contain ${secret}`);
	}
	assert.equal(JSON.parse(storage["bearwarden.vault"]).v, 1);
	assert.equal(JSON.parse(storage["bearwarden.vault"]).account.v, 2);
	ok("chrome.storage holds only the encrypted vault document");

	// 5. Reload -> locked screen, wrong password rejected, right password unlocks.
	await page.reload();
	await page.getByRole("heading", { name: "Welcome back" }).waitFor({ timeout: 20_000 });
	assert.match(await page.locator("body").innerText(), /1 item · vault format v2/);
	await page.locator("#unlock-password").fill("this is the wrong password");
	await page.getByRole("button", { name: "Unlock vault" }).click();
	await page.getByRole("alert").filter({ hasText: /Incorrect master password/ }).waitFor();
	assert.equal(await page.getByRole("button", { name: "Add login" }).count(), 0);
	await page.locator("#unlock-password").fill(PASSWORD);
	await page.getByRole("button", { name: "Unlock vault" }).click();
	await page.getByRole("button", { name: "Add login" }).waitFor({ timeout: 30_000 });
	await page.getByText(LOGIN_NAME).click();
	await page.getByRole("heading", { name: LOGIN_NAME }).waitFor();
	ok("reloads to the locked screen, rejects a wrong password, and unlocks with the right one");

	// 6. Generator (password + passphrase) stays local.
	await page.getByRole("button", { name: "Generator" }).click();
	const passwordA = await page.locator(".generator-value").innerText();
	assert.equal(passwordA.length, 24);
	await page.getByRole("button", { name: "Regenerate" }).click();
	await page.waitForFunction((previous) => document.querySelector(".generator-value")?.textContent !== previous, passwordA);
	const passwordB = await page.locator(".generator-value").innerText();
	assert.notEqual(passwordA, passwordB);
	await page.getByRole("tab", { name: /Passphrase/ }).click();
	await page.waitForFunction(() => {
		const meta = document.querySelector(".generator-meta")?.textContent ?? "";
		const value = document.querySelector(".generator-value")?.textContent ?? "";
		return meta.includes("words") && value.split("-").length === 12;
	});
	const phrase = await page.locator(".generator-value").innerText();
	assert.equal(phrase.split("-").length, 12, "passphrase has 12 words");
	assert.match(await page.locator(".generator-meta").innerText(), /words/);
	ok("generator produces random 24-char passwords and 12-word passphrases");

	// 7. Content-script autofill on a real form (real built content.js).
	const contentScript = readFileSync(join(ext, "content.js"), "utf8");
	const testPage = await context.newPage();
	await testPage.addInitScript(() => {
		window.__bwListeners = [];
		window.chrome = {
			runtime: {
				onMessage: {
					addListener(listener) {
						window.__bwListeners.push(listener);
					},
				},
			},
		};
		window.__bwSend = (message) =>
			new Promise((resolve) => {
				let answered = false;
				for (const listener of window.__bwListeners) {
					listener(message, null, (response) => {
						answered = true;
						resolve(response);
					});
				}
				if (!answered) resolve(null);
			});
	});
	await testPage.goto(testPageUrl);
	await testPage.addScriptTag({ content: contentScript });
	// Injecting the script twice must not duplicate the listener.
	await testPage.addScriptTag({ content: contentScript });
	const ping = await testPage.evaluate(() => window.__bwSend({ type: "bw:ping" }));
	assert.equal(ping?.ok, true);
	const listenerCount = await testPage.evaluate(() => window.__bwListeners.length);
	assert.equal(listenerCount, 1, "content script guard registers one listener");
	const fillDivergence = await testPage.evaluate((creds) => window.__bwSend({ type: "bw:fill", credentials: creds }), {
		username: LOGIN_USER,
		password: LOGIN_PASS,
		totp: "123456",
	});
	assert.deepEqual(
		{
			ok: fillDivergence.ok,
			filledUsername: fillDivergence.filledUsername,
			filledPassword: fillDivergence.filledPassword,
			filledTotp: fillDivergence.filledTotp,
		},
		{ ok: true, filledUsername: true, filledPassword: true, filledTotp: true },
	);
	const formState = await testPage.evaluate(() => ({
		user: document.getElementById("user").value,
		pass: document.getElementById("pass").value,
		newpass: document.getElementById("newpass").value,
		otp: document.getElementById("otp").value,
		submitted: window.__submitted === true,
		events: window.__events,
		active: document.activeElement?.id,
	}));
	assert.equal(formState.user, LOGIN_USER);
	assert.equal(formState.pass, LOGIN_PASS);
	assert.equal(formState.newpass, "", "new-password decoy must stay untouched");
	assert.equal(formState.otp, "123456");
	assert.equal(formState.submitted, false, "autofill must never submit the form");
	assert.equal(formState.active, "pass", "filled password field is focused");
	for (const id of ["user", "pass", "otp"]) {
		assert.ok(formState.events.includes(`input:${id}`), `input event fired for ${id}`);
		assert.ok(formState.events.includes(`change:${id}`), `change event fired for ${id}`);
	}
	await testPage.close();
	ok("content.js autofills username/password/2FA into a real form without auto-submit");

	// 8. Settings: auto-lock preference persists.
	await page.getByRole("button", { name: "Settings" }).click();
	await page.locator("#autolock-select").selectOption("15");
	await page.waitForFunction(async () => (await chrome.storage.local.get("bearwarden.autoLockMinutes"))["bearwarden.autoLockMinutes"] === "15");
	ok("auto-lock preference saves to chrome.storage");

	// 9. Encrypted backup export -> erase -> wrong restore rejected -> restore works.
	const downloadPromise = page.waitForEvent("download");
	await page.getByRole("button", { name: "Export" }).click();
	const download = await downloadPromise;
	const backupPath = join(tmp, "backup.json");
	await download.saveAs(backupPath);
	const backup = readFileSync(backupPath, "utf8");
	for (const secret of [PASSWORD, LOGIN_NAME, LOGIN_USER, LOGIN_PASS, "private note contents"]) {
		assert.ok(!backup.includes(secret), `backup must not contain ${secret}`);
	}
	assert.equal(JSON.parse(backup).v, 1);
	assert.equal(JSON.parse(backup).account.v, 2);
	ok("exports an encrypted backup containing no plaintext secrets");

	await page.getByRole("button", { name: "Erase…" }).click();
	await page.locator("#delete-confirm-input").fill("DELETE");
	await page.getByRole("button", { name: "Erase vault", exact: true }).click();
	await page.getByRole("tab", { name: "Create a vault" }).waitFor({ timeout: 20_000 });
	const afterErase = await page.evaluate(() => chrome.storage.local.get(null));
	assert.deepEqual(afterErase, {}, "erase removes vault, sync state, and auto-lock keys");
	ok("erases the local vault and clears extension storage");

	await page.getByRole("tab", { name: "Open a backup" }).click();
	await page.locator("#backup-file-input").setInputFiles(backupPath);
	await page.getByText(/1 item · vault format v2/).waitFor();
	await page.locator("#backup-password").fill("wrong backup password");
	await page.getByRole("button", { name: "Unlock & open vault" }).click();
	await page.getByRole("alert").filter({ hasText: /Could not unlock/ }).waitFor();
	assert.match(await page.locator("body").innerText(), /Open a backup/);
	await page.locator("#backup-password").fill(PASSWORD);
	await page.getByRole("button", { name: "Unlock & open vault" }).click();
	await page.getByRole("button", { name: "Add login" }).waitFor({ timeout: 30_000 });
	await page.getByText(LOGIN_NAME).waitFor();
	ok("restore rejects the wrong backup password and restores the vault with the right one");

	// 10. Change master password -> old password fails, new one unlocks.
	await page.getByRole("button", { name: "Settings" }).click();
	await page.getByRole("button", { name: "Change…" }).click();
	await page.locator("#change-old-password").fill(PASSWORD);
	await page.locator("#change-new-password").fill(NEW_PASSWORD);
	await page.locator("#change-confirm-password").fill(NEW_PASSWORD);
	await page.getByRole("button", { name: "Change password", exact: true }).click();
	await page.getByText(/Master password changed/).waitFor({ timeout: 30_000 });
	await page.getByRole("button", { name: "Lock vault" }).click();
	await page.getByRole("heading", { name: "Welcome back" }).waitFor({ timeout: 20_000 });
	await page.locator("#unlock-password").fill(PASSWORD);
	await page.getByRole("button", { name: "Unlock vault" }).click();
	await page.getByRole("alert").filter({ hasText: /Incorrect master password/ }).waitFor();
	await page.locator("#unlock-password").fill(NEW_PASSWORD);
	await page.getByRole("button", { name: "Unlock vault" }).click();
	await page.getByRole("button", { name: "Add login" }).waitFor({ timeout: 30_000 });
	ok("changing the master password re-wraps the vault; old password fails and new password works");

	// 11. Delete item confirmation and lock button.
	await page.getByText(LOGIN_NAME).click();
	await page.getByRole("button", { name: "Delete login" }).click();
	await page.getByRole("alertdialog", { name: "Confirm delete" }).waitFor();
	await page.getByRole("button", { name: "Cancel" }).click();
	assert.equal(await page.getByRole("alertdialog").count(), 0);
	await page.getByRole("button", { name: "Lock vault" }).click();
	await page.getByRole("heading", { name: "Welcome back" }).waitFor();
	ok("item deletion requires confirmation and the lock button clears the session");

	assert.deepEqual(remoteRequests, [], `offline flows must make no remote requests: ${remoteRequests.join(", ")}`);
	assert.deepEqual(consoleErrors, [], `unexpected console errors: ${consoleErrors.join(" | ")}`);
	ok("offline flows made zero remote requests and logged no console/page errors");

	await page.close();
} finally {
	await context.close();
	await new Promise((resolveClose) => server.close(resolveClose));
	rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${passed} browser end-to-end checks passed.`);
