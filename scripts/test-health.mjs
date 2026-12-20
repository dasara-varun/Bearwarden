#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Offline tests for the client-side password health module. Uses the esbuild
// binary from web/node_modules (or extension/node_modules) to bundle the TS.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const esbuild = [
	join(root, "web", "node_modules", "esbuild", "bin", "esbuild"),
	join(root, "extension", "node_modules", "esbuild", "bin", "esbuild"),
].find((path) => existsSync(path));
assert.ok(esbuild, "esbuild not found; run npm install in web/ or extension/ first");

const tmp = mkdtempSync(join(tmpdir(), "bearwarden-health-test-"));
try {
	const outfile = join(tmp, "health.mjs");
	execFileSync(
		esbuild,
		[
			join(root, "web", "src", "health.ts"),
			"--bundle",
			"--format=esm",
			"--platform=neutral",
			`--outfile=${outfile}`,
			"--log-level=silent",
		],
		{ cwd: root, stdio: "pipe" },
	);
	const health = await import(pathToFileURL(outfile).href);

	assert.ok(health.weakReasons("").some((reason) => /no password/i.test(reason)));
	assert.ok(health.weakReasons("password123").some((reason) => /short/i.test(reason)));
	assert.ok(health.weakReasons("password123").some((reason) => /common/i.test(reason)));
	assert.ok(health.weakReasons("123456789012345").some((reason) => /sequence/i.test(reason)));
	assert.ok(health.weakReasons("aaaaaaaaaaaaaaaa").some((reason) => /unique/i.test(reason)));
	assert.equal(health.weakReasons("correct-horse-battery-staple-42").length, 0);
	assert.equal(health.weakReasons("Tr0ub4dor&3-is-too-short").some((r) => /short/i.test(r)), false);

	const items = [
		{ id: "1", name: "Bank", username: "a", password: "shared-secret-value-1" },
		{ id: "2", name: "Mail", username: "a", password: "shared-secret-value-1" },
		{ id: "3", name: "Store", username: "a", password: "password" },
		{ id: "4", name: "Work", username: "a", password: "A-very-long-and-unique-passphrase-2026!" },
	];
	const report = health.analyzeHealth(items);
	assert.equal(report.total, 4);
	assert.deepEqual(report.weak.map((entry) => entry.item.id), ["3"]);
	assert.equal(report.reused.length, 1);
	assert.deepEqual(report.reused[0].items.map((item) => item.id), ["1", "2"]);

	const sha = await health.sha1Hex("password");
	assert.equal(sha, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
	const range = [
		"0018A45C4D1DEF81644B54AB7F969B88D65:1",
		"00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2",
		"1E4C9B93F3F0682250B6CF8331B7EE68FD8:3861493",
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0",
	].join("\r\n");
	assert.equal(health.parseBreachRange(range, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 3861493);
	assert.equal(health.parseBreachRange(range, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), 0);
	assert.equal(health.parseBreachRange(range, "00000000000000000000000000000000000"), 0);

	const calls = [];
	const fakeFetch = async (url, init) => {
		calls.push({ url, init });
		if (url.endsWith("/5BAA6")) {
			return new Response(range, { status: 200 });
		}
		return new Response("00000000000000000000000000000000000:0\r\n", { status: 200 });
	};
	const breaches = await health.checkBreaches(items, { fetchImpl: fakeFetch });
	assert.equal(breaches.get("3"), 3861493);
	assert.equal(breaches.get("1"), 0);
	// Three unique passwords -> three range requests, each with Add-Padding.
	assert.equal(calls.length, 3);
	assert.ok(calls.every((call) => call.url.startsWith("https://api.pwnedpasswords.com/range/")));
	assert.ok(calls.every((call) => call.url.split("/").pop().length === 5));
	assert.ok(calls.every((call) => call.init.headers["Add-Padding"] === "true"));
	assert.ok(calls.every((call) => /^[0-9A-F]{5}$/.test(call.url.split("/").pop())));

	let failed = false;
	try {
		await health.checkBreaches([items[0]], {
			fetchImpl: async () => new Response("nope", { status: 503 }),
		});
	} catch (cause) {
		failed = /503/.test(String(cause));
	}
	assert.ok(failed, "non-200 response should throw");
} finally {
	rmSync(tmp, { recursive: true, force: true });
}

console.log("Health checks: passed.");
