// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { ControlPlaneStore } from "../src/store.mjs";
import { createApp } from "../src/app.mjs";
import { entitlementsFor, GIB, ADDON_BLOCK_BYTES } from "../src/plans.mjs";
import { signStripePayload, verifyStripeSignature } from "../src/stripe.mjs";
import { resolveStorageConfig } from "../src/storage.mjs";

const ADMIN_TOKEN = "admin-test-token";
const WEBHOOK_SECRET = "whsec_test_secret";

async function startApp(overrides = {}) {
	const store = new ControlPlaneStore(":memory:");
	const { handler } = createApp({
		store,
		config: {
			adminToken: ADMIN_TOKEN,
			allowMockBilling: true,
			stripeWebhookSecret: WEBHOOK_SECRET,
			stripePrices: {
				pro: { monthly: "price_pro_m", yearly: "price_pro_y" },
				family: { monthly: "price_family_m", yearly: "price_family_y" },
				team: { monthly: "price_team_m", yearly: "price_team_y" },
			},
			appBaseUrl: "https://vault.test",
			storage: { backend: "local", root: "/tmp/bw-test-storage" },
			requestsPerMinute: 1000,
			signupsPerMinute: 1000,
			...overrides.config,
		},
		fetchImpl: overrides.fetchImpl,
		now: overrides.now,
	});
	const server = createServer((req, res) => void handler(req, res));
	await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	const base = `http://127.0.0.1:${address.port}`;
	async function request(path, { method = "GET", body, token, headers = {}, rawBody } = {}) {
		const finalHeaders = { ...headers };
		if (token) finalHeaders.Authorization = `Bearer ${token}`;
		let payload;
		if (rawBody !== undefined) payload = rawBody;
		else if (body !== undefined) {
			finalHeaders["Content-Type"] = "application/json";
			payload = JSON.stringify(body);
		}
		const response = await fetch(`${base}${path}`, { method, headers: finalHeaders, body: payload });
		const text = await response.text();
		let json = null;
		try {
			json = JSON.parse(text);
		} catch {
			// Non-JSON (metrics).
		}
		return { status: response.status, headers: response.headers, text, json };
	}
	return {
		store,
		request,
		close: () =>
			new Promise((resolve) => {
				server.close(() => {
					store.close();
					resolve();
				});
			}),
	};
}

test("plan catalog matches pricing plan and entitlements", () => {
	const pro = entitlementsFor("pro");
	assert.equal(pro.storageBytes, 10 * GIB);
	assert.equal(pro.historyDays, 90);
	assert.equal(pro.monthlyCents, 499);
	assert.equal(pro.auditLog, false);
	const family = entitlementsFor("family");
	assert.equal(family.seats, 6);
	assert.equal(family.storageBytes, 30 * GIB);
	const team = entitlementsFor("team", { seats: 4, addonBytes: ADDON_BLOCK_BYTES });
	assert.equal(team.storageBytes, 100 * GIB + 100 * GIB);
	assert.equal(team.addonBytes, ADDON_BLOCK_BYTES);
	assert.equal(team.addonMonthlyCents, 300);
	assert.equal(team.monthlyCents, 3200);
	assert.equal(team.sso, true);
	assert.throws(() => entitlementsFor("free", { addonBytes: ADDON_BLOCK_BYTES }));
	assert.throws(() => entitlementsFor("nope"));
});

test("free signup provisions tenant, API key, and free entitlements", async () => {
	const app = await startApp();
	try {
		const response = await app.request("/v1/signup", { method: "POST", body: { email: "Alice@Example.com" } });
		assert.equal(response.status, 201);
		assert.equal(response.json.tenant.email, "alice@example.com");
		assert.equal(response.json.tenant.plan, "free");
		assert.equal(response.json.entitlements.storageBytes, 1 * GIB);
		assert.equal(response.json.entitlements.historyDays, 30);
		assert.match(response.json.apiKey, /^bw_live_[0-9a-f]{48}$/);
		assert.equal(response.json.endpoints.web, `https://${response.json.tenant.slug}.bearwarden.app`);
		assert.equal(response.json.storage.backend, "local");
		assert.equal(response.json.storage.prefix, `tenants/${response.json.tenant.id}/`);
		assert.ok(!response.text.includes("secretAccessKey"));
		// API key authenticates /v1/me.
		const me = await app.request("/v1/me", { token: response.json.apiKey });
		assert.equal(me.status, 200);
		assert.equal(me.json.tenant.id, response.json.tenant.id);
		// Duplicate signup rejected.
		const duplicate = await app.request("/v1/signup", { method: "POST", body: { email: "alice@example.com" } });
		assert.equal(duplicate.status, 409);
		// Invalid signup rejected.
		const invalid = await app.request("/v1/signup", { method: "POST", body: { email: "not-an-email" } });
		assert.equal(invalid.status, 400);
	} finally {
		await app.close();
	}
});

test("usage quotas enforce plan storage and track overage", async () => {
	const app = await startApp();
	try {
		const signup = await app.request("/v1/signup", { method: "POST", body: { email: "bob@example.com" } });
		const key = signup.json.apiKey;
		const under = await app.request("/v1/usage", { method: "POST", token: key, body: { bytes: 512 * 1024 * 1024 } });
		assert.equal(under.status, 200);
		assert.equal(under.json.allowed, true);
		assert.equal(under.json.overBy, 0);
		const over = await app.request("/v1/usage", { method: "POST", token: key, body: { bytes: 2 * GIB } });
		assert.equal(over.json.allowed, false);
		assert.equal(over.json.overBy, GIB);
		assert.equal(over.json.quotaBytes, GIB);
		const bad = await app.request("/v1/usage", { method: "POST", token: key, body: { bytes: -1 } });
		assert.equal(bad.status, 400);
		const unauth = await app.request("/v1/usage", { method: "POST", body: { bytes: 1 } });
		assert.equal(unauth.status, 401);
	} finally {
		await app.close();
	}
});

test("mock checkout upgrades plan and audit log is gated by plan", async () => {
	const app = await startApp();
	try {
		const signup = await app.request("/v1/signup", { method: "POST", body: { email: "carol@example.com" } });
		const key = signup.json.apiKey;
		const freeAudit = await app.request("/v1/audit", { token: key });
		assert.equal(freeAudit.status, 403);

		const checkout = await app.request("/v1/checkout", { method: "POST", token: key, body: { plan: "pro" } });
		assert.equal(checkout.status, 200);
		assert.equal(checkout.json.mode, "mock");
		assert.equal(checkout.json.plan, "pro");
		const complete = await app.request("/v1/dev/complete-checkout", {
			method: "POST",
			token: key,
			body: { plan: "team", seats: 3 },
		});
		assert.equal(complete.status, 200);
		assert.equal(complete.json.tenant.plan, "team");
		assert.equal(complete.json.entitlements.seats, 3);
		assert.equal(complete.json.entitlements.storageBytes, 75 * GIB);
		assert.equal(complete.json.entitlements.auditLog, true);
		let audit = await app.request("/v1/audit", { token: key });
		assert.equal(audit.status, 200);
		assert.ok(audit.json.events.some((event) => event.action === "mock_checkout.completed"));
		const exported = await app.request("/v1/export", { token: key });
		assert.equal(exported.status, 200);
		assert.equal(exported.json.tenant.plan, "team");
		assert.ok(Array.isArray(exported.json.audit));

		// Rotating the key revokes the old one.
		const rotated = await app.request("/v1/api-keys/rotate", { method: "POST", token: key });
		assert.equal(rotated.status, 200);
		assert.notEqual(rotated.json.apiKey, key);
		const oldKey = await app.request("/v1/me", { token: key });
		assert.equal(oldKey.status, 401);
		const newKey = await app.request("/v1/me", { token: rotated.json.apiKey });
		assert.equal(newKey.status, 200);
		audit = await app.request("/v1/audit", { token: rotated.json.apiKey });
		assert.ok(audit.json.events.some((event) => event.action === "api_key.rotated"));
	} finally {
		await app.close();
	}
});

test("Stripe checkout creates a session via configured API", async () => {
	let captured = null;
	const fakeFetch = async (url, init) => {
		captured = { url, init };
		return new Response(JSON.stringify({ id: "cs_test_123", url: "https://checkout.stripe.test/session" }), {
			status: 200,
			headers: { "Content-Type": "application/json" },
		});
	};
	const app = await startApp({
		config: { stripeSecretKey: "sk_test_123", allowMockBilling: false },
		fetchImpl: fakeFetch,
	});
	try {
		const signup = await app.request("/v1/signup", { method: "POST", body: { email: "dave@example.com" } });
		const key = signup.json.apiKey;
		const checkout = await app.request("/v1/checkout", {
			method: "POST",
			token: key,
			body: { plan: "team", interval: "yearly", seats: 5 },
		});
		assert.equal(checkout.status, 200);
		assert.equal(checkout.json.mode, "stripe");
		assert.equal(checkout.json.url, "https://checkout.stripe.test/session");
		assert.equal(captured.url, "https://api.stripe.com/v1/checkout/sessions");
		assert.equal(captured.init.headers.Authorization, "Bearer sk_test_123");
		const form = new URLSearchParams(captured.init.body);
		assert.equal(form.get("mode"), "subscription");
		assert.equal(form.get("line_items[0][price]"), "price_team_y");
		assert.equal(form.get("line_items[0][quantity]"), "5");
		assert.equal(form.get("client_reference_id"), signup.json.tenant.id);
		assert.equal(form.get("metadata[plan]"), "team");
	} finally {
		await app.close();
	}
});

test("Stripe webhook verifies signature, is idempotent, and changes plans", async () => {
	const app = await startApp();
	try {
		const signup = await app.request("/v1/signup", { method: "POST", body: { email: "erin@example.com" } });
		const { tenant, apiKey } = signup.json;
		const timestamp = Math.floor(Date.now() / 1000);
		const activated = {
			id: "evt_activated_1",
			type: "checkout.session.completed",
			data: {
				object: {
					client_reference_id: tenant.id,
					customer: "cus_123",
					subscription: "sub_123",
					metadata: { tenantId: tenant.id, plan: "pro", interval: "monthly", seats: "1" },
				},
			},
		};
		const payload = JSON.stringify(activated);
		const bad = await app.request("/webhooks/stripe", {
			method: "POST",
			rawBody: payload,
			headers: { "stripe-signature": signStripePayload(payload, "wrong_secret", timestamp), "Content-Type": "application/json" },
		});
		assert.equal(bad.status, 400);
		const signature = signStripePayload(payload, WEBHOOK_SECRET, timestamp);
		const ok = await app.request("/webhooks/stripe", {
			method: "POST",
			rawBody: payload,
			headers: { "stripe-signature": signature, "Content-Type": "application/json" },
		});
		assert.equal(ok.status, 200);
		assert.equal(ok.json.received, true);
		assert.equal(ok.json.duplicate, false);
		let me = await app.request("/v1/me", { token: apiKey });
		assert.equal(me.json.tenant.plan, "pro");
		assert.equal(me.json.entitlements.storageBytes, 10 * GIB);

		// Replaying the same event is a no-op.
		const replay = await app.request("/webhooks/stripe", {
			method: "POST",
			rawBody: payload,
			headers: { "stripe-signature": signature, "Content-Type": "application/json" },
		});
		assert.equal(replay.status, 200);
		assert.equal(replay.json.duplicate, true);

		// Subscription update changing plan and seats.
		const updated = {
			id: "evt_updated_1",
			type: "customer.subscription.updated",
			data: {
				object: {
					id: "sub_123",
					customer: "cus_123",
					status: "active",
					metadata: { tenantId: tenant.id, plan: "team", seats: "4" },
				},
			},
		};
		const updatedPayload = JSON.stringify(updated);
		const updatedResponse = await app.request("/webhooks/stripe", {
			method: "POST",
			rawBody: updatedPayload,
			headers: {
				"stripe-signature": signStripePayload(updatedPayload, WEBHOOK_SECRET, timestamp),
				"Content-Type": "application/json",
			},
		});
		assert.equal(updatedResponse.status, 200);
		me = await app.request("/v1/me", { token: apiKey });
		assert.equal(me.json.tenant.plan, "team");
		assert.equal(me.json.tenant.seats, 4);
		assert.equal(me.json.entitlements.storageBytes, 100 * GIB);

		// Subscription deletion drops to free.
		const deleted = {
			id: "evt_deleted_1",
			type: "customer.subscription.deleted",
			data: { object: { id: "sub_123", customer: "cus_123", metadata: { tenantId: tenant.id } } },
		};
		const deletedPayload = JSON.stringify(deleted);
		const deletedResponse = await app.request("/webhooks/stripe", {
			method: "POST",
			rawBody: deletedPayload,
			headers: {
				"stripe-signature": signStripePayload(deletedPayload, WEBHOOK_SECRET, timestamp),
				"Content-Type": "application/json",
			},
		});
		assert.equal(deletedResponse.status, 200);
		me = await app.request("/v1/me", { token: apiKey });
		assert.equal(me.json.tenant.plan, "free");
		assert.equal(me.json.entitlements.storageBytes, GIB);
	} finally {
		await app.close();
	}
});

test("admin endpoints manage tenants and GDPR delete erases PII", async () => {
	const app = await startApp();
	try {
		const signup = await app.request("/v1/signup", { method: "POST", body: { email: "frank@example.com" } });
		const { tenant, apiKey } = signup.json;
		const denied = await app.request("/admin/tenants", { token: apiKey });
		assert.equal(denied.status, 403);
		const listed = await app.request("/admin/tenants", { token: ADMIN_TOKEN });
		assert.equal(listed.status, 200);
		assert.equal(listed.json.tenants.length, 1);
		const plan = await app.request(`/admin/tenants/${tenant.id}/plan`, {
			method: "POST",
			token: ADMIN_TOKEN,
			body: { plan: "pro", addonBytes: ADDON_BLOCK_BYTES },
		});
		assert.equal(plan.status, 200);
		assert.equal(plan.json.entitlements.storageBytes, 110 * GIB);
		const suspend = await app.request(`/admin/tenants/${tenant.id}/suspend`, {
			method: "POST",
			token: ADMIN_TOKEN,
			body: { suspend: true },
		});
		assert.equal(suspend.json.tenant.status, "suspended");
		const blocked = await app.request("/v1/me", { token: apiKey });
		assert.equal(blocked.status, 403);
		await app.request(`/admin/tenants/${tenant.id}/suspend`, {
			method: "POST",
			token: ADMIN_TOKEN,
			body: { suspend: false },
		});
		// Self-serve deletion requires slug confirmation.
		const wrong = await app.request("/v1/tenant", { method: "DELETE", token: apiKey, body: { confirm: "wrong" } });
		assert.equal(wrong.status, 400);
		const deleted = await app.request("/v1/tenant", { method: "DELETE", token: apiKey, body: { confirm: tenant.slug } });
		assert.equal(deleted.status, 200);
		assert.equal(deleted.json.deleted, true);
		assert.equal(deleted.json.cellCleanupRequired, true);
		const after = await app.request("/v1/me", { token: apiKey });
		assert.equal(after.status, 401);
		assert.equal(app.store.getTenant(tenant.id).email, `deleted+${tenant.id}@invalid`);
		assert.equal(app.store.listAudit(tenant.id).some((entry) => JSON.stringify(entry).includes("frank@example.com")), false);
	} finally {
		await app.close();
	}
});

test("rate limiting returns 429 with Retry-After", async () => {
	const app = await startApp({ config: { requestsPerMinute: 2 } });
	try {
		const signup = await app.request("/v1/signup", { method: "POST", body: { email: "gina@example.com" } });
		const key = signup.json.apiKey;
		assert.equal((await app.request("/v1/me", { token: key })).status, 200);
		assert.equal((await app.request("/v1/me", { token: key })).status, 200);
		const limited = await app.request("/v1/me", { token: key });
		assert.equal(limited.status, 429);
		assert.ok(Number(limited.headers.get("retry-after")) >= 1);
	} finally {
		await app.close();
	}
});

test("metrics and health endpoints respond", async () => {
	const app = await startApp();
	try {
		assert.equal((await app.request("/healthz")).json.status, "ok");
		assert.equal((await app.request("/readyz")).json.status, "ready");
		const metrics = await app.request("/metrics");
		assert.equal(metrics.status, 200);
		assert.match(metrics.text, /bearwarden_control_plane_tenants_active 0/);
		const plans = await app.request("/v1/plans");
		assert.equal(plans.json.plans.length, 5);
		assert.equal(plans.json.plans.find((plan) => plan.id === "pro").priceMonthlyCents, 499);
	} finally {
		await app.close();
	}
});

test("Stripe signature helper rejects stale timestamps and tampering", () => {
	const payload = JSON.stringify({ id: "evt_1", type: "test" });
	const now = 1_800_000_000;
	const header = signStripePayload(payload, "secret", now);
	assert.equal(verifyStripeSignature(payload, header, "secret", { now }).ok, true);
	assert.equal(verifyStripeSignature(`${payload} `, header, "secret", { now }).ok, false);
	assert.equal(verifyStripeSignature(payload, header, "secret", { now: now + 301 }).ok, false);
	assert.equal(verifyStripeSignature(payload, "", "secret", { now }).ok, false);
});

test("storage backend configuration validates env", () => {
	assert.deepEqual(resolveStorageConfig({}), { backend: "local", root: "./data/storage" });
	assert.throws(() => resolveStorageConfig({ STORAGE_BACKEND: "s3" }), /missing/);
	const s3 = resolveStorageConfig({
		STORAGE_BACKEND: "s3",
		STORAGE_BUCKET: "bw-vault",
		STORAGE_REGION: "us-east-1",
		STORAGE_ACCESS_KEY_ID: "id",
		STORAGE_SECRET_ACCESS_KEY: "secret",
		STORAGE_FORCE_PATH_STYLE: "true",
	});
	assert.equal(s3.backend, "s3");
	assert.equal(s3.bucket, "bw-vault");
	assert.equal(s3.forcePathStyle, true);
});
