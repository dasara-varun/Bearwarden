// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Entry point for the Bearwarden hosted control plane.
// Configuration is environment-only; see docs/control-plane.md.

import { createServer } from "node:http";
import { createApp } from "./app.mjs";
import { ControlPlaneStore } from "./store.mjs";
import { resolveStorageConfig } from "./storage.mjs";

const env = process.env;

function booleanEnv(name, fallback) {
	const value = env[name];
	if (value === undefined) return fallback;
	return ["1", "true", "yes", "on"].includes(value.toLowerCase());
}

const stripeSecretKey = env.STRIPE_SECRET_KEY ?? "";
const stripePrices = {
	pro: {
		monthly: env.STRIPE_PRICE_PRO_MONTHLY ?? "",
		yearly: env.STRIPE_PRICE_PRO_YEARLY ?? "",
	},
	family: {
		monthly: env.STRIPE_PRICE_FAMILY_MONTHLY ?? "",
		yearly: env.STRIPE_PRICE_FAMILY_YEARLY ?? "",
	},
	team: {
		monthly: env.STRIPE_PRICE_TEAM_MONTHLY ?? "",
		yearly: env.STRIPE_PRICE_TEAM_YEARLY ?? "",
	},
};

const storage = resolveStorageConfig(env);
const store = new ControlPlaneStore(env.DATABASE_PATH || "./data/control-plane.sqlite");

const logger = {
	info(fields, message) {
		process.stdout.write(`${JSON.stringify({ level: "info", time: new Date().toISOString(), msg: message, ...fields })}\n`);
	},
	error(fields, message) {
		process.stderr.write(`${JSON.stringify({ level: "error", time: new Date().toISOString(), msg: message, ...fields })}\n`);
	},
};

if (!env.CONTROL_PLANE_ADMIN_TOKEN) {
	logger.info({}, "CONTROL_PLANE_ADMIN_TOKEN is not set; admin endpoints are disabled");
}

const { handler, settings } = createApp({
	store,
	config: {
		adminToken: env.CONTROL_PLANE_ADMIN_TOKEN ?? "",
		allowMockBilling: booleanEnv("ALLOW_MOCK_BILLING", !stripeSecretKey),
		stripeSecretKey,
		stripeWebhookSecret: env.STRIPE_WEBHOOK_SECRET ?? "",
		stripePrices,
		stripeApiBase: env.STRIPE_API_BASE || "https://api.stripe.com",
		tenantBaseDomain: env.TENANT_BASE_DOMAIN || "bearwarden.app",
		appBaseUrl: env.APP_BASE_URL || "https://bearwarden.app",
		storage,
		requestsPerMinute: Number.parseInt(env.RATE_LIMIT_PER_MINUTE ?? "120", 10) || 120,
		signupsPerMinute: Number.parseInt(env.SIGNUPS_PER_MINUTE ?? "10", 10) || 10,
	},
	logger,
});

const server = createServer((req, res) => {
	void handler(req, res);
});
const host = env.HOST || "127.0.0.1";
const port = Number.parseInt(env.PORT ?? "8787", 10);

server.listen(port, host, () => {
	logger.info(
		{
			host,
			port,
			storageBackend: settings.storage.backend,
			mockBilling: settings.allowMockBilling,
		},
		"bearwarden control plane listening",
	);
});

function shutdown(signal) {
	logger.info({ signal }, "shutting down");
	server.close(() => {
		store.close();
		process.exit(0);
	});
	setTimeout(() => process.exit(1), 5000).unref();
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
