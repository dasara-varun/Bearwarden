// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// HTTP API for the Bearwarden hosted control plane. Zero npm dependencies.
//
// The control plane manages tenant metadata, plans/entitlements, storage quota
// accounting, API keys, audit events, and Stripe webhooks. It never sees vault
// plaintext, master passwords, or vault encryption keys.

import { timingSafeEqual } from "node:crypto";
import { entitlementsFor, isPlan, planCatalog, ADDON_BLOCK_BYTES, ADDON_BLOCK_PRICE_CENTS } from "./plans.mjs";
import { describeStorage } from "./storage.mjs";
import { planFromObject, verifyStripeSignature } from "./stripe.mjs";

class HttpError extends Error {
	constructor(status, code, message) {
		super(message);
		this.status = status;
		this.code = code;
	}
}

function badRequest(message, code = "bad_request") {
	return new HttpError(400, code, message);
}

function safeEqual(left, right) {
	const a = Buffer.from(String(left ?? ""));
	const b = Buffer.from(String(right ?? ""));
	if (a.length === 0 || a.length !== b.length) return false;
	return timingSafeEqual(a, b);
}

function clientIp(req) {
	const forwarded = req.headers["x-forwarded-for"];
	if (typeof forwarded === "string" && forwarded.trim()) {
		return forwarded.split(",")[0].trim();
	}
	return req.socket?.remoteAddress ?? "unknown";
}

function bearerToken(req) {
	const header = req.headers.authorization;
	if (typeof header === "string" && header.toLowerCase().startsWith("bearer ")) {
		return header.slice(7).trim();
	}
	const apiKey = req.headers["x-api-key"];
	return typeof apiKey === "string" ? apiKey.trim() : null;
}

async function readBody(req, maxBytes) {
	const chunks = [];
	let size = 0;
	for await (const chunk of req) {
		size += chunk.length;
		if (size > maxBytes) {
			throw new HttpError(413, "payload_too_large", "Request body is too large");
		}
		chunks.push(chunk);
	}
	return Buffer.concat(chunks);
}

function parseJsonBody(buffer) {
	if (buffer.length === 0) return {};
	let value;
	try {
		value = JSON.parse(buffer.toString("utf8"));
	} catch {
		throw badRequest("Request body must be valid JSON", "invalid_json");
	}
	if (value === null || typeof value !== "object" || Array.isArray(value)) {
		throw badRequest("Request body must be a JSON object", "invalid_json");
	}
	return value;
}

function optionalNonNegativeInt(value, field, fallback = undefined) {
	if (value === undefined || value === null) return fallback;
	const number = Number(value);
	if (!Number.isInteger(number) || number < 0) {
		throw badRequest(`${field} must be a non-negative integer`, "invalid_field");
	}
	return number;
}

function optionalPositiveInt(value, field, fallback = undefined) {
	if (value === undefined || value === null) return fallback;
	const number = Number(value);
	if (!Number.isInteger(number) || number < 1) {
		throw badRequest(`${field} must be a positive integer`, "invalid_field");
	}
	return number;
}

export function createApp({
	store,
	config = {},
	fetchImpl = globalThis.fetch,
	now = () => Date.now(),
	logger = null,
}) {
	const settings = {
		adminToken: config.adminToken ?? "",
		allowMockBilling: config.allowMockBilling ?? true,
		stripeSecretKey: config.stripeSecretKey ?? "",
		stripeWebhookSecret: config.stripeWebhookSecret ?? "",
		stripePrices: config.stripePrices ?? {},
		stripeApiBase: config.stripeApiBase ?? "https://api.stripe.com",
		tenantBaseDomain: config.tenantBaseDomain ?? "bearwarden.app",
		appBaseUrl: (config.appBaseUrl ?? "https://bearwarden.app").replace(/\/+$/, ""),
		storage: config.storage ?? { backend: "local", root: "./data/storage" },
		requestsPerMinute: config.requestsPerMinute ?? 120,
		signupsPerMinute: config.signupsPerMinute ?? 10,
		requestMaxBytes: config.requestMaxBytes ?? 256 * 1024,
	};
	const metricsCounters = { requests: 0, signups: 0, webhooks: 0, checkoutErrors: 0 };
	const rateBuckets = new Map();

	function rateLimit(key, limit) {
		const windowMs = 60_000;
		const current = now();
		let bucket = rateBuckets.get(key);
		if (!bucket || current - bucket.start >= windowMs) {
			bucket = { start: current, count: 0 };
			rateBuckets.set(key, bucket);
			if (rateBuckets.size > 10_000) {
				for (const [existingKey, value] of rateBuckets) {
					if (current - value.start >= windowMs) rateBuckets.delete(existingKey);
				}
			}
		}
		bucket.count += 1;
		if (bucket.count > limit) {
			const retryAfter = Math.max(1, Math.ceil((bucket.start + windowMs - current) / 1000));
			throw Object.assign(new HttpError(429, "rate_limited", "Too many requests"), { retryAfter });
		}
	}

	function tenantView(tenant) {
		const usage = store.getUsage(tenant.id);
		let entitlements = null;
		try {
			entitlements = entitlementsFor(tenant.plan, {
				seats: tenant.seats,
				addonBytes: tenant.addonBytes,
				customStorageBytes: tenant.customStorageBytes,
			});
		} catch {
			entitlements = null;
		}
		return {
			tenant: {
				id: tenant.id,
				email: tenant.email,
				slug: tenant.slug,
				plan: tenant.plan,
				status: tenant.status,
				seats: tenant.seats,
				addonBytes: tenant.addonBytes,
				createdAt: tenant.createdAt,
				updatedAt: tenant.updatedAt,
				stripeCustomerId: tenant.stripeCustomerId,
				stripeSubscriptionId: tenant.stripeSubscriptionId,
			},
			entitlements,
			usage: { bytes: usage.bytes, updatedAt: usage.updatedAt },
			storage: describeStorage(settings.storage, tenant.id),
			endpoints: {
				web: `https://${tenant.slug}.${settings.tenantBaseDomain}`,
				api: `https://${tenant.slug}.${settings.tenantBaseDomain}/api`,
				controlPlane: settings.appBaseUrl,
			},
		};
	}

	function requireTenant(req) {
		const token = bearerToken(req);
		const auth = token ? store.authenticateApiKey(token) : null;
		if (!auth) {
			throw new HttpError(401, "invalid_api_key", "A valid Bearwarden API key is required");
		}
		if (auth.tenant.status === "suspended") {
			throw new HttpError(403, "tenant_suspended", "This tenant is suspended");
		}
		if (auth.tenant.status === "deleted") {
			throw new HttpError(401, "invalid_api_key", "This tenant was deleted");
		}
		return auth;
	}

	function isAdmin(req) {
		return Boolean(settings.adminToken) && safeEqual(bearerToken(req), settings.adminToken);
	}

	function requireAdmin(req) {
		if (!isAdmin(req)) {
			throw new HttpError(403, "admin_required", "Admin authentication is required");
		}
	}

	function validatePlanChange(body, currentTenant = null) {
		if (body.plan !== undefined && !isPlan(body.plan)) {
			throw badRequest("Unknown plan", "invalid_plan");
		}
		const plan = body.plan ?? currentTenant?.plan ?? "free";
		const seats = optionalPositiveInt(body.seats, "seats", currentTenant?.seats ?? 1);
		const addonBytes = optionalNonNegativeInt(body.addonBytes, "addonBytes", currentTenant?.addonBytes ?? 0);
		const customStorageBytes = optionalNonNegativeInt(
			body.customStorageBytes,
			"customStorageBytes",
			currentTenant?.customStorageBytes ?? null,
		);
		try {
			const entitlements = entitlementsFor(plan, { seats, addonBytes, customStorageBytes });
			return { plan, seats, addonBytes, customStorageBytes, entitlements };
		} catch (error) {
			throw badRequest(error.message, "invalid_plan");
		}
	}

	async function createStripeCheckout(tenant, body) {
		const plan = body.plan;
		if (!isPlan(plan) || plan === "free" || plan === "enterprise") {
			throw badRequest("Checkout is only available for Pro, Family, and Team plans", "invalid_plan");
		}
		const interval = body.interval === "yearly" ? "yearly" : "monthly";
		const priceId = settings.stripePrices?.[plan]?.[interval];
		if (settings.stripeSecretKey && priceId) {
			const seats = plan === "team" ? optionalPositiveInt(body.seats, "seats", 1) : 1;
			const form = new URLSearchParams();
			form.set("mode", "subscription");
			form.set("success_url", `${settings.appBaseUrl}/billing/success?session_id={CHECKOUT_SESSION_ID}`);
			form.set("cancel_url", `${settings.appBaseUrl}/billing/cancelled`);
			form.set("client_reference_id", tenant.id);
			form.set("line_items[0][price]", priceId);
			form.set("line_items[0][quantity]", String(seats));
			form.set("metadata[tenantId]", tenant.id);
			form.set("metadata[plan]", plan);
			form.set("metadata[interval]", interval);
			form.set("metadata[seats]", String(seats));
			form.set("subscription_data[metadata][tenantId]", tenant.id);
			form.set("subscription_data[metadata][plan]", plan);
			form.set("subscription_data[metadata][interval]", interval);
			form.set("subscription_data[metadata][seats]", String(seats));
			if (tenant.stripeCustomerId) form.set("customer", tenant.stripeCustomerId);
			else form.set("customer_email", tenant.email);
			let response;
			try {
				response = await fetchImpl(`${settings.stripeApiBase}/v1/checkout/sessions`, {
					method: "POST",
					headers: {
						Authorization: `Bearer ${settings.stripeSecretKey}`,
						"Content-Type": "application/x-www-form-urlencoded",
					},
					body: form.toString(),
				});
			} catch {
				metricsCounters.checkoutErrors += 1;
				throw new HttpError(502, "stripe_unreachable", "Could not reach Stripe");
			}
			const text = await response.text();
			let payload;
			try {
				payload = JSON.parse(text);
			} catch {
				payload = null;
			}
			if (!response.ok || !payload?.url || !payload?.id) {
				metricsCounters.checkoutErrors += 1;
				const message = payload?.error?.message ?? "Stripe rejected the checkout request";
				throw new HttpError(502, "stripe_error", message);
			}
			store.audit(tenant.id, "tenant", "checkout.created", { plan, interval, seats, provider: "stripe" });
			return { mode: "stripe", id: payload.id, url: payload.url, plan, interval, seats };
		}
		return {
			ok: false,
			plan,
			interval,
			message:
				"Stripe is not configured (missing STRIPE_SECRET_KEY or price id). Configure Stripe, or use the local mock checkout when mock billing is enabled.",
		};
	}

	function handleStripeEvent(event) {
		const type = event.type;
		const object = event.data?.object ?? {};
		const customerId = typeof object.customer === "string" ? object.customer : null;
		if (type === "checkout.session.completed") {
			const tenantId = object.client_reference_id ?? object.metadata?.tenantId;
			const tenant = tenantId ? store.getTenant(tenantId) : null;
			if (!tenant || tenant.status === "deleted") return;
			const resolved = planFromObject(object, {});
			const plan = object.metadata?.plan;
			if (!isPlan(plan) || plan === "free") return;
			let seats = Number.parseInt(object.metadata?.seats ?? "1", 10);
			if (!Number.isFinite(seats) || seats < 1) seats = 1;
			validatePlanChange({ plan, seats, addonBytes: 0 });
			store.updateTenant(
				tenant.id,
				{
					plan,
					seats,
					status: "active",
					stripeCustomerId: customerId,
					stripeSubscriptionId: typeof object.subscription === "string" ? object.subscription : null,
				},
				"stripe",
			);
			store.audit(tenant.id, "stripe", "subscription.activated", { plan, interval: resolved.interval, seats });
			return;
		}
		if (type === "customer.subscription.updated" || type === "customer.subscription.created") {
			const tenant =
				(object.metadata?.tenantId && store.getTenant(object.metadata.tenantId)) ||
				store.findTenantByStripe({ customerId, subscriptionId: object.id });
			if (!tenant || tenant.status === "deleted") return;
			const plan = object.metadata?.plan;
			const resolved = planFromObject(
				{ ...object, metadata: { ...object.metadata, plan } },
				settings.stripePrices,
			);
			if (["active", "trialing"].includes(object.status) && isPlan(resolved.plan) && resolved.plan !== "free") {
				let seats = resolved.seats ?? 1;
				if (!Number.isFinite(seats) || seats < 1) seats = 1;
				validatePlanChange({ plan: resolved.plan, seats });
				store.updateTenant(
					tenant.id,
					{
						plan: resolved.plan,
						seats,
						status: "active",
						stripeCustomerId: customerId,
						stripeSubscriptionId: object.id ?? null,
					},
					"stripe",
				);
				store.audit(tenant.id, "stripe", "subscription.updated", { plan: resolved.plan, status: object.status });
			} else {
				store.audit(tenant.id, "stripe", "subscription.status_changed", { status: object.status ?? "unknown" });
			}
			return;
		}
		if (type === "customer.subscription.deleted") {
			const tenant =
				(object.metadata?.tenantId && store.getTenant(object.metadata.tenantId)) ||
				store.findTenantByStripe({ customerId, subscriptionId: object.id });
			if (!tenant || tenant.status === "deleted") return;
			store.updateTenant(
				tenant.id,
				{ plan: "free", seats: 1, addonBytes: 0, stripeSubscriptionId: null },
				"stripe",
			);
			store.audit(tenant.id, "stripe", "subscription.deleted", { plan: "free" });
			return;
		}
		if (type === "invoice.payment_failed") {
			const tenant = store.findTenantByStripe({ customerId });
			if (tenant && tenant.status !== "deleted") {
				store.audit(tenant.id, "stripe", "invoice.payment_failed", { invoiceId: object.id ?? null });
			}
		}
	}

	function metricsText() {
		const counts = store.counts();
		return [
			"# HELP bearwarden_control_plane_requests_total HTTP requests handled.",
			"# TYPE bearwarden_control_plane_requests_total counter",
			`bearwarden_control_plane_requests_total ${metricsCounters.requests}`,
			"# HELP bearwarden_control_plane_signups_total Tenants created via signup.",
			"# TYPE bearwarden_control_plane_signups_total counter",
			`bearwarden_control_plane_signups_total ${metricsCounters.signups}`,
			"# HELP bearwarden_control_plane_webhooks_total Stripe webhook events accepted.",
			"# TYPE bearwarden_control_plane_webhooks_total counter",
			`bearwarden_control_plane_webhooks_total ${metricsCounters.webhooks}`,
			"# HELP bearwarden_control_plane_tenants_active Active tenants.",
			"# TYPE bearwarden_control_plane_tenants_active gauge",
			`bearwarden_control_plane_tenants_active ${counts.tenants}`,
			"# HELP bearwarden_control_plane_storage_bytes Reported tenant storage usage.",
			"# TYPE bearwarden_control_plane_storage_bytes gauge",
			`bearwarden_control_plane_storage_bytes ${counts.storageBytes}`,
			"",
		].join("\n");
	}

	async function route(req, res, url) {
		const method = req.method ?? "GET";
		const path = url.pathname.replace(/\/+$/, "") || "/";

		if (method === "GET" && path === "/healthz") {
			return { status: 200, body: { status: "ok", service: "bearwarden-control-plane" } };
		}
		if (method === "GET" && path === "/readyz") {
			return { status: 200, body: { status: "ready", tenantsActive: store.counts().tenants } };
		}
		if (method === "GET" && path === "/metrics") {
			return { status: 200, text: metricsText(), contentType: "text/plain; version=0.0.4; charset=utf-8" };
		}
		if (method === "GET" && path === "/v1/plans") {
			return {
				status: 200,
				body: {
					plans: planCatalog(),
					storageAddon: { blockBytes: ADDON_BLOCK_BYTES, priceCentsPerBlock: ADDON_BLOCK_PRICE_CENTS, maxPlan: "enterprise" },
				},
			};
		}

		if (method === "POST" && path === "/webhooks/stripe") {
			if (!settings.stripeWebhookSecret) {
				throw new HttpError(503, "webhook_not_configured", "Stripe webhook secret is not configured");
			}
			const raw = await readBody(req, settings.requestMaxBytes);
			const signature = req.headers["stripe-signature"];
			const verdict = verifyStripeSignature(raw, String(signature ?? ""), settings.stripeWebhookSecret, {
				now: Math.floor(now() / 1000),
			});
			if (!verdict.ok) {
				throw new HttpError(400, "invalid_signature", `Stripe signature rejected (${verdict.reason})`);
			}
			let event;
			try {
				event = JSON.parse(raw.toString("utf8"));
			} catch {
				throw badRequest("Webhook payload is not JSON", "invalid_json");
			}
			if (!event?.id || !event?.type) {
				throw badRequest("Webhook event is missing id or type", "invalid_event");
			}
			const duplicate = store.recordWebhookEvent(String(event.id), String(event.type));
			if (!duplicate) handleStripeEvent(event);
			metricsCounters.webhooks += 1;
			return { status: 200, body: { received: true, duplicate, type: event.type } };
		}

		if (method === "POST" && path === "/v1/signup") {
			rateLimit(`signup:${clientIp(req)}`, settings.signupsPerMinute);
			const body = parseJsonBody(await readBody(req, settings.requestMaxBytes));
			const { tenant, apiKey } = store.createTenant({ email: body.email, slug: body.slug, actor: "signup" });
			metricsCounters.signups += 1;
			const view = tenantView(tenant);
			return {
				status: 201,
				body: {
					...view,
					apiKey,
					warning: "Store this API key now; it is shown only once.",
				},
			};
		}

		if (path.startsWith("/admin/")) {
			requireAdmin(req);
			if (method === "GET" && path === "/admin/tenants") {
				const limit = Number.parseInt(url.searchParams.get("limit") ?? "100", 10);
				const tenants = store.listTenants(Number.isFinite(limit) ? limit : 100).map((tenant) => {
					const view = tenantView(tenant);
					return { ...view.tenant, usage: view.usage, entitlements: view.entitlements };
				});
				return { status: 200, body: { tenants } };
			}
			const match = path.match(/^\/admin\/tenants\/([^/]+)(?:\/(plan|suspend))?$/);
			if (match) {
				const tenantId = decodeURIComponent(match[1]);
				const action = match[2];
				const tenant = store.getTenant(tenantId);
				if (!tenant) throw new HttpError(404, "tenant_not_found", "Tenant not found");
				if (method === "GET" && !action) {
					return { status: 200, body: { ...tenantView(tenant), audit: store.listAudit(tenantId, 50) } };
				}
				if (method === "POST" && action === "plan") {
					const body = parseJsonBody(await readBody(req, settings.requestMaxBytes));
					const validated = validatePlanChange(body, tenant);
					const updated = store.updateTenant(
						tenantId,
						{
							plan: validated.plan,
							seats: validated.seats,
							addonBytes: validated.addonBytes,
							customStorageBytes: validated.customStorageBytes,
						},
						"admin",
					);
					return { status: 200, body: tenantView(updated) };
				}
				if (method === "POST" && action === "suspend") {
					const body = parseJsonBody(await readBody(req, settings.requestMaxBytes));
					const status = body.suspend === false ? "active" : "suspended";
					const updated = store.updateTenant(tenantId, { status }, "admin");
					return { status: 200, body: tenantView(updated) };
				}
				if (method === "DELETE" && !action) {
					const receipt = store.deleteTenant(tenantId, "admin");
					return { status: 200, body: receipt };
				}
			}
			throw new HttpError(404, "not_found", "Unknown admin endpoint");
		}

		if (path.startsWith("/v1/")) {
			const body =
				["POST", "PUT", "PATCH", "DELETE"].includes(method)
					? await readBody(req, settings.requestMaxBytes)
					: Buffer.alloc(0);

			if (method === "POST" && path === "/v1/dev/complete-checkout") {
				if (!settings.allowMockBilling) {
					throw new HttpError(403, "mock_billing_disabled", "Mock billing is disabled");
				}
				const auth = requireTenant(req);
				const payload = parseJsonBody(body);
				const validated = validatePlanChange(payload, auth.tenant);
				const updated = store.updateTenant(
					auth.tenant.id,
					{
						plan: validated.plan,
						seats: validated.seats,
						addonBytes: validated.addonBytes,
						customStorageBytes: validated.customStorageBytes,
						status: "active",
					},
					"mock-billing",
				);
				store.audit(auth.tenant.id, "mock-billing", "mock_checkout.completed", {
					plan: validated.plan,
					seats: validated.seats,
				});
				return { status: 200, body: tenantView(updated) };
			}

			const auth = requireTenant(req);
			rateLimit(`key:${auth.keyId}`, settings.requestsPerMinute);
			const tenant = auth.tenant;

			if (method === "GET" && path === "/v1/me") {
				return { status: 200, body: tenantView(tenant) };
			}
			if (method === "GET" && path === "/v1/entitlements") {
				const view = tenantView(tenant);
				return { status: 200, body: { plan: view.tenant.plan, entitlements: view.entitlements, usage: view.usage } };
			}
			if (method === "POST" && path === "/v1/usage") {
				const payload = parseJsonBody(body);
				if (payload.bytes === undefined) throw badRequest("bytes is required", "invalid_usage");
				const usage = store.setUsage(tenant.id, payload.bytes);
				const view = tenantView(tenant);
				const quota = view.entitlements?.storageBytes ?? null;
				const allowed = quota === null ? true : usage.bytes <= quota;
				if (!allowed) {
					store.audit(tenant.id, "tenant", "quota.exceeded", { usage: usage.bytes, quota });
				}
				return {
					status: 200,
					body: {
						usage,
						quotaBytes: quota,
						allowed,
						overBy: quota === null ? 0 : Math.max(0, usage.bytes - quota),
					},
				};
			}
			if (method === "POST" && path === "/v1/checkout") {
				const payload = parseJsonBody(body);
				const result = await createStripeCheckout(tenant, payload);
				if (result.ok === false) {
					if (!settings.allowMockBilling) {
						throw new HttpError(503, "stripe_not_configured", result.message);
					}
					const mockId = `mock_cs_${tenant.id}_${now()}`;
					store.audit(tenant.id, "tenant", "checkout.created", {
						plan: result.plan,
						interval: result.interval,
						provider: "mock",
					});
					return {
						status: 200,
						body: {
							mode: "mock",
							id: mockId,
							url: null,
							plan: result.plan,
							interval: result.interval,
							message: result.message,
						},
					};
				}
				return { status: 200, body: result };
			}
			if (method === "POST" && path === "/v1/api-keys/rotate") {
				const apiKey = store.rotateApiKey(tenant.id);
				return { status: 200, body: { apiKey, warning: "Store this API key now; it is shown only once. The previous key was revoked." } };
			}
			if (method === "GET" && path === "/v1/export") {
				const view = tenantView(tenant);
				return {
					status: 200,
					body: {
						...store.exportTenant(tenant.id),
						entitlements: view.entitlements,
					},
				};
			}
			if (method === "GET" && path === "/v1/audit") {
				const view = tenantView(tenant);
				if (!view.entitlements?.auditLog) {
					throw new HttpError(403, "feature_not_in_plan", "Audit log export requires the Team plan or higher");
				}
				const limit = Number.parseInt(url.searchParams.get("limit") ?? "100", 10);
				return { status: 200, body: { events: store.listAudit(tenant.id, Number.isFinite(limit) ? limit : 100) } };
			}
			if (method === "DELETE" && path === "/v1/tenant") {
				const payload = parseJsonBody(body);
				if (payload.confirm !== tenant.slug) {
					throw badRequest("Set confirm to your tenant slug to delete the tenant", "confirmation_required");
				}
				const receipt = store.deleteTenant(tenant.id, "tenant");
				return { status: 200, body: receipt };
			}
		}

		throw new HttpError(404, "not_found", "Unknown endpoint");
	}

	async function handler(req, res) {
		metricsCounters.requests += 1;
		const url = new URL(req.url ?? "/", "http://control-plane.local");
		let status = 500;
		let payload = null;
		let text = null;
		let contentType = "application/json; charset=utf-8";
		let extraHeaders = {};
		try {
			const result = await route(req, res, url);
			status = result.status;
			if (result.text !== undefined) {
				text = result.text;
				contentType = result.contentType ?? "text/plain; charset=utf-8";
			} else {
				payload = result.body;
			}
		} catch (error) {
			if (error instanceof HttpError) {
				status = error.status;
				payload = { error: { code: error.code, message: error.message } };
				if (error.retryAfter) extraHeaders["Retry-After"] = String(error.retryAfter);
			} else if (
				Number.isInteger(error?.status) &&
				error.status >= 400 &&
				error.status < 500 &&
				typeof error.code === "string"
			) {
				status = error.status;
				payload = { error: { code: error.code, message: error.message } };
			} else {
				status = 500;
				payload = { error: { code: "internal_error", message: "Internal server error" } };
				if (logger?.error) logger.error({ err: String(error?.stack ?? error) }, "control-plane request failed");
			}
		}
		if (logger?.info && !["/healthz", "/readyz", "/metrics"].includes(url.pathname)) {
			logger.info({ method: req.method, path: url.pathname, status }, "request");
		}
		const body = text ?? JSON.stringify(payload);
		res.writeHead(status, {
			"Content-Type": contentType,
			"Content-Length": Buffer.byteLength(body),
			"Cache-Control": "no-store",
			"X-Content-Type-Options": "nosniff",
			"Referrer-Policy": "no-referrer",
			...extraHeaders,
		});
		res.end(body);
	}

	return { handler, settings };
}
