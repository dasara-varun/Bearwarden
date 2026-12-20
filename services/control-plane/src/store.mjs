// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// SQLite-backed tenant/control-plane store. Uses Node's built-in node:sqlite so
// the service has zero npm dependencies.

import { DatabaseSync } from "node:sqlite";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

function nowSeconds() {
	return Math.floor(Date.now() / 1000);
}

export function hashApiKey(raw) {
	return createHash("sha256").update(raw).digest("hex");
}

function newApiKey() {
	const raw = `bw_live_${randomBytes(24).toString("hex")}`;
	return { raw, hash: hashApiKey(raw), prefix: raw.slice(0, 12) };
}

function newTenantId() {
	return `t_${randomBytes(8).toString("hex")}`;
}

function slugify(input) {
	return String(input)
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, "-")
		.replace(/^-+|-+$/g, "")
		.slice(0, 24);
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS tenants (
	id TEXT PRIMARY KEY,
	email TEXT NOT NULL,
	slug TEXT NOT NULL UNIQUE,
	plan TEXT NOT NULL DEFAULT 'free',
	status TEXT NOT NULL DEFAULT 'active',
	seats INTEGER NOT NULL DEFAULT 1,
	addon_bytes INTEGER NOT NULL DEFAULT 0,
	custom_storage_bytes INTEGER,
	stripe_customer_id TEXT,
	stripe_subscription_id TEXT,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	deprovisioned_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS tenants_email_active ON tenants(email) WHERE deprovisioned_at IS NULL;
CREATE TABLE IF NOT EXISTS api_keys (
	id TEXT PRIMARY KEY,
	tenant_id TEXT NOT NULL,
	key_hash TEXT NOT NULL UNIQUE,
	prefix TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS usage (
	tenant_id TEXT PRIMARY KEY,
	bytes INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_events (
	id TEXT PRIMARY KEY,
	type TEXT NOT NULL,
	received_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id TEXT,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	detail TEXT,
	created_at INTEGER NOT NULL
);
`;

export class ControlPlaneStore {
	/** @param {string} path Filesystem path or ":memory:" */
	constructor(path = ":memory:") {
		if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
		this.db = new DatabaseSync(path);
		this.db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;");
		this.db.exec(SCHEMA);
	}

	close() {
		this.db.close();
	}

	audit(tenantId, actor, action, detail = null) {
		this.db
			.prepare(
				"INSERT INTO audit_log (tenant_id, actor, action, detail, created_at) VALUES (?, ?, ?, ?, ?)",
			)
			.run(tenantId, actor, action, detail ? JSON.stringify(detail) : null, nowSeconds());
	}

	listAudit(tenantId, limit = 100) {
		const rows = this.db
			.prepare(
				"SELECT id, tenant_id, actor, action, detail, created_at FROM audit_log WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
			)
			.all(tenantId, Math.min(Math.max(limit, 1), 500));
		return rows.map((row) => ({
			id: row.id,
			tenantId: row.tenant_id,
			actor: row.actor,
			action: row.action,
			detail: row.detail ? JSON.parse(row.detail) : null,
			createdAt: row.created_at,
		}));
	}

	/** @param {{ email: string, slug?: string | null, actor?: string }} input */
	createTenant(input) {
		const email = String(input.email ?? "").trim().toLowerCase();
		if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
			throw Object.assign(new Error("A valid email address is required"), { status: 400, code: "invalid_email" });
		}
		const existing = this.db
			.prepare("SELECT id FROM tenants WHERE email = ? AND deprovisioned_at IS NULL")
			.get(email);
		if (existing) {
			throw Object.assign(new Error("A tenant already exists for this email"), { status: 409, code: "email_taken" });
		}
		let slug = input.slug ? slugify(input.slug) : slugify(email.split("@")[0]);
		if (!slug || slug.length < 3) slug = `vault-${randomBytes(2).toString("hex")}`;
		if (input.slug && slug !== String(input.slug).toLowerCase()) {
			throw Object.assign(new Error("Slug must contain 3-32 lowercase letters, digits, or hyphens"), { status: 400, code: "invalid_slug" });
		}
		if (slug.length < 3) {
			throw Object.assign(new Error("Slug must be at least 3 characters"), { status: 400, code: "invalid_slug" });
		}
		let candidate = slug;
		for (let attempt = 0; attempt < 20; attempt += 1) {
			const taken = this.db.prepare("SELECT id FROM tenants WHERE slug = ?").get(candidate);
			if (!taken) break;
			if (input.slug) {
				throw Object.assign(new Error("That slug is already taken"), { status: 409, code: "slug_taken" });
			}
			candidate = `${slug}-${randomBytes(2).toString("hex")}`;
		}
		slug = candidate;
		const id = newTenantId();
		const now = nowSeconds();
		const apiKey = newApiKey();
		this.db.exec("BEGIN IMMEDIATE");
		try {
			this.db
				.prepare(
					"INSERT INTO tenants (id, email, slug, plan, status, seats, addon_bytes, created_at, updated_at) VALUES (?, ?, ?, 'free', 'active', 1, 0, ?, ?)",
				)
				.run(id, email, slug, now, now);
			this.db.prepare("INSERT INTO usage (tenant_id, bytes, updated_at) VALUES (?, 0, ?)").run(id, now);
			this.db
				.prepare("INSERT INTO api_keys (id, tenant_id, key_hash, prefix, created_at) VALUES (?, ?, ?, ?, ?)")
				.run(`key_${randomUUID()}`, id, apiKey.hash, apiKey.prefix, now);
			this.audit(id, input.actor ?? "signup", "tenant.created", { plan: "free" });
			this.db.exec("COMMIT");
		} catch (error) {
			this.db.exec("ROLLBACK");
			throw error;
		}
		return { tenant: this.getTenant(id), apiKey: apiKey.raw };
	}

	getTenant(id) {
		const row = this.db
			.prepare(
				"SELECT id, email, slug, plan, status, seats, addon_bytes, custom_storage_bytes, stripe_customer_id, stripe_subscription_id, created_at, updated_at, deprovisioned_at FROM tenants WHERE id = ?",
			)
			.get(id);
		if (!row) return null;
		return {
			id: row.id,
			email: row.email,
			slug: row.slug,
			plan: row.plan,
			status: row.status,
			seats: row.seats,
			addonBytes: row.addon_bytes,
			customStorageBytes: row.custom_storage_bytes,
			stripeCustomerId: row.stripe_customer_id,
			stripeSubscriptionId: row.stripe_subscription_id,
			createdAt: row.created_at,
			updatedAt: row.updated_at,
			deprovisionedAt: row.deprovisioned_at,
		};
	}

	getTenantBySlug(slug) {
		const row = this.db.prepare("SELECT id FROM tenants WHERE slug = ?").get(slug);
		return row ? this.getTenant(row.id) : null;
	}

	findTenantByStripe({ customerId, subscriptionId }) {
		if (subscriptionId) {
			const row = this.db
				.prepare("SELECT id FROM tenants WHERE stripe_subscription_id = ?")
				.get(subscriptionId);
			if (row) return this.getTenant(row.id);
		}
		if (customerId) {
			const row = this.db
				.prepare("SELECT id FROM tenants WHERE stripe_customer_id = ?")
				.get(customerId);
			if (row) return this.getTenant(row.id);
		}
		return null;
	}

	listTenants(limit = 100) {
		const rows = this.db
			.prepare("SELECT id FROM tenants ORDER BY created_at DESC LIMIT ?")
			.all(Math.min(Math.max(limit, 1), 500));
		return rows.map((row) => this.getTenant(row.id));
	}

	/** Resolve a raw API key to an active tenant. */
	authenticateApiKey(raw) {
		if (typeof raw !== "string" || !raw.startsWith("bw_live_")) return null;
		const row = this.db
			.prepare(
				"SELECT k.id AS key_id, k.revoked_at, t.id FROM api_keys k JOIN tenants t ON t.id = k.tenant_id WHERE k.key_hash = ?",
			)
			.get(hashApiKey(raw));
		if (!row || row.revoked_at) return null;
		const tenant = this.getTenant(row.id);
		if (!tenant || tenant.status === "deleted") return null;
		return { tenant, keyId: row.key_id };
	}

	rotateApiKey(tenantId, actor = "tenant") {
		const key = newApiKey();
		const now = nowSeconds();
		this.db.exec("BEGIN IMMEDIATE");
		try {
			this.db
				.prepare("UPDATE api_keys SET revoked_at = ? WHERE tenant_id = ? AND revoked_at IS NULL")
				.run(now, tenantId);
			this.db
				.prepare("INSERT INTO api_keys (id, tenant_id, key_hash, prefix, created_at) VALUES (?, ?, ?, ?, ?)")
				.run(`key_${randomUUID()}`, tenantId, key.hash, key.prefix, now);
			this.audit(tenantId, actor, "api_key.rotated", { prefix: key.prefix });
			this.db.exec("COMMIT");
		} catch (error) {
			this.db.exec("ROLLBACK");
			throw error;
		}
		return key.raw;
	}

	/** Update plan/seat/addon/status fields and audit the change. */
	updateTenant(tenantId, changes, actor = "system") {
		const tenant = this.getTenant(tenantId);
		if (!tenant) {
			throw Object.assign(new Error("Tenant not found"), { status: 404, code: "not_found" });
		}
		const next = {
			plan: changes.plan ?? tenant.plan,
			status: changes.status ?? tenant.status,
			seats: changes.seats ?? tenant.seats,
			addonBytes: changes.addonBytes ?? tenant.addonBytes,
			customStorageBytes:
				changes.customStorageBytes === undefined
					? tenant.customStorageBytes
					: changes.customStorageBytes,
			stripeCustomerId:
				changes.stripeCustomerId === undefined
					? tenant.stripeCustomerId
					: changes.stripeCustomerId,
			stripeSubscriptionId:
				changes.stripeSubscriptionId === undefined
					? tenant.stripeSubscriptionId
					: changes.stripeSubscriptionId,
		};
		this.db
			.prepare(
				`UPDATE tenants
				 SET plan = ?, status = ?, seats = ?, addon_bytes = ?, custom_storage_bytes = ?,
				     stripe_customer_id = ?, stripe_subscription_id = ?, updated_at = ?
				 WHERE id = ?`,
			)
			.run(
				next.plan,
				next.status,
				next.seats,
				next.addonBytes,
				next.customStorageBytes,
				next.stripeCustomerId,
				next.stripeSubscriptionId,
				nowSeconds(),
				tenantId,
			);
		this.audit(tenantId, actor, "tenant.updated", {
			plan: next.plan,
			status: next.status,
			seats: next.seats,
			addonBytes: next.addonBytes,
		});
		return this.getTenant(tenantId);
	}

	getUsage(tenantId) {
		const row = this.db.prepare("SELECT bytes, updated_at FROM usage WHERE tenant_id = ?").get(tenantId);
		return { bytes: row?.bytes ?? 0, updatedAt: row?.updated_at ?? null };
	}

	setUsage(tenantId, bytes) {
		const number = Number(bytes);
		if (!Number.isInteger(number) || number < 0) {
			throw Object.assign(new Error("usage bytes must be a non-negative integer"), { status: 400, code: "invalid_usage" });
		}
		const value = number;
		const now = nowSeconds();
		this.db
			.prepare(
				"INSERT INTO usage (tenant_id, bytes, updated_at) VALUES (?, ?, ?) ON CONFLICT(tenant_id) DO UPDATE SET bytes = excluded.bytes, updated_at = excluded.updated_at",
			)
			.run(tenantId, value, now);
		return { bytes: value, updatedAt: now };
	}

	/** Returns true if this webhook event id was seen before. */
	recordWebhookEvent(id, type) {
		const result = this.db
			.prepare("INSERT OR IGNORE INTO webhook_events (id, type, received_at) VALUES (?, ?, ?)")
			.run(id, type, nowSeconds());
		return result.changes === 0;
	}

	exportTenant(tenantId) {
		const tenant = this.getTenant(tenantId);
		if (!tenant) return null;
		return {
			exportedAt: nowSeconds(),
			tenant,
			usage: this.getUsage(tenantId),
			audit: this.listAudit(tenantId, 500),
			note: "Vault ciphertext is stored separately in the tenant's Vaultwarden cell and is exported by the client or server backup, not by this API.",
		};
	}

	/**
	 * GDPR erasure: remove PII, API keys, usage, and Stripe linkage while
	 * keeping a minimal non-identifying audit record. Returns a deletion receipt.
	 */
	deleteTenant(tenantId, actor = "tenant") {
		const tenant = this.getTenant(tenantId);
		if (!tenant) return null;
		const now = nowSeconds();
		this.db.exec("BEGIN IMMEDIATE");
		try {
			this.db
				.prepare("DELETE FROM api_keys WHERE tenant_id = ?")
				.run(tenantId);
			this.db.prepare("DELETE FROM usage WHERE tenant_id = ?").run(tenantId);
			this.db
				.prepare(
					`UPDATE tenants
					 SET email = ?, plan = 'deleted', status = 'deleted', seats = 0, addon_bytes = 0,
					     custom_storage_bytes = NULL, stripe_customer_id = NULL, stripe_subscription_id = NULL,
					     deprovisioned_at = ?, updated_at = ?
					 WHERE id = ?`,
				)
				.run(`deleted+${tenantId}@invalid`, now, now, tenantId);
			this.db
				.prepare("UPDATE audit_log SET detail = NULL WHERE tenant_id = ?")
				.run(tenantId);
			this.audit(tenantId, actor, "tenant.deleted", { deprovisionedAt: now });
			this.db.exec("COMMIT");
		} catch (error) {
			this.db.exec("ROLLBACK");
			throw error;
		}
		return {
			deleted: true,
			tenantId,
			slug: tenant.slug,
			deletedAt: now,
			cellCleanupRequired: true,
			note: "Control-plane PII and API keys were erased. The tenant's Vaultwarden cell data must be removed by the cell deprovisioning worker; the encrypted vault itself is unreadable without the user's master password.",
		};
	}

	counts() {
		const tenants = this.db
			.prepare("SELECT COUNT(*) AS count FROM tenants WHERE status = 'active'")
			.get().count;
		const deleted = this.db
			.prepare("SELECT COUNT(*) AS count FROM tenants WHERE status = 'deleted'")
			.get().count;
		const bytes = this.db.prepare("SELECT COALESCE(SUM(bytes), 0) AS total FROM usage").get().total;
		return { tenants, deleted, storageBytes: bytes };
	}
}
