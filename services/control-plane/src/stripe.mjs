// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Stripe webhook signature verification and price/plan mapping. Uses only
// node:crypto so it works without the Stripe SDK.

import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * Verify a `Stripe-Signature` header against the raw request body.
 * Header format: `t=<unix>,v1=<hex>[,v1=<hex>...]`.
 * @param {string | Buffer} payload
 * @param {string} header
 * @param {string} secret
 * @param {{ toleranceSeconds?: number, now?: number }} options
 */
export function verifyStripeSignature(payload, header, secret, options = {}) {
	const tolerance = options.toleranceSeconds ?? 300;
	const now = options.now ?? Math.floor(Date.now() / 1000);
	if (typeof header !== "string" || !header.trim()) {
		return { ok: false, reason: "missing_signature" };
	}
	if (typeof secret !== "string" || !secret) {
		return { ok: false, reason: "missing_secret" };
	}
	let timestamp = null;
	const signatures = [];
	for (const part of header.split(",")) {
		const [key, value] = part.split("=", 2).map((item) => item?.trim());
		if (key === "t" && /^\d+$/.test(value ?? "")) timestamp = Number(value);
		if (key === "v1" && /^[0-9a-f]{64}$/i.test(value ?? "")) signatures.push(value.toLowerCase());
	}
	if (!timestamp || signatures.length === 0) {
		return { ok: false, reason: "malformed_header" };
	}
	if (Math.abs(now - timestamp) > tolerance) {
		return { ok: false, reason: "timestamp_outside_tolerance" };
	}
	const body = Buffer.isBuffer(payload) ? payload.toString("utf8") : String(payload);
	const expected = createHmac("sha256", secret)
		.update(`${timestamp}.${body}`)
		.digest("hex");
	const expectedBuffer = Buffer.from(expected, "hex");
	const matched = signatures.some((candidate) => {
		const candidateBuffer = Buffer.from(candidate, "hex");
		return (
			candidateBuffer.length === expectedBuffer.length &&
			timingSafeEqual(candidateBuffer, expectedBuffer)
		);
	});
	return matched ? { ok: true } : { ok: false, reason: "bad_signature" };
}

/** Build a valid Stripe-Signature header (used by tests and local tooling). */
export function signStripePayload(payload, secret, timestamp = Math.floor(Date.now() / 1000)) {
	const body = Buffer.isBuffer(payload) ? payload.toString("utf8") : String(payload);
	const signature = createHmac("sha256", secret)
		.update(`${timestamp}.${body}`)
		.digest("hex");
	return `t=${timestamp},v1=${signature}`;
}

/** Map a Stripe price id to a Bearwarden plan. */
export function planForPrice(priceId, priceMap = {}) {
	if (!priceId) return null;
	for (const [plan, prices] of Object.entries(priceMap)) {
		if (!prices) continue;
		if (Array.isArray(prices) && prices.includes(priceId)) return plan;
		if (typeof prices === "string" && prices === priceId) return plan;
		if (typeof prices === "object" && Object.values(prices).includes(priceId)) return plan;
	}
	return null;
}

/** Resolve plan, interval, and seats from a checkout session or subscription. */
export function planFromObject(object, priceMap) {
	const metadata = object.metadata ?? {};
	let plan = typeof metadata.plan === "string" && metadata.plan ? metadata.plan : null;
	let interval = metadata.interval === "yearly" ? "yearly" : "monthly";
	let seats = Number.parseInt(metadata.seats ?? "", 10);
	if (!Number.isFinite(seats) || seats < 1) seats = undefined;
	const items = object.items?.data;
	if (!plan && Array.isArray(items)) {
		for (const item of items) {
			const priceId = item?.price?.id;
			const mapped = planForPrice(priceId, priceMap);
			if (mapped) {
				plan = mapped;
				if (item.price?.recurring?.interval === "year") interval = "yearly";
			}
			if (typeof item?.quantity === "number" && item.quantity >= 1) seats = item.quantity;
		}
	}
	return { plan, interval, seats };
}
