// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Plan catalog and entitlement derivation. Prices come from MASTER_PLAN.md §4.7
// (corrected for sustainability). Security features are never paywalled.

export const GIB = 1024 ** 3;
export const TIB = 1024 ** 4;
export const ADDON_BLOCK_BYTES = 100 * GIB;
export const ADDON_BLOCK_PRICE_CENTS = 300; // $3 per 100 GB

/** @type {Record<string, any>} */
export const PLANS = {
	free: {
		id: "free",
		name: "Free",
		priceMonthlyCents: 0,
		priceYearlyCents: 0,
		perSeat: false,
		baseStorageBytes: 1 * GIB,
		seatsIncluded: 1,
		historyDays: 30,
		sharingPeople: 1,
		prioritySupport: false,
		auditLog: false,
		sso: false,
		samlScim: false,
		attachmentsAddon: false,
		customBranding: false,
		api: true,
	},
	pro: {
		id: "pro",
		name: "Pro",
		priceMonthlyCents: 499,
		priceYearlyCents: 3900,
		perSeat: false,
		baseStorageBytes: 10 * GIB,
		seatsIncluded: 1,
		historyDays: 90,
		sharingPeople: 5,
		prioritySupport: true,
		auditLog: false,
		sso: false,
		samlScim: false,
		attachmentsAddon: true,
		customBranding: false,
		api: true,
	},
	family: {
		id: "family",
		name: "Family",
		priceMonthlyCents: 799,
		priceYearlyCents: 7900,
		perSeat: false,
		baseStorageBytes: 30 * GIB,
		seatsIncluded: 6,
		historyDays: 90,
		sharingPeople: 6,
		prioritySupport: true,
		auditLog: false,
		sso: false,
		samlScim: false,
		attachmentsAddon: true,
		customBranding: false,
		api: true,
	},
	team: {
		id: "team",
		name: "Team",
		priceMonthlyCents: 800,
		priceYearlyCents: 8000,
		perSeat: true,
		baseStorageBytes: 25 * GIB,
		seatsIncluded: 1,
		historyDays: 365,
		sharingPeople: null, // unlimited inside the team
		prioritySupport: true,
		auditLog: true,
		sso: true,
		samlScim: false,
		attachmentsAddon: true,
		customBranding: false,
		api: true,
	},
	enterprise: {
		id: "enterprise",
		name: "Enterprise",
		priceMonthlyCents: null,
		priceYearlyCents: null,
		perSeat: false,
		baseStorageBytes: null, // custom contract
		seatsIncluded: null,
		historyDays: null, // custom retention
		sharingPeople: null,
		prioritySupport: true,
		auditLog: true,
		sso: true,
		samlScim: true,
		attachmentsAddon: true,
		customBranding: true,
		api: true,
	},
};

export function isPlan(value) {
	return typeof value === "string" && Object.hasOwn(PLANS, value);
}

/** Public catalog safe to send to clients. */
export function planCatalog() {
	return Object.values(PLANS).map((plan) => ({
		id: plan.id,
		name: plan.name,
		priceMonthlyCents: plan.priceMonthlyCents,
		priceYearlyCents: plan.priceYearlyCents,
		perSeat: plan.perSeat,
		storageBytes: plan.baseStorageBytes,
		seatsIncluded: plan.seatsIncluded,
		features: {
			historyDays: plan.historyDays,
			sharingPeople: plan.sharingPeople,
			prioritySupport: plan.prioritySupport,
			auditLog: plan.auditLog,
			sso: plan.sso,
			samlScim: plan.samlScim,
			attachmentsAddon: plan.attachmentsAddon,
			customBranding: plan.customBranding,
			api: plan.api,
		},
	}));
}

/**
 * Derive effective entitlements for a tenant.
 * @param {string} planId
 * @param {{ seats?: number, addonBytes?: number, customStorageBytes?: number | null }} options
 */
export function entitlementsFor(planId, options = {}) {
	const plan = PLANS[planId];
	if (!plan) throw new Error(`unknown plan: ${planId}`);
	const seats = Math.max(1, Math.trunc(options.seats ?? plan.seatsIncluded ?? 1));
	const addonBytes = Math.max(0, Math.trunc(options.addonBytes ?? 0));
	if (plan.baseStorageBytes === null) {
		return {
			plan: plan.id,
			status: "custom",
			seats,
			addonBytes,
			storageBytes: options.customStorageBytes ?? null,
			historyDays: plan.historyDays,
			sharingPeople: plan.sharingPeople,
			prioritySupport: true,
			auditLog: true,
			sso: true,
			samlScim: true,
			attachmentsAddon: true,
			customBranding: true,
			api: true,
			monthlyCents: null,
		};
	}
	const included = plan.baseStorageBytes * (plan.perSeat ? seats : 1);
	const addonAllowed = plan.attachmentsAddon ? addonBytes : 0;
	if (addonBytes > 0 && !plan.attachmentsAddon) {
		throw new Error(`plan ${plan.id} does not include storage add-ons`);
	}
	const monthlyCents = plan.perSeat
		? plan.priceMonthlyCents * seats
		: plan.priceMonthlyCents;
	return {
		plan: plan.id,
		status: "active",
		seats,
		addonBytes: addonAllowed,
		storageBytes: included + addonAllowed,
		addonMonthlyCents: Math.ceil(addonAllowed / ADDON_BLOCK_BYTES) * ADDON_BLOCK_PRICE_CENTS,
		historyDays: plan.historyDays,
		sharingPeople: plan.sharingPeople,
		prioritySupport: plan.prioritySupport,
		auditLog: plan.auditLog,
		sso: plan.sso,
		samlScim: plan.samlScim,
		attachmentsAddon: plan.attachmentsAddon,
		customBranding: plan.customBranding,
		api: plan.api,
		monthlyCents,
	};
}
