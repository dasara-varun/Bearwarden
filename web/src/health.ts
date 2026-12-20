// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Client-side password health. Local checks run entirely in memory over the
// unlocked vault. Breach checking is opt-in and uses the Have I Been Pwned
// k-anonymity range API: only the first 5 hex characters of a SHA-1 hash ever
// leave the browser, never the password itself.

export interface HealthItem {
	id: string;
	name: string;
	username: string;
	password: string;
}

export interface WeakFinding {
	item: HealthItem;
	reasons: string[];
}

export interface ReusedGroup {
	items: HealthItem[];
}

export interface LocalHealthReport {
	total: number;
	weak: WeakFinding[];
	reused: ReusedGroup[];
}

const COMMON_PATTERN =
	/^(?:password|passw0rd|123456|1234567|12345678|123456789|qwerty|qwertyuiop|letmein|admin|welcome|iloveyou|monkey|dragon|abc123|football|master|sunshine|princess|shadow|superman|trustno1|baseball|whatever|freedom|hello|login)/i;

const SEQUENCE_PATTERN =
	/^(?:0123456789|1234567890|abcdefghijklmnopqrstuvwxyz|qwertyuiop|asdfghjkl|zxcvbnm|1q2w3e4r|q1w2e3r4)/i;

/** Explain why a password is weak. Empty array means it passes local checks. */
export function weakReasons(password: string): string[] {
	const reasons: string[] = [];
	if (!password) {
		reasons.push("No password saved");
		return reasons;
	}
	if (password.length < 12) {
		reasons.push(
			password.length < 8
				? "Very short (under 8 characters)"
				: "Short (under 12 characters)",
		);
	}
	if (COMMON_PATTERN.test(password)) {
		reasons.push("Starts with a common or guessable password");
	}
	if (SEQUENCE_PATTERN.test(password)) {
		reasons.push("Predictable keyboard or alphabet sequence");
	}
	const unique = new Set(password).size;
	if (password.length >= 4 && unique <= Math.max(2, Math.floor(password.length / 4))) {
		reasons.push("Very few unique characters");
	}
	if (/^(.)\1+$/.test(password)) {
		reasons.push("Single repeated character");
	}
	return reasons;
}

/** Group items with identical non-empty passwords. */
export function reusedGroups(items: HealthItem[]): ReusedGroup[] {
	const byPassword = new Map<string, HealthItem[]>();
	for (const item of items) {
		if (!item.password) continue;
		const existing = byPassword.get(item.password);
		if (existing) existing.push(item);
		else byPassword.set(item.password, [item]);
	}
	return [...byPassword.values()]
		.filter((group) => group.length > 1)
		.map((group) => ({ items: group }))
		.sort((left, right) => right.items.length - left.items.length);
}

/** Analyze weak and reused passwords locally without any network access. */
export function analyzeHealth(items: HealthItem[]): LocalHealthReport {
	const weak: WeakFinding[] = [];
	for (const item of items) {
		const reasons = weakReasons(item.password);
		if (reasons.length > 0) weak.push({ item, reasons });
	}
	return { total: items.length, weak, reused: reusedGroups(items) };
}

function toHex(bytes: ArrayBuffer): string {
	return [...new Uint8Array(bytes)]
		.map((byte) => byte.toString(16).padStart(2, "0"))
		.join("")
		.toUpperCase();
}

/** SHA-1 hex (uppercase) of a password, for the HIBP range protocol only. */
export async function sha1Hex(value: string): Promise<string> {
	const data = new TextEncoder().encode(value);
	const digest = await crypto.subtle.digest("SHA-1", data);
	return toHex(digest);
}

/** Parse a HIBP range response and return the count for one suffix. */
export function parseBreachRange(text: string, suffix: string): number {
	const target = suffix.toUpperCase();
	for (const line of text.split(/\r?\n/)) {
		const [candidate, count] = line.trim().split(":");
		if (candidate && candidate.toUpperCase() === target) {
			const parsed = Number.parseInt(count ?? "0", 10);
			return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
		}
	}
	return 0;
}

/**
 * Check passwords against the HIBP Passwords range API. Only 5-character
 * SHA-1 prefixes are sent; responses are cached per prefix. Returns a map from
 * item id to breach count (0 means not found in the returned range).
 */
export async function checkBreaches(
	items: HealthItem[],
	options: { fetchImpl?: typeof fetch; onProgress?: (done: number, total: number) => void } = {},
): Promise<Map<string, number>> {
	const fetcher = options.fetchImpl ?? globalThis.fetch;
	const unique = [...new Set(items.map((item) => item.password).filter(Boolean))];
	const results = new Map<string, number>();
	const prefixes = new Map<string, string>();
	for (const password of unique) {
		const hash = await sha1Hex(password);
		prefixes.set(password, hash);
	}
	const cache = new Map<string, string>();
	let done = 0;
	for (const password of unique) {
		const hash = prefixes.get(password)!;
		const prefix = hash.slice(0, 5);
		const suffix = hash.slice(5);
		let body = cache.get(prefix);
		if (body === undefined) {
			const response = await fetcher(`https://api.pwnedpasswords.com/range/${prefix}`, {
				method: "GET",
				headers: { "Add-Padding": "true" },
			});
			if (!response.ok) {
				throw new Error(`Breach service returned ${response.status}. Try again later.`);
			}
			body = await response.text();
			cache.set(prefix, body);
		}
		results.set(password, parseBreachRange(body, suffix));
		done += 1;
		options.onProgress?.(done, unique.length);
	}
	const byItem = new Map<string, number>();
	for (const item of items) {
		byItem.set(item.id, results.get(item.password) ?? 0);
	}
	return byItem;
}
