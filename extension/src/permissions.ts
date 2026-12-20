// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Optional host permissions for server sync. The extension ships with no host
// permissions; when the user connects to a specific server we ask Chrome only
// for that origin, and ignore everything else.

interface PermissionsApi {
	contains(permissions: { origins: string[] }): Promise<boolean>;
	request(permissions: { origins: string[] }): Promise<boolean>;
	remove(permissions: { origins: string[] }): Promise<boolean>;
}

function permissionsApi(): PermissionsApi | null {
	const api = (
		globalThis as {
			chrome?: { permissions?: PermissionsApi };
		}
	).chrome;
	return api?.permissions ?? null;
}

/**
 * Convert a normalized server URL into a Chrome match pattern for exactly
 * that origin. Ports are not part of match patterns, so one permission covers
 * http/https on that host. Returns null for anything that is not http(s).
 */
export function originPatternFor(server: string): string | null {
	let url: URL;
	try {
		url = new URL(server);
	} catch {
		return null;
	}
	if (url.protocol !== "https:" && url.protocol !== "http:") return null;
	if (!url.hostname) return null;
	return `${url.protocol}//${url.hostname}/*`;
}

/** True when the extension may call a server URL without asking again. */
export async function hasServerPermission(server: string): Promise<boolean> {
	const pattern = originPatternFor(server);
	if (!pattern) return false;
	const api = permissionsApi();
	if (!api) return true;
	try {
		return await api.contains({ origins: [pattern] });
	} catch {
		return false;
	}
}

/**
 * Ask for permission to contact exactly one server origin. Must be called from
 * a user gesture (for example a click handler). Returns false if the user
 * declined or the API is unavailable.
 */
export async function ensureServerPermission(server: string): Promise<boolean> {
	const pattern = originPatternFor(server);
	if (!pattern) return false;
	const api = permissionsApi();
	if (!api) return true;
	try {
		if (await api.contains({ origins: [pattern] })) return true;
		return await api.request({ origins: [pattern] });
	} catch {
		return false;
	}
}

/** Drop a previously granted server origin. Safe to call at any time. */
export async function releaseServerPermission(server: string): Promise<void> {
	const pattern = originPatternFor(server);
	if (!pattern) return;
	const api = permissionsApi();
	if (!api) return;
	try {
		await api.remove({ origins: [pattern] });
	} catch {
		// Permission may already be gone.
	}
}
