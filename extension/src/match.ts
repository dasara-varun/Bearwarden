// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// URL matching is intentionally conservative: a saved login only matches a page
// on the same host (ignoring a leading "www.") or on a subdomain of the saved
// host. We never widen a specific saved host to a parent domain, because shared
// hosting suffixes such as github.io or co.uk would then leak credentials to
// unrelated sites.

export function normalizeHost(host: string): string {
	return host.trim().toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
}

/** Extract the hostname of an http(s) URL (bare hosts get https://). */
export function hostFromUrl(raw: string): string {
	const trimmed = raw.trim();
	if (!trimmed) return "";
	try {
		const parsed = new URL(
			trimmed.includes("://") ? trimmed : `https://${trimmed}`,
		);
		if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
		return normalizeHost(parsed.hostname);
	} catch {
		return "";
	}
}

/** True when a login's saved URL is safe to autofill on the given page host. */
export function pageHostMatches(itemUrl: string, pageHost: string): boolean {
	const item = hostFromUrl(itemUrl);
	const page = normalizeHost(pageHost);
	if (!item || !page) return false;
	if (item === page) return true;
	return page.endsWith(`.${item}`);
}

/** A short display host for a page URL, or an empty string for unsupported pages. */
export function displayHost(url: string): string {
	return hostFromUrl(url);
}
