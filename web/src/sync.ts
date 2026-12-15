// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Browser client for the small, unmodified Vaultwarden API surface Bearwarden
// uses: prelogin, registration, password login, sync, and cipher push. Vault
// blobs are produced and consumed by the Rust core; this module only moves
// opaque JSON around and never stores a server token.

const CLIENT_VERSION = "2026.12.0";
const DEFAULT_ITERATIONS = 600_000;

export type AuthHasher = (password: string, email: string, iterations: number) => string;

export interface SyncState {
	server: string;
	email: string;
	/** Local item id -> server cipher id. Contains no secrets. */
	items: Record<string, string>;
}

export interface RegistrationKeys {
	key: string;
	publicKey: string;
	wrappedPrivateKey: string;
}

export interface RemoteCipher {
	id: string;
	type: number;
	data?: string | null;
	name?: string | null;
	deletedDate?: string | null;
	deleted_date?: string | null;
}

export interface RemoteProfile {
	id: string;
	email: string;
	name?: string | null;
	/** Opaque account key envelope used to bootstrap a fresh device. */
	key?: string | null;
}

export interface RemoteSync {
	profile: RemoteProfile;
	ciphers: RemoteCipher[];
}

export interface PullReport {
	added: number;
	present: number;
	failed: Array<{ serverId: string; error: string }>;
	items: Array<{ id: string; serverId: string }>;
}

export class SyncError extends Error {
	readonly status: number;

	constructor(message: string, status = 0) {
		super(message);
		this.name = "SyncError";
		this.status = status;
	}
}

export function normalizeEmail(email: string): string {
	return email.trim().toLowerCase();
}

export function normalizeServer(input: string): string {
	let value = input.trim();
	if (!value) throw new Error("Enter the server URL, for example https://vault.example.com");
	if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
		throw new Error("Server URL must start with https:// or http://");
	}
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		throw new Error("That does not look like a valid server URL");
	}
	if (url.protocol !== "https:" && url.protocol !== "http:") {
		throw new Error("Server URL must use https:// (or http:// on localhost)");
	}
	if (url.username || url.password || url.search || url.hash) {
		throw new Error("Server URL must not include credentials, a query, or a fragment");
	}
	value = `${url.origin}${url.pathname}`.replace(/\/+$/, "");
	return value;
}

function header(response: Response, name: string): string | null {
	return response.headers.get(name);
}

function errorMessage(body: string): string {
	try {
		const value = JSON.parse(body) as Record<string, unknown>;
		const model = value.ErrorModel as Record<string, unknown> | undefined;
		for (const candidate of [
			model?.Message,
			value.error_description,
			value.message,
			value.error,
		]) {
			if (typeof candidate === "string" && candidate.trim()) return candidate;
		}
	} catch {
		// Fall through to the raw body.
	}
	return body.trim().slice(0, 300) || "The server rejected the request";
}

async function requestText(
	base: string,
	path: string,
	init: RequestInit = {},
	token?: string,
): Promise<string> {
	const headers = new Headers(init.headers);
	headers.set("Accept", "application/json");
	headers.set("Bitwarden-Client-Version", CLIENT_VERSION);
	if (token) headers.set("Authorization", `Bearer ${token}`);
	let response: Response;
	try {
		response = await fetch(`${base}${path}`, { ...init, headers });
	} catch {
		throw new SyncError(
			`Could not reach ${base}. Check the URL and that this page is allowed to call the server (same origin or server CORS).`,
		);
	}
	const text = await response.text();
	if (!response.ok) {
		throw new SyncError(errorMessage(text), response.status);
	}
	if (header(response, "content-type")?.includes("application/json") && text.length > 4 * 1024 * 1024) {
		throw new SyncError("The server response was unexpectedly large");
	}
	return text;
}

function asJson(text: string): unknown {
	try {
		return JSON.parse(text) as unknown;
	} catch {
		throw new SyncError("The server returned an unexpected response");
	}
}

export async function prelogin(
	base: string,
	email: string,
): Promise<{ kdf: number; kdfIterations: number }> {
	const text = await requestText(base, "/identity/accounts/prelogin", {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ email: normalizeEmail(email) }),
	});
	const value = asJson(text) as Record<string, unknown>;
	const iterations = value.kdfIterations ?? value.KdfIterations;
	return {
		kdf: typeof value.kdf === "number" ? value.kdf : typeof value.Kdf === "number" ? value.Kdf : 0,
		kdfIterations:
			typeof iterations === "number" && iterations > 0 ? iterations : DEFAULT_ITERATIONS,
	};
}

export async function registerAccount(
	base: string,
	email: string,
	name: string,
	password: string,
	keys: RegistrationKeys,
	hash: AuthHasher,
): Promise<void> {
	const normalized = normalizeEmail(email);
	if (!normalized.includes("@") || normalized.length < 5) {
		throw new Error("Enter a valid email address");
	}
	const verificationText = await requestText(
		base,
		"/identity/accounts/register/send-verification-email",
		{
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email: normalized, name }),
		},
	);
	const trimmed = verificationText.trim();
	let verificationToken = trimmed;
	if (trimmed.startsWith('"')) {
		const parsed = asJson(trimmed);
		verificationToken = typeof parsed === "string" ? parsed : "";
	}
	if (!verificationToken) {
		throw new SyncError(
			"Registration requires email verification. Confirm your email or enable SMTP-free signups on your server.",
		);
	}
	const masterPasswordHash = hash(password, normalized, DEFAULT_ITERATIONS);
	const text = await requestText(base, "/identity/accounts/register/finish", {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({
			email: normalized,
			name,
			masterPasswordHash,
			masterPasswordHint: null,
			kdf: 0,
			kdfIterations: DEFAULT_ITERATIONS,
			key: keys.key,
			keys: {
				encryptedPrivateKey: keys.wrappedPrivateKey,
				publicKey: keys.publicKey,
			},
			emailVerificationToken: verificationToken,
		}),
	});
	const value = asJson(text) as Record<string, unknown>;
	if (value.object !== "registerFinish") {
		throw new SyncError("The server returned an unexpected registration response");
	}
}

function deviceId(): string {
	try {
		if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
			return crypto.randomUUID();
		}
	} catch {
		// Fall through.
	}
	return `web-${Date.now().toString(16)}-${Math.random().toString(16).slice(2)}`;
}

/** Sign in and return a short-lived bearer token. Never persisted. */
export async function login(
	base: string,
	email: string,
	password: string,
	hash: AuthHasher,
): Promise<string> {
	const normalized = normalizeEmail(email);
	const profile = await prelogin(base, normalized);
	if (profile.kdf !== 0) {
		throw new SyncError(
			"This server account does not use PBKDF2 authentication. Bearwarden accounts use PBKDF2; classic/Argon2 accounts are not supported.",
		);
	}
	const form = new URLSearchParams({
		grant_type: "password",
		username: normalized,
		password: hash(password, normalized, profile.kdfIterations),
		scope: "api offline_access",
		client_id: "web",
		deviceType: "9",
		deviceIdentifier: deviceId(),
		deviceName: "Bearwarden Web",
	});
	const text = await requestText(base, "/identity/connect/token", {
		method: "POST",
		headers: { "Content-Type": "application/x-www-form-urlencoded" },
		body: form.toString(),
	});
	const value = asJson(text) as Record<string, unknown>;
	const token = value.access_token ?? value.AccessToken ?? value.accessToken;
	if (typeof token !== "string" || !token) {
		throw new SyncError("Sign-in succeeded but the server did not return an access token");
	}
	return token;
}

export async function syncVault(base: string, token: string): Promise<RemoteSync> {
	const text = await requestText(base, "/api/sync", { method: "GET" }, token);
	const value = asJson(text) as Record<string, unknown>;
	const profile = value.profile as Record<string, unknown> | undefined;
	if (!profile || typeof profile.id !== "string" || typeof profile.email !== "string") {
		throw new SyncError("The server returned an unexpected sync response");
	}
	const rawCiphers = Array.isArray(value.ciphers) ? value.ciphers : [];
	const ciphers: RemoteCipher[] = rawCiphers.map((raw) => {
		const cipher = raw as Record<string, unknown>;
		return {
			id: String(cipher.id ?? ""),
			type: typeof cipher.type === "number" ? cipher.type : 1,
			data: typeof cipher.data === "string" ? cipher.data : null,
			name: typeof cipher.name === "string" ? cipher.name : null,
			deletedDate:
				typeof cipher.deletedDate === "string" ? cipher.deletedDate : null,
		};
	});
	return {
		profile: {
			id: profile.id,
			email: profile.email,
			name: typeof profile.name === "string" ? profile.name : null,
			key: typeof profile.key === "string" ? profile.key : null,
		},
		ciphers,
	};
}

function cipherBody(blob: string) {
	return JSON.stringify({
		type: 1,
		name: null,
		notes: null,
		favorite: false,
		data: blob,
	});
}

export async function createCipher(base: string, token: string, blob: string): Promise<string> {
	const text = await requestText(
		base,
		"/api/ciphers",
		{
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: cipherBody(blob),
		},
		token,
	);
	const value = asJson(text) as Record<string, unknown>;
	if (typeof value.id !== "string" || !value.id) {
		throw new SyncError("The server did not return a cipher id");
	}
	return value.id;
}

export async function updateCipher(
	base: string,
	token: string,
	serverId: string,
	blob: string,
): Promise<void> {
	await requestText(
		base,
		`/api/ciphers/${encodeURIComponent(serverId)}`,
		{
			method: "PUT",
			headers: { "Content-Type": "application/json" },
			body: cipherBody(blob),
		},
		token,
	);
}
