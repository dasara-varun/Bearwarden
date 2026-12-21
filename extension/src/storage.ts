// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Local persistence for the extension: only the encrypted vault document and
// UI preferences are stored. The master password, derived keys, and plaintext
// items live in WASM memory until the popup closes or the user locks.

const VAULT_KEY = "bearwarden.vault";
const SESSION_LIMIT_KEY = "bearwarden.autoLockMinutes";
const SYNC_KEY = "bearwarden.sync";

export const DEFAULT_AUTO_LOCK_MINUTES = 5;
export const AUTO_LOCK_OPTIONS = [1, 5, 15, 30] as const;

interface StorageLike {
	get(keys: string | string[]): Promise<Record<string, unknown>>;
	set(items: Record<string, unknown>): Promise<void>;
	remove(keys: string | string[]): Promise<void>;
}

function extensionStorage(): StorageLike | null {
	const api = (
		globalThis as { chrome?: { storage?: { local?: StorageLike } } }
	).chrome;
	return api?.storage?.local ?? null;
}

async function getValue(key: string): Promise<string | null> {
	const storage = extensionStorage();
	if (storage) {
		const values = await storage.get(key);
		const value = values[key];
		return typeof value === "string" ? value : null;
	}
	return globalThis.localStorage?.getItem(key) ?? null;
}

async function setValue(key: string, value: string): Promise<void> {
	const storage = extensionStorage();
	if (storage) {
		await storage.set({ [key]: value });
		return;
	}
	globalThis.localStorage?.setItem(key, value);
}

async function removeValue(key: string): Promise<void> {
	const storage = extensionStorage();
	if (storage) {
		await storage.remove(key);
		return;
	}
	globalThis.localStorage?.removeItem(key);
}

export function loadVault(): Promise<string | null> {
	return getValue(VAULT_KEY);
}

export async function saveVault(json: string): Promise<void> {
	await setValue(VAULT_KEY, json);
}

export async function deleteVault(): Promise<void> {
	await removeValue(VAULT_KEY);
	await removeValue(SYNC_KEY);
	// Erasing the vault also resets the local auto-lock preference so the next
	// onboarding starts from defaults.
	await removeValue(SESSION_LIMIT_KEY);
}

/**
 * Optional server link: server URL, account email, and local-item to
 * server-cipher id mapping. Contains no secrets; tokens stay in memory.
 */
export interface ExtensionSyncState {
	server: string;
	email: string;
	items: Record<string, string>;
}

export async function loadSyncState(): Promise<ExtensionSyncState | null> {
	const raw = await getValue(SYNC_KEY);
	if (!raw) return null;
	try {
		const value = JSON.parse(raw) as Partial<ExtensionSyncState>;
		if (typeof value.server !== "string" || typeof value.email !== "string") return null;
		const items: Record<string, string> = {};
		if (value.items && typeof value.items === "object") {
			for (const [localId, serverId] of Object.entries(value.items)) {
				if (typeof serverId === "string") items[localId] = serverId;
			}
		}
		return { server: value.server, email: value.email, items };
	} catch {
		return null;
	}
}

export async function saveSyncState(state: ExtensionSyncState): Promise<void> {
	await setValue(SYNC_KEY, JSON.stringify(state));
}

export async function deleteSyncState(): Promise<void> {
	await removeValue(SYNC_KEY);
}

export async function loadAutoLockMinutes(): Promise<number> {
	const raw = await getValue(SESSION_LIMIT_KEY);
	const parsed = raw ? Number(raw) : Number.NaN;
	return (AUTO_LOCK_OPTIONS as readonly number[]).includes(parsed)
		? parsed
		: DEFAULT_AUTO_LOCK_MINUTES;
}

export async function saveAutoLockMinutes(minutes: number): Promise<void> {
	await setValue(SESSION_LIMIT_KEY, String(minutes));
}
