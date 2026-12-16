// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Local persistence for the extension: only the encrypted vault document and
// UI preferences are stored. The master password, derived keys, and plaintext
// items live in WASM memory until the popup closes or the user locks.

const VAULT_KEY = "bearwarden.vault";
const SESSION_LIMIT_KEY = "bearwarden.autoLockMinutes";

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
