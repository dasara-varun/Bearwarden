// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Vault persistence. Only ciphertext ever reaches storage. IndexedDB is used
// when available; localStorage is a fallback for locked-down browsers.

const DB_NAME = "bearwarden";
const DB_VERSION = 1;
const STORE = "kv";
const VAULT_KEY = "vault";
const THEME_KEY = "bearwarden.theme";

export type Theme = "system" | "light" | "dark";

function hasIndexedDb(): boolean {
	try {
		return typeof indexedDB !== "undefined" && indexedDB !== null;
	} catch {
		return false;
	}
}

function openDb(): Promise<IDBDatabase> {
	return new Promise((resolve, reject) => {
		const request = indexedDB.open(DB_NAME, DB_VERSION);
		request.onupgradeneeded = () => {
			const db = request.result;
			if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
		};
		request.onsuccess = () => resolve(request.result);
		request.onerror = () => reject(request.error ?? new Error("IndexedDB failed"));
	});
}

async function idbGet(key: string): Promise<string | null> {
	const db = await openDb();
	try {
		return await new Promise((resolve, reject) => {
			const tx = db.transaction(STORE, "readonly");
			const request = tx.objectStore(STORE).get(key);
			request.onsuccess = () => resolve(typeof request.result === "string" ? request.result : null);
			request.onerror = () => reject(request.error);
		});
	} finally {
		db.close();
	}
}

async function idbSet(key: string, value: string): Promise<void> {
	const db = await openDb();
	try {
		await new Promise<void>((resolve, reject) => {
			const tx = db.transaction(STORE, "readwrite");
			tx.objectStore(STORE).put(value, key);
			tx.oncomplete = () => resolve();
			tx.onerror = () => reject(tx.error);
		});
	} finally {
		db.close();
	}
}

async function idbDelete(key: string): Promise<void> {
	const db = await openDb();
	try {
		await new Promise<void>((resolve, reject) => {
			const tx = db.transaction(STORE, "readwrite");
			tx.objectStore(STORE).delete(key);
			tx.oncomplete = () => resolve();
			tx.onerror = () => reject(tx.error);
		});
	} finally {
		db.close();
	}
}

export async function loadVault(): Promise<string | null> {
	if (!hasIndexedDb()) return localStorage.getItem(VAULT_KEY);
	try {
		return await idbGet(VAULT_KEY);
	} catch {
		return localStorage.getItem(VAULT_KEY);
	}
}

export async function saveVault(json: string): Promise<void> {
	if (!hasIndexedDb()) {
		localStorage.setItem(VAULT_KEY, json);
		return;
	}
	try {
		await idbSet(VAULT_KEY, json);
	} catch {
		localStorage.setItem(VAULT_KEY, json);
	}
}

export async function deleteVault(): Promise<void> {
	if (hasIndexedDb()) {
		try {
			await idbDelete(VAULT_KEY);
		} catch {
			// fall through to localStorage cleanup
		}
	}
	localStorage.removeItem(VAULT_KEY);
}

export function loadTheme(): Theme {
	const stored = localStorage.getItem(THEME_KEY);
	return stored === "light" || stored === "dark" ? stored : "system";
}

export function saveTheme(theme: Theme): void {
	if (theme === "system") localStorage.removeItem(THEME_KEY);
	else localStorage.setItem(THEME_KEY, theme);
}
