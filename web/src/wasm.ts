// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Thin, typed wrapper around the generated WASM bindings. Nothing in this file
// stores secrets; callers own the lifetime of the unlocked session.

import init, * as core from "./wasm/bearwarden_wasm.js";
import wasmUrl from "./wasm/bearwarden_wasm_bg.wasm?url";
import type { PullReport, RegistrationKeys } from "./sync";

export type Session = core.Session;

export type ExportFormat = "bearwarden" | "bitwarden" | "csv" | "bitwarden-csv";

export interface VaultMeta {
	format: number;
	storeVersion: number;
	items: number;
	ownerId: string;
	kdf: string;
	mCost: number;
	tCost: number;
	pCost: number;
}

export interface LoginSummary {
	id: string;
	name: string;
	username: string;
	url: string;
	hasPassword: boolean;
	hasTotp: boolean;
}

export interface LoginDetail extends LoginSummary {
	password: string;
	notes: string;
	totp: string;
}

export interface TotpState {
	code: string;
	digits: number;
	period: number;
	remaining: number;
}

export interface ImportReport {
	added: number;
	skipped: number;
}

export interface Health {
	total: number;
	readable: number;
	unreadable: number;
}

let ready: Promise<void> | null = null;

export function initCore(): Promise<void> {
	ready ??= init({ module_or_path: wasmUrl }).then(() => undefined);
	return ready;
}

export function coreVersion(): string {
	return core.coreVersion();
}

export function createVault(password: string): string {
	return core.createVault(password, false);
}

export function unlockVault(storeJson: string, password: string): Session {
	return core.unlockVault(storeJson, password);
}

export function vaultMeta(storeJson: string): VaultMeta {
	return JSON.parse(core.vaultMeta(storeJson)) as VaultMeta;
}

export function totpState(secret: string, unixSeconds: number): TotpState {
	return JSON.parse(core.totpCode(secret, unixSeconds)) as TotpState;
}

export function generatePassword(length: number): string {
	return core.generatePassword(length);
}

export function generatePassphrase(words: number): string {
	return core.generatePassphrase(words);
}

/** Bitwarden-compatible server auth hash (never used for vault encryption). */
export function authHash(password: string, email: string, iterations: number): string {
	return core.authHash(password, email, iterations);
}

/** Opaque keys a server stores for a newly registered account. */
export function registrationKeys(storeJson: string): RegistrationKeys {
	return JSON.parse(core.registrationKeys(storeJson)) as RegistrationKeys;
}

/** Empty vault document bootstrapped from a server account key envelope. */
export function vaultFromAccountKey(accountKey: string, ownerId: string): string {
	return core.vaultFromAccountKey(accountKey, ownerId);
}

/** Change the master password; returns a new vault document. */
export function changePassword(
	storeJson: string,
	oldPassword: string,
	newPassword: string,
	mCost: number,
	tCost: number,
	pCost: number,
): string {
	return core.changePassword(storeJson, oldPassword, newPassword, mCost, tCost, pCost);
}

/** Rotate the account key; returns a new vault document. Same password. */
export function rotateAccountKey(storeJson: string, password: string): string {
	return core.rotateAccountKey(storeJson, password);
}

/** Create an encrypted emergency-access grant for a contact identity. */
export function createEmergencyGrant(
	storeJson: string,
	password: string,
	contactPublicJson: string,
	delayHours: number,
	createdAt: number,
): string {
	return core.createEmergencyGrant(
		storeJson,
		password,
		contactPublicJson,
		delayHours,
		createdAt,
	);
}

/** Claim an emergency grant with the contact's own vault and password. */
export function claimEmergencyGrant(
	grantJson: string,
	contactStoreJson: string,
	contactPassword: string,
	now: number,
): string {
	return core.claimEmergencyGrant(grantJson, contactStoreJson, contactPassword, now);
}

export type { PullReport };
