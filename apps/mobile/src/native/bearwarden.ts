// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Typed façade over the UniFFI-generated native bindings. The Rust crate in
// `rust/` wraps the same `bearwarden-core`/`bearwarden-vault` crates used by
// the CLI, web, desktop, and extension. This file compiles once the generated
// bindings are added under `src/native/generated/`.

export interface LoginRow {
	id: string;
	name: string;
	username: string;
	url: string;
	hasPassword: boolean;
	hasTotp: boolean;
}

export interface HealthSummary {
	total: number;
	readable: number;
	unreadable: number;
}

export interface NativeVault {
	addLogin(
		name: string,
		username: string,
		password: string,
		url: string,
		notes: string,
		totp: string,
	): string;
	listLogins(): string;
	getLogin(id: string): string;
	health(): string;
	storeJson(): string;
	lock(): void;
}

export interface NativeCore {
	createVault(password: string, mobile: boolean): string;
	unlockVault(storeJson: string, password: string): NativeVault;
	generatePassword(length: number): string;
	generatePassphrase(words: number): string;
}

// Replace with `require("./generated/bearwarden").default` after running the
// UniFFI bindgen step described in apps/mobile/README.md.
export const nativeCore: NativeCore = {
	createVault() {
		throw new Error("Run the UniFFI bindgen step to link the native core.");
	},
	unlockVault() {
		throw new Error("Run the UniFFI bindgen step to link the native core.");
	},
	generatePassword() {
		throw new Error("Run the UniFFI bindgen step to link the native core.");
	},
	generatePassphrase() {
		throw new Error("Run the UniFFI bindgen step to link the native core.");
	},
};

export function parseRows(json: string): LoginRow[] {
	return JSON.parse(json) as LoginRow[];
}
