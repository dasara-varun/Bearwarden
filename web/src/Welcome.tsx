// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useRef, useState, type FormEvent } from "react";
import { Logo, Spinner, StrengthMeter } from "./components";
import { Icon } from "./icons";
import { cx } from "./lib";
import type { VaultMeta } from "./wasm";
import { vaultMeta } from "./wasm";

type Props = {
	mode: "onboarding" | "locked";
	meta: VaultMeta | null;
	error: string | null;
	onUnlock: (password: string) => Promise<void>;
	onCreate: (password: string) => Promise<void>;
	onRestore: (storeJson: string) => Promise<void>;
	onJoin: (server: string, email: string, password: string) => Promise<void>;
	onReset: () => void;
};

export function Welcome({ mode, meta, error, onUnlock, onCreate, onRestore, onJoin, onReset }: Props) {
	const [createTab, setCreateTab] = useState<"create" | "restore" | "join">("create");
	const [password, setPassword] = useState("");
	const [joinServer, setJoinServer] = useState("");
	const [joinEmail, setJoinEmail] = useState("");
	const [confirm, setConfirm] = useState("");
	const [restored, setRestored] = useState<string | null>(null);
	const [restoredItems, setRestoredItems] = useState<number | null>(null);
	const [showPassword, setShowPassword] = useState(false);
	const [busy, setBusy] = useState(false);
	const [localError, setLocalError] = useState<string | null>(null);
	const fileRef = useRef<HTMLInputElement>(null);

	const onboarding = mode === "onboarding";
	const shownError = localError ?? error;

	async function readBackup(file: File | undefined) {
		setLocalError(null);
		setRestored(null);
		setRestoredItems(null);
		if (!file) return;
		try {
			const text = await file.text();
			const info = vaultMeta(text);
			setRestored(text);
			setRestoredItems(info.items);
		} catch {
			setLocalError("That file is not a Bearwarden vault backup.");
		}
	}

	async function handleUnlock(event: FormEvent) {
		event.preventDefault();
		if (!password) return;
		setBusy(true);
		setLocalError(null);
		try {
			await onUnlock(password);
			setPassword("");
		} catch (cause) {
			setLocalError(errorMessage(cause, "Could not unlock the vault."));
			setPassword("");
		} finally {
			setBusy(false);
		}
	}

	async function handleCreate(event: FormEvent) {
		event.preventDefault();
		setLocalError(null);
		if (password.length < 12) {
			setLocalError("The master password must be at least 12 characters.");
			return;
		}
		if (password !== confirm) {
			setLocalError("The passwords do not match.");
			return;
		}
		setBusy(true);
		try {
			await onCreate(password);
			setPassword("");
			setConfirm("");
		} catch (cause) {
			setLocalError(errorMessage(cause, "Could not create the vault."));
		} finally {
			setBusy(false);
		}
	}

	async function handleJoin(event: FormEvent) {
		event.preventDefault();
		setBusy(true);
		setLocalError(null);
		try {
			await onJoin(joinServer, joinEmail, password);
			setPassword("");
			setJoinEmail("");
		} catch (cause) {
			setLocalError(errorMessage(cause, "Could not join that account."));
			setPassword("");
		} finally {
			setBusy(false);
		}
	}

	async function handleRestore(event: FormEvent) {
		event.preventDefault();
		if (!restored) {
			setLocalError("Choose a vault backup first.");
			return;
		}
		setBusy(true);
		try {
			await onRestore(restored);
			setRestored(null);
			setRestoredItems(null);
			if (fileRef.current) fileRef.current.value = "";
		} catch (cause) {
			setLocalError(errorMessage(cause, "Could not restore that vault."));
		} finally {
			setBusy(false);
		}
	}

	const passwordField = (
		<div className="input-group">
			<label htmlFor={onboarding ? "new-password" : "unlock-password"}>Master password</label>
			<div className="input-with-action">
				<input
					id={onboarding ? "new-password" : "unlock-password"}
					type={showPassword ? "text" : "password"}
					value={password}
					onChange={(event) => setPassword(event.target.value)}
					autoComplete={onboarding ? "new-password" : "current-password"}
					autoFocus
					required
					minLength={onboarding ? 12 : undefined}
					placeholder={onboarding ? "Choose something long and memorable" : "Enter your master password"}
					aria-describedby={onboarding ? "master-hint" : undefined}
				/>
				<button
					type="button"
					className="icon-btn input-action"
					onClick={() => setShowPassword((current) => !current)}
					aria-label={showPassword ? "Hide password" : "Show password"}
				>
					<Icon name={showPassword ? "eye-off" : "eye"} size={17} />
				</button>
			</div>
		</div>
	);

	return (
		<div className={cx("welcome", !onboarding && "welcome-locked")}>
			{onboarding ? (
				<aside className="welcome-brand" aria-label="About Bearwarden">
					<Logo />
					<h1>Passwords, protected against the quantum era.</h1>
					<p className="welcome-lead">
						A zero-knowledge vault with hybrid post-quantum cryptography, built in Rust and
						running entirely in your browser.
					</p>
					<ul className="welcome-points">
						<li>
							<Icon name="sparkles" size={18} />
							<span>
								<strong>Hybrid post-quantum.</strong> X25519 + ML-KEM-768 for sharing keys and
								Ed25519 + ML-DSA-65 for identity.
							</span>
						</li>
						<li>
							<Icon name="lock" size={18} />
							<span>
								<strong>Zero-knowledge.</strong> Your master password and vault keys never
								leave this device.
							</span>
						</li>
						<li>
							<Icon name="shield-check" size={18} />
							<span>
								<strong>Open source.</strong> AGPL-3.0, reproducible builds, no hidden
								features.
							</span>
						</li>
					</ul>
					<p className="welcome-footnote">
						No account required. No tracking. Your encrypted vault stays in this browser unless
						you connect a server.
					</p>
				</aside>
			) : null}

			<main className="welcome-panel">
				{!onboarding ? (
					<div className="locked-head">
						<Logo />
						<h1>Welcome back</h1>
						<p className="locked-sub">
							{meta ? `${meta.items} item${meta.items === 1 ? "" : "s"} · vault format v${meta.format}` : "Unlock your vault"}
						</p>
					</div>
				) : null}

				{onboarding ? (
					<div className="card welcome-card">
						<div className="segmented" role="tablist" aria-label="Choose how to start">
							<button
								type="button"
								role="tab"
								aria-selected={createTab === "create"}
								className={cx("segmented-item", createTab === "create" && "active")}
								onClick={() => {
									setCreateTab("create");
									setLocalError(null);
								}}
							>
								Create a vault
							</button>
							<button
								type="button"
								role="tab"
								aria-selected={createTab === "restore"}
								className={cx("segmented-item", createTab === "restore" && "active")}
								onClick={() => {
									setCreateTab("restore");
									setLocalError(null);
									setPassword("");
									setConfirm("");
								}}
							>
								Restore a backup
							</button>
							<button
								type="button"
								role="tab"
								aria-selected={createTab === "join"}
								className={cx("segmented-item", createTab === "join" && "active")}
								onClick={() => {
									setCreateTab("join");
									setLocalError(null);
									setPassword("");
									setConfirm("");
								}}
							>
								Join a server
							</button>
						</div>

						{createTab === "create" ? (
							<form onSubmit={handleCreate} className="form-stack">
								<div className="welcome-card-title">
									<h2>Create your vault</h2>
									<p>Everything is encrypted before it is stored.</p>
								</div>
								{passwordField}
								<StrengthMeter password={password} />
								<div className="input-group">
									<label htmlFor="confirm-password">Confirm password</label>
									<input
										id="confirm-password"
										type={showPassword ? "text" : "password"}
										value={confirm}
										onChange={(event) => setConfirm(event.target.value)}
										autoComplete="new-password"
										required
										placeholder="Type it again"
									/>
								</div>
								<p className="hint" id="master-hint">
									<Icon name="alert" size={15} /> There is no password reset. Store this
									password somewhere safe.
								</p>
								{shownError ? (
									<p className="form-error" role="alert">
										{shownError}
									</p>
								) : null}
								<button type="submit" className="btn btn-primary btn-block" disabled={busy}>
									{busy ? <Spinner label="Creating vault" /> : <Icon name="shield-check" size={18} />}
									{busy ? "Creating…" : "Create vault"}
								</button>
							</form>
						) : createTab === "restore" ? (
							<form onSubmit={handleRestore} className="form-stack">
								<div className="welcome-card-title">
									<h2>Restore a vault backup</h2>
									<p>Choose a <code>vault.json</code> file exported by Bearwarden.</p>
								</div>
								<div className="input-group">
									<label htmlFor="backup-file">Vault backup</label>
									<input
										ref={fileRef}
										id="backup-file"
										type="file"
										accept="application/json,.json"
										onChange={(event) => void readBackup(event.target.files?.[0])}
									/>
								</div>
								{restoredItems !== null ? (
									<p className="restore-ok">
										<Icon name="check" size={16} /> Valid vault with {restoredItems} item
										{restoredItems === 1 ? "" : "s"}. The master password is still required.
									</p>
								) : null}
								{onboarding ? null : (
									<p className="hint">
										<Icon name="alert" size={15} /> Restoring replaces the vault currently in
										this browser.
									</p>
								)}
								{shownError ? (
									<p className="form-error" role="alert">
										{shownError}
									</p>
								) : null}
								<button
									type="submit"
									className="btn btn-primary btn-block"
									disabled={busy || !restored}
								>
									{busy ? <Spinner label="Restoring vault" /> : <Icon name="upload" size={18} />}
									{busy ? "Restoring…" : "Use this backup"}
								</button>
							</form>
						) : (
							<form onSubmit={handleJoin} className="form-stack">
								<div className="welcome-card-title">
									<h2>Join an existing account</h2>
									<p>Sign in on this device to restore the account from your server.</p>
								</div>
								<div className="input-group">
									<label htmlFor="join-server">Server URL</label>
									<input
										id="join-server"
										type="url"
										value={joinServer}
										onChange={(event) => setJoinServer(event.target.value)}
										autoComplete="url"
										required
										placeholder="https://vault.example.com"
									/>
								</div>
								<div className="input-group">
									<label htmlFor="join-email">Account email</label>
									<input
										id="join-email"
										type="email"
										value={joinEmail}
										onChange={(event) => setJoinEmail(event.target.value)}
										autoComplete="email"
										required
										placeholder="you@example.com"
									/>
								</div>
								<div className="input-group">
									<label htmlFor="join-password">Master password</label>
									<div className="input-with-action">
										<input
											id="join-password"
											type={showPassword ? "text" : "password"}
											value={password}
											onChange={(event) => setPassword(event.target.value)}
											autoComplete="current-password"
											required
											placeholder="Enter your master password"
										/>
										<button
											type="button"
											className="icon-btn input-action"
											onClick={() => setShowPassword((current) => !current)}
											aria-label={showPassword ? "Hide password" : "Show password"}
										>
											<Icon name={showPassword ? "eye-off" : "eye"} size={17} />
										</button>
									</div>
								</div>
								<p className="hint">
									<Icon name="shield-check" size={15} /> The server returns only your encrypted
									account envelope. Your master password unlocks it in this browser and is
									never stored or sent. The web app must share an origin with the server or the
									server must allow this origin.
								</p>
								{shownError ? (
									<p className="form-error" role="alert">
										{shownError}
									</p>
								) : null}
								<button
									type="submit"
									className="btn btn-primary btn-block"
									disabled={busy || !password}
								>
									{busy ? <Spinner label="Joining account" /> : <Icon name="download" size={18} />}
									{busy ? "Joining…" : "Join and pull vault"}
								</button>
							</form>
						)}
					</div>
				) : (
					<div className="card welcome-card">
						<form onSubmit={handleUnlock} className="form-stack">
							{passwordField}
							{shownError ? (
								<p className="form-error" role="alert">
									{shownError}
								</p>
							) : null}
							<button type="submit" className="btn btn-primary btn-block" disabled={busy || !password}>
								{busy ? <Spinner label="Unlocking" /> : <Icon name="key" size={18} />}
								{busy ? "Unlocking…" : "Unlock vault"}
							</button>
						</form>

						<details className="restore-details">
							<summary>Restore from a backup file</summary>
							<form onSubmit={handleRestore} className="form-stack restore-form">
								<input
									ref={fileRef}
									type="file"
									accept="application/json,.json"
									aria-label="Vault backup file"
									onChange={(event) => void readBackup(event.target.files?.[0])}
								/>
								{restoredItems !== null ? (
									<p className="restore-ok">
										<Icon name="check" size={16} /> {restoredItems} item
										{restoredItems === 1 ? "" : "s"} found.
									</p>
								) : null}
								<button type="submit" className="btn btn-secondary btn-block" disabled={busy || !restored}>
									<Icon name="upload" size={17} /> Replace this vault
								</button>
							</form>
						</details>

						<div className="locked-footer">
							<span>Hybrid PQC · Argon2id · AES-256-GCM</span>
							<button type="button" className="link-btn danger" onClick={onReset}>
								Delete this vault
							</button>
						</div>
					</div>
				)}
			</main>
		</div>
	);
}

function errorMessage(cause: unknown, fallback: string): string {
	if (cause instanceof Error && cause.message) {
		const message = cause.message.replace(/^error:\s*/i, "");
		if (/authentication|invalid|decrypt|key/i.test(message)) {
			return "That master password is not correct.";
		}
		return message;
	}
	return fallback;
}
