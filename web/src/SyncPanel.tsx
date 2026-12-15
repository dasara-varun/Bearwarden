// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useState, type FormEvent } from "react";
import { Spinner, type ToastTone } from "./components";
import { Icon } from "./icons";
import type { PullReport, SyncState } from "./sync";

export function SyncPanel({
	sync,
	onRegister,
	onPush,
	onPull,
	onDisconnect,
	notify,
}: {
	sync: SyncState | null;
	onRegister: (server: string, email: string, password: string) => Promise<string>;
	onPush: (password: string) => Promise<{ created: number; updated: number }>;
	onPull: (password: string) => Promise<PullReport>;
	onDisconnect: () => Promise<void>;
	notify: (message: string, tone?: ToastTone) => void;
}) {
	const [server, setServer] = useState(sync?.server ?? "");
	const [email, setEmail] = useState(sync?.email ?? "");
	const [password, setPassword] = useState("");
	const [busy, setBusy] = useState<"register" | "push" | "pull" | "disconnect" | null>(null);
	const [error, setError] = useState<string | null>(null);
	const [result, setResult] = useState<string | null>(null);

	async function run(kind: "register" | "push" | "pull", action: () => Promise<void>) {
		setBusy(kind);
		setError(null);
		setResult(null);
		try {
			await action();
			setPassword("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Sync failed.");
			notify(cause instanceof Error ? cause.message : "Sync failed.", "error");
		} finally {
			setBusy(null);
		}
	}

	function handleRegister(event: FormEvent) {
		event.preventDefault();
		void run("register", async () => {
			const summary = await onRegister(server, email, password);
			setResult(summary);
			notify("Connected to server · vault uploaded", "ok");
		});
	}

	function handlePush() {
		void run("push", async () => {
			const report = await onPush(password);
			const message = `Pushed: ${report.created} new, ${report.updated} updated.`;
			setResult(message);
			notify(message, "ok");
		});
	}

	function handlePull() {
		void run("pull", async () => {
			const report = await onPull(password);
			const failed = report.failed.length;
			const message = `Pulled: ${report.added} new, ${report.present} already local${
				failed ? `, ${failed} unreadable skipped` : ""
			}.`;
			setResult(message);
			notify(message, failed ? "info" : "ok");
		});
	}

	if (sync) {
		const linked = Object.keys(sync.items).length;
		return (
			<div className="sync-panel">
				<p className="settings-lead">
					<Icon name="check" size={15} /> Connected to <strong>{sync.server}</strong> as{" "}
					<strong>{sync.email}</strong> · {linked} linked item{linked === 1 ? "" : "s"}. Tokens
					stay in memory and are requested again for each operation.
				</p>
				<form
					className="sync-form"
					onSubmit={(event) => {
						event.preventDefault();
						handlePush();
					}}
				>
					<div className="settings-row">
						<input
							type="password"
							value={password}
							onChange={(event) => setPassword(event.target.value)}
							placeholder="Master password"
							aria-label="Master password for server operations"
							autoComplete="current-password"
							required
						/>
						<button
							type="submit"
							className="btn btn-primary"
							disabled={busy !== null || !password}
						>
							{busy === "push" ? <Spinner label="Pushing" /> : <Icon name="upload" size={16} />}
							{busy === "push" ? "Pushing…" : "Push changes"}
						</button>
						<button
							type="button"
							className="btn btn-secondary"
							onClick={handlePull}
							disabled={busy !== null || !password}
						>
							{busy === "pull" ? <Spinner label="Pulling" /> : <Icon name="download" size={16} />}
							{busy === "pull" ? "Pulling…" : "Pull missing"}
						</button>
					</div>
					<p className="hint">
						Push uploads new items and refreshes linked ones. Pull adds items from other devices
						without overwriting local edits; it does not propagate deletes.
					</p>
				</form>
				{result ? (
					<p className="restore-ok" role="status">
						<Icon name="check" size={16} /> {result}
					</p>
				) : null}
				{error ? (
					<p className="form-error" role="alert">
						{error}
					</p>
				) : null}
				<button
					type="button"
					className="btn btn-quiet btn-small"
					disabled={busy !== null}
					onClick={() => {
						setBusy("disconnect");
						setError(null);
						onDisconnect()
							.then(() => {
								setResult(null);
								setPassword("");
								notify("Disconnected · the local vault was kept", "info");
							})
							.catch(() => setError("Could not disconnect."))
							.finally(() => setBusy(null));
					}}
				>
					<Icon name="x" size={15} /> Disconnect this browser
				</button>
			</div>
		);
	}

	return (
		<div className="sync-panel">
			<p className="settings-lead">
				Connect this vault to a Bearwarden or Vaultwarden server. Only opaque encrypted v2
				envelopes are uploaded; the server never sees your master password or vault key. Your
				master password is used once to authenticate and is not stored.
			</p>
			<form className="sync-form" onSubmit={handleRegister}>
				<div className="settings-row">
					<input
						type="url"
						value={server}
						onChange={(event) => setServer(event.target.value)}
						placeholder="https://vault.example.com"
						aria-label="Server URL"
						autoComplete="url"
						required
					/>
					<input
						type="email"
						value={email}
						onChange={(event) => setEmail(event.target.value)}
						placeholder="you@example.com"
						aria-label="Account email"
						autoComplete="email"
						required
					/>
				</div>
				<div className="settings-row">
					<input
						type="password"
						value={password}
						onChange={(event) => setPassword(event.target.value)}
						placeholder="Master password"
						aria-label="Master password for account registration"
						autoComplete="current-password"
						required
					/>
					<button
						type="submit"
						className="btn btn-primary"
						disabled={busy !== null || !password}
					>
						{busy === "register" ? (
							<Spinner label="Creating account" />
						) : (
							<Icon name="globe" size={16} />
						)}
						{busy === "register" ? "Connecting…" : "Create account & connect"}
					</button>
				</div>
				<p className="hint">
					This creates a new account for the email above and uploads the current vault. If you
					already registered this vault, use the connected controls after restoring the same
					browser data. The page must be served from the same origin as the server or the server
					must allow this origin.
				</p>
			</form>
			{result ? (
				<p className="restore-ok" role="status">
					<Icon name="check" size={16} /> {result}
				</p>
			) : null}
			{error ? (
				<p className="form-error" role="alert">
					{error}
				</p>
			) : null}
		</div>
	);
}
