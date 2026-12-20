// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Server sync panel for the extension. Network access is optional: the
// extension stays offline unless the user connects a vault to a Vaultwarden
// server, at which point Chrome is asked for that single server origin.

import { useState, type FormEvent } from "react";
import { Icon } from "@web/icons";
import type { PullReport, SyncState } from "@web/sync";
import type { Notify } from "./GeneratorPanel";
import { Spinner } from "./ui";

export function SyncCard({
	sync,
	onRegister,
	onJoin,
	onPush,
	onPull,
	onDisconnect,
	notify,
}: {
	sync: SyncState | null;
	onRegister: (server: string, email: string, password: string) => Promise<string>;
	onJoin: (server: string, email: string, password: string, replaceLocal: boolean) => Promise<string>;
	onPush: (password: string) => Promise<{ created: number; updated: number }>;
	onPull: (password: string) => Promise<PullReport>;
	onDisconnect: () => Promise<void>;
	notify: Notify;
}) {
	const [mode, setMode] = useState<"register" | "join">("register");
	const [server, setServer] = useState(sync?.server ?? "");
	const [email, setEmail] = useState(sync?.email ?? "");
	const [password, setPassword] = useState("");
	const [busy, setBusy] = useState<
		"register" | "join" | "push" | "pull" | "disconnect" | null
	>(null);
	const [error, setError] = useState<string | null>(null);
	const [result, setResult] = useState<string | null>(null);

	async function run(
		kind: "register" | "join" | "push" | "pull",
		action: () => Promise<void>,
	) {
		setBusy(kind);
		setError(null);
		setResult(null);
		try {
			await action();
			setPassword("");
		} catch (cause) {
			const message = cause instanceof Error ? cause.message : "Server operation failed.";
			setError(message);
			notify(message, "error");
		} finally {
			setBusy(null);
		}
	}

	function handleConnect(event: FormEvent) {
		event.preventDefault();
		if (mode === "register") {
			void run("register", async () => {
				const summary = await onRegister(server, email, password);
				setResult(summary);
				notify("Connected to server · vault uploaded", "ok");
			});
			return;
		}
		void run("join", async () => {
			const summary = await onJoin(server, email, password, true);
			setResult(summary);
			notify(summary, "ok");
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
			<div className="card settings-card sync-card">
				<p className="sync-status">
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
					<label className="sync-label" htmlFor="sync-master-password">
						Master password for server operations
					</label>
					<input
						id="sync-master-password"
						type="password"
						value={password}
						onChange={(event) => setPassword(event.target.value)}
						placeholder="Master password"
						autoComplete="current-password"
						disabled={busy !== null}
						required
					/>
					<div className="sync-actions">
						<button
							type="submit"
							className="btn btn-primary btn-sm"
							disabled={busy !== null || !password}
						>
							{busy === "push" ? <Spinner label="Pushing" /> : <Icon name="upload" size={15} />}
							{busy === "push" ? "Pushing…" : "Push changes"}
						</button>
						<button
							type="button"
							className="btn btn-secondary btn-sm"
							onClick={handlePull}
							disabled={busy !== null || !password}
						>
							{busy === "pull" ? <Spinner label="Pulling" /> : <Icon name="download" size={15} />}
							{busy === "pull" ? "Pulling…" : "Pull missing"}
						</button>
					</div>
				</form>
				<p className="hint">
					Push uploads new items and refreshes linked ones. Pull adds items from other devices
					without overwriting local edits; it does not propagate deletes.
				</p>
				{result ? (
					<p className="sync-ok" role="status">
						<Icon name="check" size={15} /> {result}
					</p>
				) : null}
				{error ? (
					<p className="form-error" role="alert">
						{error}
					</p>
				) : null}
				<button
					type="button"
					className="btn btn-ghost btn-sm sync-disconnect"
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
					<Icon name="x" size={15} /> Disconnect this extension
				</button>
			</div>
		);
	}

	return (
		<div className="card settings-card sync-card">
			<div className="segmented sync-mode" role="tablist" aria-label="Server sync mode">
				<button
					type="button"
					role="tab"
					aria-selected={mode === "register"}
					className={`segmented-item${mode === "register" ? " active" : ""}`}
					onClick={() => {
						setMode("register");
						setError(null);
					}}
				>
					Connect this vault
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={mode === "join"}
					className={`segmented-item${mode === "join" ? " active" : ""}`}
					onClick={() => {
						setMode("join");
						setError(null);
					}}
				>
					Join existing account
				</button>
			</div>
			<p className="hint sync-note">
				{mode === "register"
					? "Creates a Bearwarden server account, then uploads encrypted items. Chrome will ask for permission to contact only this server."
					: "Signs in to an existing Bearwarden account and pulls its encrypted items. This replaces the local vault with the account vault."}
			</p>
			<form className="sync-form" onSubmit={handleConnect}>
				<input
					id="sync-server"
					type="url"
					value={server}
					onChange={(event) => setServer(event.target.value)}
					placeholder="https://vault.example.com"
					aria-label="Server URL"
					autoComplete="url"
					disabled={busy !== null}
					required
				/>
				<input
					id="sync-email"
					type="email"
					value={email}
					onChange={(event) => setEmail(event.target.value)}
					placeholder="Email"
					aria-label="Account email"
					autoComplete="email"
					disabled={busy !== null}
					required
				/>
				<input
					id="sync-password"
					type="password"
					value={password}
					onChange={(event) => setPassword(event.target.value)}
					placeholder="Master password"
					aria-label="Master password"
					autoComplete="current-password"
					disabled={busy !== null}
					required
				/>
				{error ? (
					<p className="form-error" role="alert">
						{error}
					</p>
				) : null}
				<button
					type="submit"
					className="btn btn-primary btn-sm"
					disabled={busy !== null || !server || !email || !password}
				>
					{busy === "register" || busy === "join" ? (
						<Spinner label="Connecting" />
					) : (
						<Icon name="globe" size={15} />
					)}
					{busy === "register"
						? "Connecting…"
						: busy === "join"
							? "Joining…"
							: mode === "register"
								? "Connect & upload"
								: "Join & pull"}
				</button>
			</form>
		</div>
	);
}
