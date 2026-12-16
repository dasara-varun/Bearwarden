// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { Icon } from "@web/icons";
import { vaultMeta, type VaultMeta } from "@web/wasm";
import { InlineError, SecretField, Spinner } from "./ui";

/**
 * Shared encrypted-backup picker. The file is validated in memory with
 * vaultMeta (which never decrypts), and it is only written over the local
 * extension vault if the backup's master password unlocks it.
 */
export function RestoreBackup({
	onRestore,
	submitLabel = "Unlock & use backup",
	disabled = false,
}: {
	onRestore: (json: string, password: string, fileName: string) => Promise<void>;
	submitLabel?: string;
	disabled?: boolean;
}) {
	const inputRef = useRef<HTMLInputElement>(null);
	const [json, setJson] = useState<string | null>(null);
	const [meta, setMeta] = useState<VaultMeta | null>(null);
	const [fileName, setFileName] = useState("");
	const [password, setPassword] = useState("");
	const [error, setError] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);

	async function handleFile(event: ChangeEvent<HTMLInputElement>) {
		const file = event.target.files?.[0];
		event.target.value = "";
		if (!file) return;
		setError(null);
		setPassword("");
		try {
			const text = await file.text();
			const parsed = vaultMeta(text);
			setJson(text);
			setMeta(parsed);
			setFileName(file.name);
		} catch {
			setJson(null);
			setMeta(null);
			setFileName("");
			setError("That file is not a Bearwarden encrypted backup (vault.json).");
		}
	}

	async function handleSubmit(event: FormEvent) {
		event.preventDefault();
		if (!json || busy) return;
		setBusy(true);
		setError(null);
		try {
			await onRestore(json, password, fileName || "backup.json");
			setPassword("");
		} catch (cause) {
			setError(
				cause instanceof Error
					? cause.message
					: "Could not unlock that backup. Check the master password.",
			);
			setPassword("");
		} finally {
			setBusy(false);
		}
	}

	return (
		<form className="form-stack restore-form" onSubmit={handleSubmit}>
			<input
				ref={inputRef}
				id="backup-file-input"
				className="sr-only"
				type="file"
				accept=".json,application/json"
				onChange={handleFile}
				tabIndex={-1}
			/>
			{json && meta ? (
				<div className="backup-file">
					<span className="backup-file-icon" aria-hidden="true">
						<Icon name="database" size={18} />
					</span>
					<div className="backup-file-text">
						<strong>{fileName}</strong>
						<span>
							{meta.items} item{meta.items === 1 ? "" : "s"} · vault format v{meta.format}
						</span>
					</div>
					<button
						type="button"
						className="btn btn-ghost btn-sm"
						onClick={() => inputRef.current?.click()}
						disabled={busy}
					>
						Change
					</button>
				</div>
			) : (
				<button
					type="button"
					className="btn btn-secondary btn-block"
					onClick={() => inputRef.current?.click()}
					disabled={busy}
				>
					<Icon name="upload" size={16} /> Choose backup file
				</button>
			)}
			{json ? (
				<>
					<SecretField
						id="backup-password"
						label="Backup master password"
						value={password}
						onChange={setPassword}
						placeholder="Password used when the backup was exported"
						autoComplete="current-password"
						required
						disabled={busy}
						autoFocus
					/>
					<p className="hint">
						<Icon name="shield-check" size={14} /> The backup replaces this extension's local vault
						only after it unlocks.
					</p>
				</>
			) : null}
			<InlineError>{error}</InlineError>
			<button
				type="submit"
				className="btn btn-primary btn-block"
				disabled={busy || disabled || !json || !password}
			>
				{busy ? <Spinner label="Unlocking backup" /> : <Icon name="lock" size={16} />}
				{busy ? "Unlocking…" : submitLabel}
			</button>
		</form>
	);
}
