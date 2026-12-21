// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useState, type ChangeEvent } from "react";
import { Dialog, Spinner, type ToastTone } from "./components";
import { SyncPanel } from "./SyncPanel";
import { SharingPanel } from "./SharingPanel";
import type { PullReport, SyncState } from "./sync";
import { Icon } from "./icons";
import { cx, downloadFile, todayStamp } from "./lib";
import type { Theme } from "./storage";
import { coreVersion } from "./wasm";
import type { ExportFormat, ImportReport, Session, VaultMeta } from "./wasm";

interface SettingsProps {
	session: Session | null;
	onVaultChanged: (active: Session) => Promise<void>;
	meta: VaultMeta | null;
	theme: Theme;
	onTheme: (theme: Theme) => void;
	onLock: () => void;
	onReset: () => Promise<void>;
	onExport: (format: ExportFormat) => Promise<string>;
	onExportVault: () => Promise<string>;
	onImport: (data: string | Uint8Array, format: string, skipExisting: boolean) => Promise<ImportReport>;
	sync: SyncState | null;
	onSyncRegister: (server: string, email: string, password: string) => Promise<string>;
	onSyncPush: (password: string) => Promise<{ created: number; updated: number }>;
	onSyncPull: (password: string) => Promise<PullReport>;
	onSyncDisconnect: () => Promise<void>;
	onClose: () => void;
	notify: (message: string, tone?: ToastTone) => void;
	onChangeMasterPassword: (oldPassword: string, newPassword: string) => Promise<void>;
}

export function Settings(props: SettingsProps) {
	const {
		session,
		onVaultChanged,
		meta,
		theme,
		onTheme,
		onLock,
		onReset,
		onExport,
		onExportVault,
		onImport,
		sync,
		onSyncRegister,
		onSyncPush,
		onSyncPull,
		onSyncDisconnect,
		onClose,
		notify,
		onChangeMasterPassword,
	} = props;
	const [exportFormat, setExportFormat] = useState<ExportFormat>("bitwarden");
	const [backingUp, setBackingUp] = useState(false);
	const [exportConfirm, setExportConfirm] = useState("");
	const [exporting, setExporting] = useState(false);
	const [importFile, setImportFile] = useState<{ name: string; text: string; bytes: Uint8Array } | null>(null);
	const [importFormat, setImportFormat] = useState("auto");
	const [skipExisting, setSkipExisting] = useState(true);
	const [importing, setImporting] = useState(false);
	const [importReport, setImportReport] = useState<ImportReport | null>(null);
	const [error, setError] = useState<string | null>(null);
	const [deleteConfirm, setDeleteConfirm] = useState("");
	const [deleting, setDeleting] = useState(false);
	const [changePasswordOpen, setChangePasswordOpen] = useState(false);
	const [changeOldPassword, setChangeOldPassword] = useState("");
	const [changeNewPassword, setChangeNewPassword] = useState("");
	const [changeConfirmPassword, setChangeConfirmPassword] = useState("");
	const [changingPassword, setChangingPassword] = useState(false);
	const [changeError, setChangeError] = useState<string | null>(null);

	async function readFile(event: ChangeEvent<HTMLInputElement>) {
		const file = event.target.files?.[0];
		setImportReport(null);
		setError(null);
		if (!file) {
			setImportFile(null);
			return;
		}
		try {
			const bytes = new Uint8Array(await file.arrayBuffer());
			setImportFile({ name: file.name, bytes, text: new TextDecoder().decode(bytes) });
		} catch {
			setError("Could not read that file.");
		}
	}

	async function runExport() {
		if (exportConfirm.trim().toUpperCase() !== "EXPORT") return;
		setExporting(true);
		setError(null);
		try {
			const contents = await onExport(exportFormat);
			const extension = exportFormat === "csv" || exportFormat === "bitwarden-csv" ? "csv" : "json";
			downloadFile(`bearwarden-${todayStamp()}.${extension}`, contents, "application/octet-stream");
			setExportConfirm("");
			notify("Export downloaded — it is not encrypted", "info");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Export failed.");
		} finally {
			setExporting(false);
		}
	}

	async function runVaultBackup() {
		setBackingUp(true);
		setError(null);
		try {
			const json = await onExportVault();
			downloadFile(`bearwarden-vault-${todayStamp()}.json`, json, "application/json");
			notify("Encrypted backup downloaded · master password still required", "ok");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Backup failed.");
		} finally {
			setBackingUp(false);
		}
	}

	async function runImport() {
		if (!importFile) return;
		setImporting(true);
		setError(null);
		setImportReport(null);
		try {
			let format = importFormat;
			if (format === "auto") {
				const bytes = importFile.bytes;
				let index = 0;
				while (index < bytes.length && bytes[index] <= 0x20) index += 1;
				if (bytes[index] === 0x50 && bytes[index + 1] === 0x4b && bytes[index + 2] === 0x03 && bytes[index + 3] === 0x04) {
					format = "1pux";
				} else if (bytes[index] === 0x3c) {
					format = "keepass-xml";
				} else {
					const text = importFile.text.trimStart();
					if (text.startsWith("{") || text.startsWith("[")) {
						format = text.includes("bearwarden-export") ? "bearwarden" : "bitwarden";
					} else {
						format = "csv";
					}
				}
			}
			const report = await onImport(
				format === "1pux" ? importFile.bytes : importFile.text,
				format,
				skipExisting,
			);
			setImportReport(report);
			setImportFile(null);
			notify(`Imported ${report.added} item${report.added === 1 ? "" : "s"}`, "ok");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Import failed.");
		} finally {
			setImporting(false);
		}
	}

	async function runDelete() {
		if (deleteConfirm !== "DELETE") return;
		setDeleting(true);
		try {
			await onReset();
		} catch {
			setError("Could not delete the vault.");
			setDeleting(false);
		}
	}

	async function runChangePassword() {
		setChangeError(null);
		if (changeNewPassword.length < 12) {
			setChangeError("Use a master password with at least 12 characters.");
			return;
		}
		if (changeNewPassword !== changeConfirmPassword) {
			setChangeError("The new master passwords do not match.");
			return;
		}
		setChangingPassword(true);
		try {
			await onChangeMasterPassword(changeOldPassword, changeNewPassword);
			setChangeOldPassword("");
			setChangeNewPassword("");
			setChangeConfirmPassword("");
			setChangePasswordOpen(false);
			notify("Master password changed — the vault was re-wrapped with a new key.", "ok");
		} catch (cause) {
			setChangeError(cause instanceof Error ? cause.message : "Could not change the master password.");
		} finally {
			setChangingPassword(false);
		}
	}

	return (
		<Dialog title="Settings" onClose={onClose} size="wide">
			<div className="settings">
				<section className="settings-section">
					<h3>Appearance</h3>
					<p className="settings-lead">Themes follow your system unless you choose one.</p>
					<div className="segmented segmented-inline" role="group" aria-label="Theme">
						{(["system", "light", "dark"] as const).map((option) => (
							<button
								key={option}
								type="button"
								className={cx("segmented-item", theme === option && "active")}
								aria-pressed={theme === option}
								onClick={() => onTheme(option)}
							>
								<Icon name={option === "dark" ? "moon" : option === "light" ? "sun" : "settings"} size={15} />
								{option === "system" ? "System" : option === "light" ? "Light" : "Dark"}
							</button>
						))}
					</div>
				</section>

				<section className="settings-section">
					<h3>Security</h3>
					<ul className="settings-list">
						<li>
							<Icon name="clock" size={17} /> Auto-locks after 15 minutes of inactivity.
						</li>
						<li>
							<Icon name="lock" size={17} /> Keys live only in memory while unlocked.
						</li>
						<li>
							<Icon name="shield-check" size={17} /> Items use AES-256-GCM with a per-item key.
						</li>
					</ul>
					<div className="settings-row">
						<button type="button" className="btn btn-secondary" onClick={onLock}>
							<Icon name="lock" size={16} /> Lock now
						</button>
						<button
							type="button"
							className="btn btn-secondary"
							onClick={() => {
								setChangeOldPassword("");
								setChangeNewPassword("");
								setChangeConfirmPassword("");
								setChangeError(null);
								setChangePasswordOpen(true);
							}}
						>
							<Icon name="key" size={16} /> Change master password
						</button>
						<button
							type="button"
							className="btn btn-secondary"
							onClick={() => void runVaultBackup()}
							disabled={backingUp}
						>
							{backingUp ? <Spinner label="Preparing backup" /> : <Icon name="download" size={16} />}
							{backingUp ? "Preparing…" : "Encrypted backup"}
						</button>
					</div>
					<p className="settings-lead">
						The backup is <code>vault.json</code>, already encrypted. Store it anywhere; the
						master password is still required to open it.
					</p>
				</section>

				<section className="settings-section">
					<h3>Server sync</h3>
					<SyncPanel
						sync={sync}
						onRegister={onSyncRegister}
						onPush={onSyncPush}
						onPull={onSyncPull}
						onDisconnect={onSyncDisconnect}
						notify={notify}
					/>
				</section>

				<section className="settings-section">
					<h3>Sharing &amp; teams</h3>
					{session ? (
						<SharingPanel session={session} persist={onVaultChanged} notify={notify} />
					) : (
						<p className="settings-lead">Unlock a vault to manage sharing.</p>
					)}
				</section>

				<section className="settings-section">
					<h3>Import</h3>
					<p className="settings-lead">
						Bitwarden JSON/CSV, 1Password CSV/1PUX, LastPass CSV, Chrome CSV, KeePass CSV/XML,
						and Bearwarden exports. Encrypted Bitwarden exports must be decrypted in Bitwarden
						first. Everything is parsed locally.
					</p>
					<div className="settings-row">
						<input
							type="file"
							accept=".json,.csv,.xml,.1pux,application/json,text/csv,application/xml"
							onChange={(event) => void readFile(event)}
							aria-label="Import file"
						/>
						<select
							value={importFormat}
							onChange={(event) => setImportFormat(event.target.value)}
							aria-label="Import format"
						>
							<option value="auto">Detect automatically</option>
							<option value="bitwarden">Bitwarden JSON</option>
							<option value="csv">CSV (1Password, LastPass, Chrome, KeePass)</option>
							<option value="keepass-xml">KeePass 2 XML</option>
							<option value="1pux">1Password 1PUX</option>
							<option value="bearwarden">Bearwarden export</option>
						</select>
					</div>
					<label className="checkbox">
						<input
							type="checkbox"
							checked={skipExisting}
							onChange={(event) => setSkipExisting(event.target.checked)}
						/>
						Skip items that already exist (same name and username)
					</label>
					{importFile ? <p className="hint">Selected: {importFile.name}</p> : null}
					{importReport ? (
						<p className="restore-ok" role="status">
							<Icon name="check" size={16} /> Added {importReport.added}, skipped{" "}
							{importReport.skipped}.
						</p>
					) : null}
					<button
						type="button"
						className="btn btn-primary"
						onClick={() => void runImport()}
						disabled={!importFile || importing}
					>
						{importing ? <Spinner label="Importing" /> : <Icon name="upload" size={16} />}
						{importing ? "Importing…" : "Import into vault"}
					</button>
				</section>

				<section className="settings-section">
					<h3>Export</h3>
					<p className="settings-lead warning-text">
						<Icon name="alert" size={16} /> Exports are plaintext. Anyone with the file can read
						every password. Delete it after migrating.
					</p>
					<div className="settings-row">
						<select
							value={exportFormat}
							onChange={(event) => setExportFormat(event.target.value as ExportFormat)}
							aria-label="Export format"
						>
							<option value="bitwarden">Bitwarden JSON</option>
							<option value="bitwarden-csv">Bitwarden CSV</option>
							<option value="csv">Plain CSV</option>
							<option value="bearwarden">Bearwarden JSON</option>
						</select>
						<input
							value={exportConfirm}
							onChange={(event) => setExportConfirm(event.target.value)}
							placeholder='Type "EXPORT"'
							aria-label='Type EXPORT to enable the export'
						/>
						<button
							type="button"
							className="btn btn-secondary"
							onClick={() => void runExport()}
							disabled={exportConfirm.trim().toUpperCase() !== "EXPORT" || exporting}
						>
							{exporting ? <Spinner label="Exporting" /> : <Icon name="download" size={16} />}
							Download
						</button>
					</div>
				</section>

				<section className="settings-section">
					<h3>Keyboard shortcuts</h3>
					<ul className="settings-list shortcuts">
						<li>
							<kbd>/</kbd> Search the vault
						</li>
						<li>
							<kbd>N</kbd> New item
						</li>
						<li>
							<kbd>Esc</kbd> Close a dialog
						</li>
						<li>
							<kbd>Ctrl</kbd> <kbd>Shift</kbd> <kbd>L</kbd> Lock the vault
						</li>
					</ul>
				</section>

				<section className="settings-section">
					<h3>About</h3>
					<p className="settings-lead">
						Bearwarden {coreVersion()} · vault format v{meta?.format ?? 2} · AGPL-3.0-only.
						This build stores your encrypted vault in this browser and can optionally sync opaque
						v2 envelopes with a Vaultwarden server.
					</p>
					<a
						className="btn btn-quiet btn-small"
						href="https://github.com/dasara-varun/Bearwarden"
						target="_blank"
						rel="noreferrer noopener"
					>
						<Icon name="external" size={15} /> Source code
					</a>
				</section>

				{error ? (
					<p className="form-error" role="alert">
						{error}
					</p>
				) : null}

				{changePasswordOpen ? (
					<Dialog
						title="Change master password"
						onClose={() => setChangePasswordOpen(false)}
						size="narrow"
					>
						<div className="form-stack">
							<p className="hint">
								This re-wraps your account key with a new master key. Your items are
								not re-encrypted; only the key-encryption key changes.
							</p>
							{changeError ? (
								<p className="form-error" role="alert">
									{changeError}
								</p>
							) : null}
							<input
								type="password"
								value={changeOldPassword}
								onChange={(event) => setChangeOldPassword(event.target.value)}
								placeholder="Current master password"
								autoComplete="current-password"
								disabled={changingPassword}
								autoFocus
							/>
							<input
								type="password"
								value={changeNewPassword}
								onChange={(event) => setChangeNewPassword(event.target.value)}
								placeholder="New master password (12+ characters)"
								autoComplete="new-password"
								disabled={changingPassword}
							/>
							<input
								type="password"
								value={changeConfirmPassword}
								onChange={(event) => setChangeConfirmPassword(event.target.value)}
								placeholder="Confirm new master password"
								autoComplete="new-password"
								disabled={changingPassword}
							/>
							<div className="dialog-actions">
								<button type="button" className="btn btn-secondary" onClick={() => setChangePasswordOpen(false)} disabled={changingPassword}>
									Cancel
								</button>
								<button
									type="button"
									className="btn btn-primary"
									onClick={() => void runChangePassword()}
									disabled={changingPassword || !changeOldPassword || !changeNewPassword || !changeConfirmPassword}
								>
									{changingPassword ? <Spinner label="Changing password" /> : <Icon name="key" size={16} />}
									{changingPassword ? "Changing…" : "Change password"}
								</button>
							</div>
						</div>
					</Dialog>
				) : null}

				<section className="settings-section danger-zone">
					<h3>Danger zone</h3>
					<p className="settings-lead">
						Deleting removes the encrypted vault from this browser. Without a backup and the
						master password, the data cannot be recovered.
					</p>
					<div className="settings-row">
						<input
							value={deleteConfirm}
							onChange={(event) => setDeleteConfirm(event.target.value)}
							placeholder='Type "DELETE"'
							aria-label='Type DELETE to enable deletion'
						/>
						<button
							type="button"
							className="btn btn-danger"
							onClick={() => void runDelete()}
							disabled={deleteConfirm !== "DELETE" || deleting}
						>
							{deleting ? <Spinner label="Deleting vault" /> : <Icon name="trash" size={16} />}
							Delete vault
						</button>
					</div>
				</section>
			</div>
		</Dialog>
	);
}
