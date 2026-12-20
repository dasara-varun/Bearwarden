// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useCallback, useEffect, useMemo, useState } from "react";
import { Dialog, Logo, Spinner, Toasts, type ToastMessage, type ToastTone } from "./components";
import { Generator } from "./Generator";
import { HealthPanel } from "./HealthPanel";
import { Icon } from "./icons";
import { ItemEditor, type EditorValues } from "./ItemEditor";
import { Settings } from "./Settings";
import {
	deleteSyncState,
	deleteVault,
	loadSyncState,
	loadTheme,
	loadVault,
	saveSyncState,
	saveTheme,
	saveVault,
	type Theme,
} from "./storage";
import {
	createCipher,
	login as serverLogin,
	normalizeEmail,
	normalizeServer,
	prelogin,
	registerAccount,
	SyncError,
	syncVault,
	updateCipher,
	type PullReport,
	type SyncState,
} from "./sync";
import { VaultScreen } from "./VaultScreen";
import { Welcome } from "./Welcome";
import {
	authHash,
	changePassword,
	createVault,
	initCore,
	registrationKeys,
	unlockVault,
	vaultFromAccountKey,
	vaultMeta,
	type ExportFormat,
	type Health,
	type ImportReport,
	type LoginDetail,
	type LoginSummary,
	type Session,
	type VaultMeta,
} from "./wasm";

type Status = "loading" | "fatal" | "welcome" | "locked" | "unlocked";
type EditorState = { mode: "add" } | { mode: "edit"; item: LoginDetail } | null;

const AUTO_LOCK_MS = 15 * 60 * 1000;

export default function App() {
	const [status, setStatus] = useState<Status>("loading");
	const [fatal, setFatal] = useState<string | null>(null);
	const [storeJson, setStoreJson] = useState<string | null>(null);
	const [meta, setMeta] = useState<VaultMeta | null>(null);
	const [session, setSession] = useState<Session | null>(null);
	const [revision, setRevision] = useState(0);
	const [unlockError, setUnlockError] = useState<string | null>(null);
	const [selectedId, setSelectedId] = useState<string | null>(null);
	const [editor, setEditor] = useState<EditorState>(null);
	const [showGenerator, setShowGenerator] = useState(false);
	const [showSettings, setShowSettings] = useState(false);
	const [showHealth, setShowHealth] = useState(false);
	const [resetOpen, setResetOpen] = useState(false);
	const [theme, setTheme] = useState<Theme>(() => loadTheme());
	const [toasts, setToasts] = useState<ToastMessage[]>([]);
	const [syncState, setSyncState] = useState<SyncState | null>(null);

	const dismissToast = useCallback((id: number) => {
		setToasts((current) => current.filter((toast) => toast.id !== id));
	}, []);

	const notify = useCallback(
		(message: string, tone: ToastTone = "info") => {
			const id = Date.now() + Math.random();
			setToasts((current) => [...current.slice(-2), { id, message, tone }]);
			window.setTimeout(() => dismissToast(id), 5000);
		},
		[dismissToast],
	);

	useEffect(() => {
		let cancelled = false;
		initCore()
			.then(async () => {
				const [stored, savedSync] = await Promise.all([loadVault(), loadSyncState()]);
				if (cancelled) return;
				setSyncState(savedSync);
				if (stored) {
					try {
						setMeta(vaultMeta(stored));
						setStoreJson(stored);
						setStatus("locked");
						return;
					} catch {
						// A corrupt document should not trap the user on a blank screen.
					}
				}
				setStatus("welcome");
			})
			.catch((cause: unknown) => {
				if (cancelled) return;
				setFatal(cause instanceof Error ? cause.message : "WebAssembly failed to load.");
				setStatus("fatal");
			});
		return () => {
			cancelled = true;
		};
	}, []);

	useEffect(() => {
		const media = window.matchMedia("(prefers-color-scheme: dark)");
		const apply = () => {
			const dark = theme === "dark" || (theme === "system" && media.matches);
			document.documentElement.dataset.theme = dark ? "dark" : "light";
		};
		apply();
		saveTheme(theme);
		media.addEventListener("change", apply);
		return () => media.removeEventListener("change", apply);
	}, [theme]);

	const items = useMemo<LoginSummary[]>(() => {
		if (!session) return [];
		try {
			return JSON.parse(session.list()) as LoginSummary[];
		} catch {
			return [];
		}
	}, [session, revision]);

	const { detail, detailError } = useMemo<{
		detail: LoginDetail | null;
		detailError: boolean;
	}>(() => {
		if (!session || !selectedId) return { detail: null, detailError: false };
		try {
			return { detail: JSON.parse(session.getLogin(selectedId)) as LoginDetail, detailError: false };
		} catch {
			return { detail: null, detailError: true };
		}
	}, [session, selectedId, revision]);

	const health = useMemo<Health>(() => {
		if (!session) return { total: 0, readable: 0, unreadable: 0 };
		try {
			return JSON.parse(session.health()) as Health;
		} catch {
			return { total: 0, readable: 0, unreadable: 0 };
		}
	}, [session, revision]);

	const persist = useCallback(async (active: Session) => {
		const json = active.storeJson();
		setStoreJson(json);
		await saveVault(json);
		setRevision((current) => current + 1);
	}, []);

	const lockNow = useCallback(
		(idle = false) => {
			session?.free();
			setSession(null);
			setSelectedId(null);
			setEditor(null);
			setShowGenerator(false);
			setShowSettings(false);
			setShowHealth(false);
			setStatus(storeJson ? "locked" : "welcome");
			setUnlockError(null);
			if (idle) notify("Vault locked after 15 minutes of inactivity", "info");
		},
		[notify, session, storeJson],
	);

	useEffect(() => {
		if (status !== "unlocked") return;
		let timer = 0;
		const reset = () => {
			window.clearTimeout(timer);
			timer = window.setTimeout(() => lockNow(true), AUTO_LOCK_MS);
		};
		const events: Array<keyof WindowEventMap> = ["pointerdown", "keydown", "wheel", "touchstart"];
		for (const event of events) window.addEventListener(event, reset, { passive: true });
		reset();
		return () => {
			window.clearTimeout(timer);
			for (const event of events) window.removeEventListener(event, reset);
		};
	}, [status, lockNow]);

	useEffect(() => {
		if (status !== "unlocked" || selectedId || items.length === 0) return;
		if (window.matchMedia("(min-width: 900px)").matches) setSelectedId(items[0].id);
	}, [status, items, selectedId]);

	useEffect(() => {
		const onKeyDown = (event: KeyboardEvent) => {
			if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === "l") {
				event.preventDefault();
				lockNow(false);
				return;
			}
			const target = event.target as HTMLElement | null;
			if (target?.closest("input, textarea, select, [contenteditable=true]")) return;
			if (event.key === "/") {
				event.preventDefault();
				document.getElementById("vault-search")?.focus();
			}
			if (
				event.key.toLowerCase() === "n" &&
				status === "unlocked" &&
				!editor &&
				!showSettings &&
				!showGenerator
			) {
				event.preventDefault();
				setEditor({ mode: "add" });
			}
		};
		window.addEventListener("keydown", onKeyDown);
		return () => window.removeEventListener("keydown", onKeyDown);
	}, [status, editor, showSettings, showGenerator, lockNow]);

	async function handleCreate(password: string) {
		const json = createVault(password);
		await saveVault(json);
		const unlocked = unlockVault(json, password);
		setStoreJson(json);
		setMeta(vaultMeta(json));
		setSession(unlocked);
		setStatus("unlocked");
		setUnlockError(null);
		setRevision((current) => current + 1);
		notify("Vault created · keys never left this device", "ok");
	}

	async function handleUnlock(password: string) {
		if (!storeJson) throw new Error("No vault found");
		const unlocked = unlockVault(storeJson, password);
		setSession(unlocked);
		setStatus("unlocked");
		setUnlockError(null);
		setRevision((current) => current + 1);
	}

	async function handleRestore(json: string) {
		const restoredMeta = vaultMeta(json);
		await saveVault(json);
		session?.free();
		setSession(null);
		setStoreJson(json);
		setMeta(restoredMeta);
		setSelectedId(null);
		setStatus("locked");
		setUnlockError(null);
		notify("Backup restored · unlock with its master password", "ok");
	}

	async function handleSave(values: EditorValues) {
		if (!session) throw new Error("Vault is locked");
		if (editor?.mode === "edit") {
			session.updateLogin(
				editor.item.id,
				values.name,
				values.username,
				values.password,
				values.url,
				values.notes,
				values.totp,
			);
		} else {
			const id = session.addLogin(
				values.name,
				values.username,
				values.password,
				values.url,
				values.notes,
				values.totp,
			);
			setSelectedId(id);
		}
		await persist(session);
		setEditor(null);
		notify("Item saved and encrypted", "ok");
	}

	async function handleDelete(id: string) {
		if (!session) throw new Error("Vault is locked");
		session.remove(id);
		await persist(session);
		const remaining = JSON.parse(session.list()) as LoginSummary[];
		setSelectedId(remaining[0]?.id ?? null);
		notify("Item deleted", "ok");
	}

	async function handleImport(data: string | Uint8Array, format: string, skipExisting: boolean) {
		if (!session) throw new Error("Vault is locked");
		const raw =
			typeof data === "string"
				? session.import(format, data, skipExisting)
				: session.importBytes(format, data, skipExisting);
		const report = JSON.parse(raw) as ImportReport;
		await persist(session);
		return report;
	}

	async function handleExport(format: ExportFormat): Promise<string> {
		if (!session) throw new Error("Vault is locked");
		return session.export(format);
	}

	async function handleExportVault(): Promise<string> {
		if (!session) throw new Error("Vault is locked");
		return session.storeJson();
	}

	async function handleSyncRegister(server: string, email: string, password: string) {
		if (!session) throw new Error("Vault is locked");
		const base = normalizeServer(server);
		const normalized = normalizeEmail(email);
		if (!normalized.includes("@") || normalized.length < 5) {
			throw new Error("Enter a valid email address");
		}
		const keys = registrationKeys(session.storeJson());
		await prelogin(base, normalized);
		await registerAccount(base, normalized, "Bearwarden user", password, keys, authHash);
		const token = await serverLogin(base, normalized, password, authHash);
		const remote = await syncVault(base, token);
		session.rebindOwner(remote.profile.id);
		await persist(session);
		const next: SyncState = { server: base, email: normalized, items: {} };
		setSyncState(next);
		await saveSyncState(next);
		const local = JSON.parse(session.list()) as LoginSummary[];
		let uploaded = 0;
		try {
			for (const item of local) {
				const blob = session.blobForItem(item.id);
				next.items[item.id] = await createCipher(base, token, blob);
				uploaded += 1;
				setSyncState({ ...next, items: { ...next.items } });
				await saveSyncState(next);
			}
		} catch (cause) {
			const reason = cause instanceof Error ? cause.message : "upload failed";
			throw new Error(
				`Account created and bound, but uploading stopped after ${uploaded} of ${local.length} item(s): ${reason}. Use Push changes to retry.`,
			);
		}
		return `Connected to ${base} as ${normalized} · uploaded ${uploaded} item${
			uploaded === 1 ? "" : "s"
		}.`;
	}


	async function handleJoin(server: string, email: string, password: string) {
		const base = normalizeServer(server);
		const normalized = normalizeEmail(email);
		if (!normalized.includes("@") || normalized.length < 5) {
			throw new Error("Enter a valid email address");
		}
		const token = await serverLogin(base, normalized, password, authHash);
		const remote = await syncVault(base, token);
		if (!remote.profile.key) {
			throw new Error(
				"This server account does not contain a Bearwarden v2 account key. It may be a classic Bitwarden account, which Bearwarden cannot open.",
			);
		}
		const joinedJson = vaultFromAccountKey(remote.profile.key, remote.profile.id);
		const joined = unlockVault(joinedJson, password);
		let report: PullReport;
		let finalJson: string;
		try {
			report = JSON.parse(joined.pullCiphers(JSON.stringify(remote.ciphers))) as PullReport;
			finalJson = joined.storeJson();
			await saveVault(finalJson);
		} catch (cause) {
			joined.free();
			throw cause;
		}
		const next: SyncState = { server: base, email: normalized, items: {} };
		for (const mapping of report.items) next.items[mapping.id] = mapping.serverId;
		try {
			await saveSyncState(next);
		} catch (cause) {
			joined.free();
			throw cause;
		}
		session?.free();
		setStoreJson(finalJson);
		setMeta(vaultMeta(finalJson));
		setSession(joined);
		setSyncState(next);
		setSelectedId(null);
		setEditor(null);
		setShowGenerator(false);
		setShowSettings(false);
		setStatus("unlocked");
		setUnlockError(null);
		setRevision((current) => current + 1);
		const skipped = report.failed.length
			? ` · ${report.failed.length} unreadable item${report.failed.length === 1 ? "" : "s"} skipped`
			: "";
		notify(
			`Joined ${normalized} · pulled ${report.added} item${report.added === 1 ? "" : "s"}${skipped}`,
			skipped ? "info" : "ok",
		);
	}

	async function handleSyncPush(password: string) {
		if (!session) throw new Error("Vault is locked");
		if (!syncState) throw new Error("Not connected to a server");
		const token = await serverLogin(syncState.server, syncState.email, password, authHash);
		const remote = await syncVault(syncState.server, token);
		if (session.ownerId() !== remote.profile.id) {
			throw new Error(
				"This local vault is bound to a different server account. Restore the matching encrypted backup first.",
			);
		}
		const local = JSON.parse(session.list()) as LoginSummary[];
		const next: SyncState = { ...syncState, items: { ...syncState.items } };
		let created = 0;
		let updated = 0;
		try {
			for (const item of local) {
				const blob = session.blobForItem(item.id);
				const serverId = next.items[item.id];
				if (serverId) {
					try {
						await updateCipher(syncState.server, token, serverId, blob);
					} catch (cause) {
						if (cause instanceof SyncError && cause.status === 404) {
							next.items[item.id] = await createCipher(syncState.server, token, blob);
							created += 1;
						} else {
							throw cause;
						}
					}
					if (serverId === next.items[item.id]) updated += 1;
				} else {
					next.items[item.id] = await createCipher(syncState.server, token, blob);
					created += 1;
				}
			}
		} finally {
			setSyncState({ ...next, items: { ...next.items } });
			await saveSyncState(next);
		}
		return { created, updated };
	}

	async function handleSyncPull(password: string): Promise<PullReport> {
		if (!session) throw new Error("Vault is locked");
		if (!syncState) throw new Error("Not connected to a server");
		const token = await serverLogin(syncState.server, syncState.email, password, authHash);
		const remote = await syncVault(syncState.server, token);
		if (session.ownerId() !== remote.profile.id) {
			throw new Error(
				"This local vault is bound to a different server account. Restore the matching encrypted backup first.",
			);
		}
		const report = JSON.parse(
			session.pullCiphers(JSON.stringify(remote.ciphers)),
		) as PullReport;
		if (report.added > 0) await persist(session);
		const next: SyncState = { ...syncState, items: { ...syncState.items } };
		for (const mapping of report.items) next.items[mapping.id] = mapping.serverId;
		setSyncState(next);
		await saveSyncState(next);
		return report;
	}

	async function handleSyncDisconnect() {
		await deleteSyncState();
		setSyncState(null);
	}

	async function handleReset() {
		await deleteVault();
		setSyncState(null);
		session?.free();
		setSession(null);
		setStoreJson(null);
		setMeta(null);
		setSelectedId(null);
		setEditor(null);
		setShowSettings(false);
		setShowGenerator(false);
		setResetOpen(false);
		setStatus("welcome");
		setUnlockError(null);
		notify("Vault deleted from this browser", "info");
	}

	async function handleChangePassword(oldPassword: string, newPassword: string) {
		if (!session || !storeJson || !meta) throw new Error("Vault is locked");
		const nextJson = changePassword(
			storeJson,
			oldPassword,
			newPassword,
			meta.mCost,
			meta.tCost,
			meta.pCost,
		);
		const next = unlockVault(nextJson, newPassword);
		await saveVault(nextJson);
		setStoreJson(nextJson);
		session.free();
		setSession(next);
		setRevision((current) => current + 1);
	}

	return (
		<>
			{status === "loading" ? (
				<div className="splash">
					<Logo />
					<p>
						<Spinner label="Loading the vault engine" /> Loading the local crypto engine…
					</p>
				</div>
			) : null}

			{status === "fatal" ? (
				<div className="splash">
					<Logo />
					<div className="card fatal-card">
						<h1>Bearwarden could not start</h1>
						<p>{fatal}</p>
						<button type="button" className="btn btn-primary" onClick={() => window.location.reload()}>
							<Spinner label="" /> Reload
						</button>
					</div>
				</div>
			) : null}

			{status === "welcome" || status === "locked" ? (
				<Welcome
					mode={status === "welcome" ? "onboarding" : "locked"}
					meta={meta}
					error={unlockError}
					onUnlock={handleUnlock}
					onCreate={handleCreate}
					onRestore={handleRestore}
					onJoin={handleJoin}
					onReset={() => setResetOpen(true)}
				/>
			) : null}

			{status === "unlocked" && session ? (
				<VaultScreen
					items={items}
					detail={detail}
					detailError={detailError}
					meta={meta}
					health={health}
					selectedId={selectedId}
					onSelect={setSelectedId}
					onAdd={() => setEditor({ mode: "add" })}
					onEdit={(item) => setEditor({ mode: "edit", item })}
					onDelete={handleDelete}
					onLock={() => lockNow(false)}
					onSettings={() => setShowSettings(true)}
					onGenerator={() => setShowGenerator(true)}
					onHealth={() => setShowHealth(true)}
					notify={notify}
				/>
			) : null}

			{editor ? (
				<ItemEditor
					initial={editor.mode === "edit" ? editor.item : undefined}
					onSave={handleSave}
					onClose={() => setEditor(null)}
					notify={notify}
				/>
			) : null}

			{showGenerator ? <Generator onClose={() => setShowGenerator(false)} notify={notify} /> : null}

			{showHealth && session ? (
				<HealthPanel
					session={session}
					items={items}
					onSelect={(id) => setSelectedId(id)}
					onClose={() => setShowHealth(false)}
				/>
			) : null}

			{showSettings ? (
				<Settings
					session={session}
					onVaultChanged={persist}
					meta={meta}
					theme={theme}
					onTheme={setTheme}
					onLock={() => lockNow(false)}
					onReset={handleReset}
					onExport={handleExport}
					onExportVault={handleExportVault}
					onImport={handleImport}
					sync={syncState}
					onSyncRegister={handleSyncRegister}
					onSyncPush={handleSyncPush}
					onSyncPull={handleSyncPull}
					onSyncDisconnect={handleSyncDisconnect}
					onClose={() => setShowSettings(false)}
					onChangeMasterPassword={handleChangePassword}
					notify={notify}
				/>
			) : null}

			{resetOpen ? (
				<Dialog
					title="Delete this vault?"
					description="The encrypted vault is removed from this browser. Without a backup and its master password, the data cannot be recovered."
					onClose={() => setResetOpen(false)}
					size="narrow"
				>
					<div className="dialog-actions">
						<button type="button" className="btn btn-secondary" onClick={() => setResetOpen(false)}>
							Cancel
						</button>
						<button type="button" className="btn btn-danger" onClick={() => void handleReset()}>
							<Icon name="trash" size={16} /> Delete permanently
						</button>
					</div>
				</Dialog>
			) : null}

			<Toasts toasts={toasts} onDismiss={dismissToast} />
		</>
	);
}
