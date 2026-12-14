// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useCallback, useEffect, useMemo, useState } from "react";
import { Dialog, Logo, Spinner, Toasts, type ToastMessage, type ToastTone } from "./components";
import { Generator } from "./Generator";
import { Icon } from "./icons";
import { ItemEditor, type EditorValues } from "./ItemEditor";
import { Settings } from "./Settings";
import {
	deleteVault,
	loadTheme,
	loadVault,
	saveTheme,
	saveVault,
	type Theme,
} from "./storage";
import { VaultScreen } from "./VaultScreen";
import { Welcome } from "./Welcome";
import {
	createVault,
	initCore,
	unlockVault,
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
	const [resetOpen, setResetOpen] = useState(false);
	const [theme, setTheme] = useState<Theme>(() => loadTheme());
	const [toasts, setToasts] = useState<ToastMessage[]>([]);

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
				const stored = await loadVault();
				if (cancelled) return;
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

	async function handleImport(text: string, format: string, skipExisting: boolean) {
		if (!session) throw new Error("Vault is locked");
		const report = JSON.parse(session.import(format, text, skipExisting)) as ImportReport;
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

	async function handleReset() {
		await deleteVault();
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

			{showSettings ? (
				<Settings
					meta={meta}
					theme={theme}
					onTheme={setTheme}
					onLock={() => lockNow(false)}
					onReset={handleReset}
					onExport={handleExport}
					onExportVault={handleExportVault}
					onImport={handleImport}
					onClose={() => setShowSettings(false)}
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
