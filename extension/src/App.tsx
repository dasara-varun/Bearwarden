// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Icon, type IconName } from "@web/icons";
import {
	copyText,
	cx,
	downloadFile,
	initials,
	safeHref,
	scheduleClipboardClear,
	todayStamp,
} from "@web/lib";
import {
	authHash,
	changePassword,
	createVault,
	initCore,
	registrationKeys,
	totpState,
	unlockVault,
	vaultFromAccountKey,
	vaultMeta,
	type LoginDetail,
	type LoginSummary,
	type Session,
	type TotpState,
	type VaultMeta,
} from "@web/wasm";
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
} from "@web/sync";
import { GeneratorPanel, type Notify } from "./GeneratorPanel";
import { ItemForm, type LoginFields } from "./ItemForm";
import { hostFromUrl, pageHostMatches } from "./match";
import {
	ensureServerPermission,
	releaseServerPermission,
} from "./permissions";
import { RestoreBackup } from "./RestoreBackup";
import {
	AUTO_LOCK_OPTIONS,
	deleteSyncState,
	deleteVault,
	loadAutoLockMinutes,
	loadSyncState,
	loadVault,
	saveAutoLockMinutes,
	saveSyncState,
	saveVault,
} from "./storage";
import { SyncCard } from "./SyncCard";
import {
	extensionVersion,
	fillActiveTab,
	getActivePage,
	type ActivePage,
} from "./tabs";
import {
	EmptyState,
	InlineError,
	Logo,
	SecretField,
	Spinner,
	StrengthHint,
} from "./ui";

type Phase = "loading" | "onboarding" | "locked" | "unlocked";
type Tab = "vault" | "generator" | "settings";
type ToastTone = "ok" | "error" | "info";

interface ToastMessage {
	id: number;
	message: string;
	tone: ToastTone;
}

const EMPTY_PAGE: ActivePage = { tabId: null, url: "", host: "", reachable: false };

function errorMessage(cause: unknown, fallback: string): string {
	return cause instanceof Error && cause.message ? cause.message : fallback;
}

function joinWords(parts: string[]): string {
	if (parts.length <= 1) return parts[0] ?? "";
	if (parts.length === 2) return `${parts[0]} and ${parts[1]}`;
	return `${parts.slice(0, -1).join(", ")}, and ${parts[parts.length - 1]}`;
}

function avatarTone(name: string): number {
	let hash = 0;
	for (const char of name) hash = (hash * 31 + char.codePointAt(0)!) >>> 0;
	return hash % 6;
}

function formatCode(code: string): string {
	return code.replace(/(\d{3})(?=\d)/g, "$1 ");
}

export default function App() {
	const [phase, setPhase] = useState<Phase>("loading");
	const [bootError, setBootError] = useState<string | null>(null);
	const [storeJson, setStoreJson] = useState<string | null>(null);
	const [meta, setMeta] = useState<VaultMeta | null>(null);
	const [session, setSessionState] = useState<Session | null>(null);
	const sessionRef = useRef<Session | null>(null);
	const [syncState, setSyncState] = useState<SyncState | null>(null);
	const [autoLockMinutes, setAutoLockMinutes] = useState(5);
	const [tab, setTab] = useState<Tab>("vault");
	const [revision, setRevision] = useState(0);
	const [search, setSearch] = useState("");
	const [selectedId, setSelectedId] = useState<string | null>(null);
	const [editor, setEditor] = useState<
		{ mode: "create" } | { mode: "edit"; initial: LoginDetail } | null
	>(null);
	const [page, setPage] = useState<ActivePage>(EMPTY_PAGE);
	const [toasts, setToasts] = useState<ToastMessage[]>([]);
	const [confirmingDelete, setConfirmingDelete] = useState(false);
	const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
	const toastCounter = useRef(0);

	const notify: Notify = useCallback((message, tone = "ok") => {
		const id = ++toastCounter.current;
		setToasts((current) => [...current.slice(-2), { id, message, tone }]);
		window.setTimeout(() => {
			setToasts((current) => current.filter((toast) => toast.id !== id));
		}, 2800);
	}, []);

	const dismissToast = useCallback((id: number) => {
		setToasts((current) => current.filter((toast) => toast.id !== id));
	}, []);

	const setSession = useCallback((next: Session | null) => {
		sessionRef.current = next;
		setSessionState(next);
	}, []);

	useEffect(() => {
		return () => {
			sessionRef.current?.free();
			sessionRef.current = null;
		};
	}, []);

	// Boot: initialize WASM, load preferences, and see whether a local vault
	// already exists in extension storage.
	useEffect(() => {
		let cancelled = false;
		(async () => {
			try {
				await initCore();
				const [minutes, storedSync, existing] = await Promise.all([
					loadAutoLockMinutes(),
					loadSyncState(),
					loadVault(),
				]);
				if (cancelled) return;
				setAutoLockMinutes(minutes);
				setSyncState(storedSync);
				if (existing) {
					try {
						const parsed = vaultMeta(existing);
						if (cancelled) return;
						setMeta(parsed);
						setStoreJson(existing);
						setPhase("locked");
					} catch {
						if (cancelled) return;
						setStoreJson(existing);
						setPhase("locked");
						setBootError(
							"The stored vault could not be read. Restore an encrypted backup to continue.",
						);
					}
				} else {
					setPhase("onboarding");
				}
			} catch (cause) {
				if (!cancelled) setBootError(errorMessage(cause, "Could not start Bearwarden."));
			}
		})();
		return () => {
			cancelled = true;
		};
	}, []);

	const lock = useCallback(() => {
		const current = sessionRef.current;
		sessionRef.current = null;
		setSessionState(null);
		current?.free();
		setSelectedId(null);
		setEditor(null);
		setSearch("");
		setTab("vault");
		setConfirmingDelete(false);
		setPage(EMPTY_PAGE);
		setPhase("locked");
	}, []);

	useEffect(() => {
		if (!session) return;
		const timer = window.setTimeout(() => {
			lock();
			notify("Vault locked automatically", "info");
		}, autoLockMinutes * 60 * 1000);
		return () => window.clearTimeout(timer);
	}, [session, autoLockMinutes, lock, notify]);

	const refreshPage = useCallback(async () => {
		const info = await getActivePage();
		setPage(info);
		return info;
	}, []);

	useEffect(() => {
		if (phase !== "unlocked") {
			setPage(EMPTY_PAGE);
			return;
		}
		void refreshPage();
	}, [phase, refreshPage]);

	// Refresh the active-tab report whenever the user comes back to the popup.
	useEffect(() => {
		if (phase !== "unlocked") return;
		const onFocus = () => void refreshPage();
		window.addEventListener("focus", onFocus);
		return () => window.removeEventListener("focus", onFocus);
	}, [phase, refreshPage]);

	useEffect(() => {
		if (tab !== "vault" || !selectedId || editor) return;
		const timer = window.setInterval(
			() => setNow(Math.floor(Date.now() / 1000)),
			1000,
		);
		return () => window.clearInterval(timer);
	}, [tab, selectedId, editor]);

	const items = useMemo<LoginSummary[]>(() => {
		if (!session) return [];
		try {
			return JSON.parse(session.list()) as LoginSummary[];
		} catch {
			return [];
		}
	}, [session, revision]);

	const selected = useMemo<LoginDetail | null>(() => {
		if (!session || !selectedId) return null;
		try {
			return JSON.parse(session.getLogin(selectedId)) as LoginDetail;
		} catch {
			return null;
		}
	}, [session, selectedId, revision]);

	const persistMutation = useCallback(async (active: Session) => {
		const nextJson = active.storeJson();
		await saveVault(nextJson);
		setStoreJson(nextJson);
		setMeta(vaultMeta(nextJson));
		setRevision((current) => current + 1);
	}, []);

	async function handleCreate(password: string) {
		const json = createVault(password);
		let next: Session | null = null;
		try {
			next = unlockVault(json, password);
			await saveVault(json);
		} catch (cause) {
			next?.free();
			throw cause;
		}
		const parsed = vaultMeta(json);
		setStoreJson(json);
		setMeta(parsed);
		setSession(next);
		setRevision((current) => current + 1);
		setTab("vault");
		setPhase("unlocked");
		notify("Vault created on this device", "ok");
	}

	async function handleUnlock(password: string) {
		if (!storeJson) throw new Error("No local vault was found.");
		let next: Session;
		try {
			next = unlockVault(storeJson, password);
		} catch {
			throw new Error("Incorrect master password. Try again.");
		}
		setSession(next);
		setRevision((current) => current + 1);
		setBootError(null);
		setTab("vault");
		setPhase("unlocked");
	}

	async function handleRestoreBackup(json: string, password: string, fileName: string) {
		let next: Session;
		try {
			next = unlockVault(json, password);
		} catch {
			throw new Error("Could not unlock that backup. Check the master password.");
		}
		let parsed: VaultMeta;
		try {
			parsed = vaultMeta(json);
		} catch {
			next.free();
			throw new Error("That file is not a Bearwarden encrypted backup.");
		}
		try {
			await saveVault(json);
		} catch (cause) {
			next.free();
			throw cause;
		}
		const previous = sessionRef.current;
		setSession(next);
		previous?.free();
		setStoreJson(json);
		setMeta(parsed);
		setBootError(null);
		setRevision((current) => current + 1);
		setTab("vault");
		setSelectedId(null);
		setEditor(null);
		setSearch("");
		setConfirmingDelete(false);
		setPhase("unlocked");
		notify(
			`Restored ${fileName} · ${parsed.items} item${parsed.items === 1 ? "" : "s"}`,
			"ok",
		);
	}

	async function handleDeleteVault() {
		const current = sessionRef.current;
		sessionRef.current = null;
		setSessionState(null);
		current?.free();
		if (syncState) await releaseServerPermission(syncState.server);
		setSyncState(null);
		setStoreJson(null);
		setMeta(null);
		setSelectedId(null);
		setEditor(null);
		setSearch("");
		setTab("vault");
		setConfirmingDelete(false);
		setPage(EMPTY_PAGE);
		try {
			await deleteVault();
		} catch (cause) {
			notify(errorMessage(cause, "Could not erase the local vault."), "error");
		}
		setPhase("onboarding");
		notify("Local vault erased", "info");
	}

	async function handleChangePassword(oldPassword: string, newPassword: string) {
		if (!storeJson || !session) throw new Error("Vault is locked");
		const nextJson = changePassword(
			storeJson,
			oldPassword,
			newPassword,
			meta?.mCost ?? 65536,
			meta?.tCost ?? 3,
			meta?.pCost ?? 4,
		);
		const next = unlockVault(nextJson, newPassword);
		await saveVault(nextJson);
		setStoreJson(nextJson);
		const previous = sessionRef.current;
		setSessionState(next);
		previous?.free();
		setRevision((current) => current + 1);
	}

	const handleJoin = useCallback(
		async (
			server: string,
			email: string,
			password: string,
			replaceLocal: boolean,
		): Promise<string> => {
			if (!replaceLocal && sessionRef.current) {
				throw new Error("Joining an account replaces the local vault.");
			}
			const base = normalizeServer(server);
			const normalized = normalizeEmail(email);
			if (!normalized.includes("@") || normalized.length < 5) {
				throw new Error("Enter a valid email address");
			}
			if (!(await ensureServerPermission(base))) {
				throw new Error(
					"Chrome did not grant permission to contact this server. Allow the permission prompt and try again.",
				);
			}
			const token = await serverLogin(base, normalized, password, authHash);
			const remote = await syncVault(base, token);
			if (!remote.profile.key) {
				throw new Error(
					"This server account does not contain a Bearwarden v2 account key. Classic Bitwarden accounts cannot be opened.",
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
			const previous = sessionRef.current;
			setSession(joined);
			previous?.free();
			setStoreJson(finalJson);
			setMeta(vaultMeta(finalJson));
			setSyncState(next);
			setSelectedId(null);
			setEditor(null);
			setSearch("");
			setConfirmingDelete(false);
			setTab("vault");
			setPhase("unlocked");
			setBootError(null);
			setRevision((current) => current + 1);
			const skipped = report.failed.length
				? ` · ${report.failed.length} unreadable item${report.failed.length === 1 ? "" : "s"} skipped`
				: "";
			return `Joined ${normalized} · pulled ${report.added} item${report.added === 1 ? "" : "s"}${skipped}`;
		},
		[setSession],
	);

	async function handleSyncRegister(server: string, email: string, password: string) {
		if (!session) throw new Error("Vault is locked");
		const base = normalizeServer(server);
		const normalized = normalizeEmail(email);
		if (!normalized.includes("@") || normalized.length < 5) {
			throw new Error("Enter a valid email address");
		}
		if (!(await ensureServerPermission(base))) {
			throw new Error(
				"Chrome did not grant permission to contact this server. Allow the permission prompt and try again.",
			);
		}
		const keys = registrationKeys(session.storeJson());
		await prelogin(base, normalized);
		await registerAccount(base, normalized, "Bearwarden user", password, keys, authHash);
		const token = await serverLogin(base, normalized, password, authHash);
		const remote = await syncVault(base, token);
		session.rebindOwner(remote.profile.id);
		await persistMutation(session);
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

	async function handleSyncPush(password: string) {
		if (!session) throw new Error("Vault is locked");
		if (!syncState) throw new Error("Not connected to a server");
		if (!(await ensureServerPermission(syncState.server))) {
			throw new Error("Permission to contact this server was not granted.");
		}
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
		if (!(await ensureServerPermission(syncState.server))) {
			throw new Error("Permission to contact this server was not granted.");
		}
		const token = await serverLogin(syncState.server, syncState.email, password, authHash);
		const remote = await syncVault(syncState.server, token);
		if (session.ownerId() !== remote.profile.id) {
			throw new Error(
				"This local vault is bound to a different server account. Restore the matching encrypted backup first.",
			);
		}
		const report = JSON.parse(session.pullCiphers(JSON.stringify(remote.ciphers))) as PullReport;
		if (report.added > 0) await persistMutation(session);
		const next: SyncState = { ...syncState, items: { ...syncState.items } };
		for (const mapping of report.items) next.items[mapping.id] = mapping.serverId;
		setSyncState(next);
		await saveSyncState(next);
		return report;
	}

	async function handleSyncDisconnect() {
		if (syncState) await releaseServerPermission(syncState.server);
		await deleteSyncState();
		setSyncState(null);
	}

	async function handleAutoLockChange(minutes: number) {
		setAutoLockMinutes(minutes);
		try {
			await saveAutoLockMinutes(minutes);
			notify(`Auto-lock set to ${minutes} minute${minutes === 1 ? "" : "s"}`, "ok");
		} catch (cause) {
			notify(errorMessage(cause, "Could not save the auto-lock setting."), "error");
		}
	}

	function switchTab(next: Tab) {
		setTab(next);
		setEditor(null);
		setSelectedId(null);
		setConfirmingDelete(false);
		setSearch("");
	}

	function handleSelectItem(id: string) {
		setSelectedId(id);
		setEditor(null);
		setConfirmingDelete(false);
		setNow(Math.floor(Date.now() / 1000));
	}

	async function handleCopy(value: string, label: string) {
		if (!value) {
			notify(`No ${label.toLowerCase()} to copy`, "info");
			return;
		}
		const ok = await copyText(value);
		if (ok) {
			scheduleClipboardClear(value);
			notify(`${label} copied · clears in 30s`, "ok");
		} else {
			notify("Clipboard permission denied", "error");
		}
	}

	async function handleCreateItem(fields: LoginFields) {
		if (!session) throw new Error("Vault is locked.");
		const id = session.addLogin(
			fields.name,
			fields.username,
			fields.password,
			fields.url,
			fields.notes,
			fields.totp,
		);
		await persistMutation(session);
		setSelectedId(id);
		setEditor(null);
		setTab("vault");
		notify("Login saved", "ok");
	}

	async function handleUpdateItem(fields: LoginFields) {
		if (!session || editor?.mode !== "edit") throw new Error("Vault is locked.");
		const id = editor.initial.id;
		session.updateLogin(
			id,
			fields.name,
			fields.username,
			fields.password,
			fields.url,
			fields.notes,
			fields.totp,
		);
		await persistMutation(session);
		setSelectedId(id);
		setEditor(null);
		setNow(Math.floor(Date.now() / 1000));
		notify("Changes saved", "ok");
	}

	async function handleDeleteItem(id: string) {
		if (!session) return;
		try {
			session.remove(id);
			await persistMutation(session);
			setSelectedId(null);
			setConfirmingDelete(false);
			notify("Login deleted", "info");
		} catch (cause) {
			notify(errorMessage(cause, "Could not delete this login."), "error");
		}
	}

	async function handleAutofill(itemId: string) {
		if (!session) return;
		let detail: LoginDetail;
		try {
			detail = JSON.parse(session.getLogin(itemId)) as LoginDetail;
		} catch {
			notify("Could not read this login.", "error");
			return;
		}
		const savedHost = hostFromUrl(detail.url);
		if (!savedHost) {
			notify("Add a website to this login before autofilling.", "error");
			return;
		}
		if (page.tabId === null) {
			notify("Open a website tab to autofill.", "error");
			return;
		}
		if (!page.host) {
			notify("Autofill is unavailable on browser and extension pages.", "error");
			return;
		}
		if (!page.reachable) {
			notify("Reload the page, then reopen Bearwarden to autofill.", "error");
			return;
		}
		if (!pageHostMatches(detail.url, page.host)) {
			notify(`This login is saved for ${savedHost}, not ${page.host}.`, "error");
			return;
		}
		if (!detail.username && !detail.password && !detail.totp) {
			notify("This login has nothing to fill.", "info");
			return;
		}
		let totp = "";
		if (detail.totp) {
			try {
				totp = totpState(detail.totp, Math.floor(Date.now() / 1000)).code;
			} catch {
				// Leave the 2FA field alone if the saved secret is malformed.
			}
		}
		try {
			const result = await fillActiveTab(page.tabId, {
				username: detail.username,
				password: detail.password,
				totp,
			});
			const parts: string[] = [];
			if (result.filledUsername) parts.push("username");
			if (result.filledPassword) parts.push("password");
			if (result.filledTotp) parts.push("2FA code");
			if (parts.length === 0) {
				notify("No matching login fields found on this page.", "info");
			} else {
				notify(`Filled ${joinWords(parts)}`, "ok");
			}
		} catch (cause) {
			notify(
				errorMessage(cause, "Could not reach the page. Reload it and try again."),
				"error",
			);
			void refreshPage();
		}
	}

	let body: React.ReactNode;
	if (phase === "loading") {
		body = (
			<div className="splash">
				<span className="splash-icon" aria-hidden="true">
					<Icon name="shield-check" size={28} />
				</span>
				<Logo />
				{bootError ? (
					<InlineError>{bootError}</InlineError>
				) : (
					<p>
						<Spinner label="Starting Bearwarden" /> Unlocking the core…
					</p>
				)}
			</div>
		);
	} else if (phase === "onboarding") {
		body = (
			<Onboarding
				onCreate={handleCreate}
				onRestore={handleRestoreBackup}
				onJoin={(server, email, password) => handleJoin(server, email, password, true)}
				bootError={bootError}
			/>
		);
	} else if (phase === "locked") {
		body = (
			<LockedScreen
				meta={meta}
				onUnlock={handleUnlock}
				onRestore={handleRestoreBackup}
				bootError={bootError}
			/>
		);
	} else {
		const canFill = Boolean(
			selected && page.tabId !== null && page.reachable && pageHostMatches(selected.url, page.host),
		);
		let fillHint = "";
		if (selected) {
			const savedHost = hostFromUrl(selected.url);
			if (!savedHost) fillHint = "Add a website in Edit to enable autofill.";
			else if (page.tabId === null) fillHint = "Open a website tab to autofill this login.";
			else if (!page.host) fillHint = "Autofill is unavailable on browser and extension pages.";
			else if (!page.reachable) fillHint = "Reload the page and reopen Bearwarden to autofill.";
			else if (!pageHostMatches(selected.url, page.host)) {
				fillHint = `Saved for ${savedHost}, not ${page.host}. Open ${savedHost} to autofill.`;
			}
		}

		body = (
			<div className="app-screen">
				<header className="topbar">
					<Logo />
					<div className="topbar-actions">
						<span className="local-pill" title="Offline extension vault encrypted on this device">
							<Icon name="shield-check" size={13} /> Local
						</span>
						<button
							type="button"
							className="icon-btn"
							onClick={lock}
							title="Lock vault and clear keys from memory"
							aria-label="Lock vault"
						>
							<Icon name="lock" size={18} />
						</button>
					</div>
				</header>
				<div className="app-body">
					{tab === "vault" ? (
						editor ? (
							<ItemForm
								key={editor.mode === "edit" ? editor.initial.id : "new"}
								mode={editor.mode}
								initial={editor.mode === "edit" ? editor.initial : undefined}
								defaultUrl={page.host ? `https://${page.host}` : ""}
								onCancel={() => setEditor(null)}
								onSubmit={editor.mode === "edit" ? handleUpdateItem : handleCreateItem}
							/>
						) : selected ? (
							<ItemDetail
								detail={selected}
								canFill={canFill}
								fillHint={fillHint}
								pageHost={page.host}
								now={now}
								confirmingDelete={confirmingDelete}
								onBack={() => {
									setSelectedId(null);
									setConfirmingDelete(false);
								}}
								onAutofill={() => void handleAutofill(selected.id)}
								onEdit={() => setEditor({ mode: "edit", initial: selected })}
								onAskDelete={() => setConfirmingDelete(true)}
								onCancelDelete={() => setConfirmingDelete(false)}
								onDelete={() => void handleDeleteItem(selected.id)}
								onCopy={(value, label) => void handleCopy(value, label)}
							/>
						) : (
							<VaultList
								page={page}
								items={items}
								search={search}
								onSearch={setSearch}
								onSelect={handleSelectItem}
								onAdd={() => {
									setEditor({ mode: "create" });
									setSelectedId(null);
								}}
								onAutofill={(id) => void handleAutofill(id)}
								onRefreshPage={() => void refreshPage()}
							/>
						)
					) : tab === "generator" ? (
						<GeneratorPanel notify={notify} />
					) : (
						<SettingsPanel
							meta={meta}
							storeJson={storeJson}
							autoLockMinutes={autoLockMinutes}
							sync={syncState}
							onAutoLockChange={(minutes) => void handleAutoLockChange(minutes)}
							onLock={lock}
							onRestore={handleRestoreBackup}
							onDeleteVault={handleDeleteVault}
							onChangePassword={handleChangePassword}
							onSyncRegister={handleSyncRegister}
							onSyncJoin={(server, email, password, replace) =>
								handleJoin(server, email, password, replace)
							}
							onSyncPush={handleSyncPush}
							onSyncPull={handleSyncPull}
							onSyncDisconnect={handleSyncDisconnect}
							notify={notify}
						/>
					)}
				</div>
				<nav className="tabbar" aria-label="Main">
					{(
						[
							["vault", "Vault", "shield"],
							["generator", "Generator", "sparkles"],
							["settings", "Settings", "settings"],
						] as Array<[Tab, string, IconName]>
					).map(([id, label, icon]) => (
						<button
							key={id}
							type="button"
							className={cx("tab-btn", tab === id && "active")}
							aria-current={tab === id ? "page" : undefined}
							onClick={() => switchTab(id)}
						>
							<Icon name={icon} size={18} />
							<span>{label}</span>
						</button>
					))}
				</nav>
			</div>
		);
	}

	return (
		<div className="popup">
			{body}
			<Toasts toasts={toasts} onDismiss={dismissToast} />
		</div>
	);
}

function Onboarding({
	onCreate,
	onRestore,
	onJoin,
	bootError,
}: {
	onCreate: (password: string) => Promise<void>;
	onRestore: (json: string, password: string, fileName: string) => Promise<void>;
	onJoin: (server: string, email: string, password: string) => Promise<string>;
	bootError: string | null;
}) {
	const [mode, setMode] = useState<"create" | "restore" | "join">("create");
	const [password, setPassword] = useState("");
	const [confirm, setConfirm] = useState("");
	const [joinServer, setJoinServer] = useState("");
	const [joinEmail, setJoinEmail] = useState("");
	const [joinPassword, setJoinPassword] = useState("");
	const [error, setError] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);

	async function submitJoin(event: FormEvent) {
		event.preventDefault();
		if (busy) return;
		setBusy(true);
		setError(null);
		try {
			await onJoin(joinServer, joinEmail, joinPassword);
			setJoinPassword("");
		} catch (cause) {
			setError(errorMessage(cause, "Could not join that account."));
		} finally {
			setBusy(false);
		}
	}

	async function submit(event: FormEvent) {
		event.preventDefault();
		if (busy) return;
		if (password.length < 12) {
			setError("Use a master password with at least 12 characters.");
			return;
		}
		if (password !== confirm) {
			setError("The master passwords do not match.");
			return;
		}
		setBusy(true);
		setError(null);
		try {
			await onCreate(password);
			setPassword("");
			setConfirm("");
		} catch (cause) {
			setError(errorMessage(cause, "Could not create the vault."));
		} finally {
			setBusy(false);
		}
	}

	return (
		<main className="auth-screen">
			<div className="auth-hero">
				<span className="splash-icon" aria-hidden="true">
					<Icon name="shield-check" size={24} />
				</span>
				<Logo />
				<h1>Passwords, quantum-ready.</h1>
				<p>Encrypted on this device. Offline by default. No account needed.</p>
			</div>
			<div className="card auth-card">
				<div className="segmented" role="tablist" aria-label="Choose how to start">
					<button
						type="button"
						role="tab"
						aria-selected={mode === "create"}
						className={cx("segmented-item", mode === "create" && "active")}
						onClick={() => {
							setMode("create");
							setError(null);
						}}
					>
						Create a vault
					</button>
					<button
						type="button"
						role="tab"
						aria-selected={mode === "restore"}
						className={cx("segmented-item", mode === "restore" && "active")}
						onClick={() => {
							setMode("restore");
							setError(null);
							setPassword("");
							setConfirm("");
						}}
					>
						Open a backup
					</button>
					<button
						type="button"
						role="tab"
						aria-selected={mode === "join"}
						className={cx("segmented-item", mode === "join" && "active")}
						onClick={() => {
							setMode("join");
							setError(null);
						}}
					>
						Join account
					</button>
				</div>
				{mode === "create" ? (
					<form onSubmit={submit} className="form-stack">
						{bootError ? <InlineError>{bootError}</InlineError> : null}
						<SecretField
							id="create-password"
							label="Master password"
							value={password}
							onChange={setPassword}
							placeholder="At least 12 characters"
							autoComplete="new-password"
							autoFocus
							required
							disabled={busy}
						/>
						<SecretField
							id="create-confirm"
							label="Confirm master password"
							value={confirm}
							onChange={setConfirm}
							placeholder="Type it again"
							autoComplete="new-password"
							required
							disabled={busy}
						/>
						<StrengthHint password={password} />
						<InlineError>{error}</InlineError>
						<button
							type="submit"
							className="btn btn-primary btn-block"
							disabled={busy || !password || !confirm}
						>
							{busy ? <Spinner label="Creating vault" /> : <Icon name="shield-check" size={17} />}
							{busy ? "Creating vault…" : "Create vault"}
						</button>
						<p className="hint center-hint">
							<Icon name="lock" size={13} /> Your master password is never stored or sent. There is no
							account recovery.
						</p>
					</form>
				) : mode === "restore" ? (
					<>
						<p className="card-note">
							Open an encrypted backup exported from Bearwarden (web, CLI, or this extension).
						</p>
						<RestoreBackup onRestore={onRestore} submitLabel="Unlock & open vault" />
					</>
				) : (
					<form onSubmit={submitJoin} className="form-stack">
						<p className="card-note">
							Sign in to a Bearwarden server account. Chrome will ask for permission to contact
							only that server. Items are decrypted locally.
						</p>
						<input
							id="join-server"
							type="url"
							value={joinServer}
							onChange={(event) => setJoinServer(event.target.value)}
							placeholder="https://vault.example.com"
							aria-label="Server URL"
							autoComplete="url"
							required
							disabled={busy}
						/>
						<input
							id="join-email"
							type="email"
							value={joinEmail}
							onChange={(event) => setJoinEmail(event.target.value)}
							placeholder="Email"
							aria-label="Account email"
							autoComplete="email"
							required
							disabled={busy}
						/>
						<SecretField
							id="join-password"
							label="Master password"
							value={joinPassword}
							onChange={setJoinPassword}
							placeholder="Your account master password"
							autoComplete="current-password"
							required
							disabled={busy}
						/>
						<InlineError>{error}</InlineError>
						<button
							type="submit"
							className="btn btn-primary btn-block"
							disabled={busy || !joinServer || !joinEmail || !joinPassword}
						>
							{busy ? <Spinner label="Joining account" /> : <Icon name="globe" size={17} />}
							{busy ? "Joining…" : "Join & pull vault"}
						</button>
						<p className="hint center-hint">
							<Icon name="lock" size={13} /> The master password is sent to the server only as a
							PBKDF2 login hash, never as the encryption key.
						</p>
					</form>
				)}
			</div>
			<p className="auth-foot">
				Post-quantum vault · Argon2id, AES-256-GCM, hybrid X25519 + ML-KEM-768
			</p>
		</main>
	);
}

function LockedScreen({
	meta,
	onUnlock,
	onRestore,
	bootError,
}: {
	meta: VaultMeta | null;
	onUnlock: (password: string) => Promise<void>;
	onRestore: (json: string, password: string, fileName: string) => Promise<void>;
	bootError: string | null;
}) {
	const [password, setPassword] = useState("");
	const [error, setError] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);
	const [restoreOpen, setRestoreOpen] = useState(false);

	async function submit(event: FormEvent) {
		event.preventDefault();
		if (busy) return;
		setBusy(true);
		setError(null);
		try {
			await onUnlock(password);
			setPassword("");
		} catch (cause) {
			setError(errorMessage(cause, "Incorrect master password. Try again."));
			setPassword("");
		} finally {
			setBusy(false);
		}
	}

	return (
		<main className="auth-screen auth-screen-locked">
			<div className="locked-hero">
				<span className="locked-mark" aria-hidden="true">
					<Icon name="shield-check" size={26} />
				</span>
				<Logo />
				<h1>{restoreOpen ? "Restore a backup" : "Welcome back"}</h1>
				<p>
					{restoreOpen
						? "Use a backup exported from Bearwarden. This replaces the locked local vault."
						: meta
							? `${meta.items} item${meta.items === 1 ? "" : "s"} · vault format v${meta.format}`
							: "Unlock your local vault"}
				</p>
			</div>
			<div className="card auth-card">
				{restoreOpen ? (
					<>
						<RestoreBackup
							onRestore={onRestore}
							submitLabel="Unlock & replace vault"
							disabled={busy}
						/>
						<button
							type="button"
							className="btn btn-ghost btn-block back-link"
							onClick={() => setRestoreOpen(false)}
						>
							<Icon name="chevron-left" size={16} /> Back to unlock
						</button>
					</>
				) : (
					<form onSubmit={submit} className="form-stack">
						{bootError ? <InlineError>{bootError}</InlineError> : null}
						<SecretField
							id="unlock-password"
							label="Master password"
							value={password}
							onChange={setPassword}
							placeholder="Enter your master password"
							autoComplete="current-password"
							autoFocus
							required
							disabled={busy}
						/>
						<InlineError>{error}</InlineError>
						<button
							type="submit"
							className="btn btn-primary btn-block"
							disabled={busy || !password}
						>
							{busy ? <Spinner label="Unlocking vault" /> : <Icon name="lock" size={17} />}
							{busy ? "Unlocking…" : "Unlock vault"}
						</button>
						<button
							type="button"
							className="btn btn-ghost btn-block"
							onClick={() => {
								setRestoreOpen(true);
								setError(null);
								setPassword("");
							}}
						>
							<Icon name="upload" size={15} /> Restore a backup instead
						</button>
					</form>
				)}
			</div>
			<p className="auth-foot">
				<Icon name="shield-check" size={13} /> Keys are derived locally and cleared when the popup closes.
			</p>
		</main>
	);
}

function VaultList({
	page,
	items,
	search,
	onSearch,
	onSelect,
	onAdd,
	onAutofill,
	onRefreshPage,
}: {
	page: ActivePage;
	items: LoginSummary[];
	search: string;
	onSearch: (value: string) => void;
	onSelect: (id: string) => void;
	onAdd: () => void;
	onAutofill: (id: string) => void;
	onRefreshPage: () => void;
}) {
	const query = search.trim().toLowerCase();
	const filtered = useMemo(() => {
		if (!query) return items;
		return items.filter((item) =>
			[item.name, item.username, item.url].some((value) =>
				value.toLowerCase().includes(query),
			),
		);
	}, [items, query]);
	const matching = useMemo(() => {
		if (query || !page.host || !page.reachable) return [];
		return items.filter((item) => pageHostMatches(item.url, page.host));
	}, [items, page.host, page.reachable, query]);
	const matchIds = useMemo(() => new Set(matching.map((item) => item.id)), [matching]);
	const others = useMemo(
		() => (query ? filtered : items.filter((item) => !matchIds.has(item.id))),
		[filtered, items, matchIds, query],
	);

	const siteTitle =
		page.tabId === null ? "No active tab" : !page.host ? "Autofill unavailable here" : page.host;
	const siteDetail =
		page.tabId === null
			? "Open a website tab to autofill logins."
			: !page.host
				? "Open a regular website to use autofill."
				: !page.reachable
					? "Reload the page, then reopen Bearwarden to autofill."
					: matching.length > 0
						? `${matching.length} saved login${matching.length === 1 ? "" : "s"} for this site`
						: "No saved login matches this site yet";

	function renderRows(rows: LoginSummary[], withFill: boolean) {
		return (
			<ul className="item-list">
				{rows.map((item) => (
					<li key={item.id}>
						<div className="item-row">
							<button type="button" className="item-main" onClick={() => onSelect(item.id)}>
								<span className="avatar" data-tone={avatarTone(item.name)} aria-hidden="true">
									{initials(item.name)}
								</span>
								<span className="item-text">
									<strong>{item.name}</strong>
									<span>
										{item.username || hostFromUrl(item.url) || "No username"}
									</span>
								</span>
							</button>
							{withFill ? (
								<button
									type="button"
									className="btn btn-soft btn-sm fill-quick"
									onClick={() => onAutofill(item.id)}
									title={`Autofill on ${page.host}`}
									aria-label={`Autofill ${item.name} on ${page.host}`}
								>
									<Icon name="key" size={14} /> Fill
								</button>
							) : item.hasTotp ? (
								<span
									className="totp-mark"
									title="Has authenticator code"
									aria-label="Has authenticator code"
								>
									<Icon name="clock" size={15} />
								</span>
							) : null}
						</div>
					</li>
				))}
			</ul>
		);
	}

	return (
		<section className="vault-list" aria-label="Vault">
			<div className="site-banner" data-ready={page.reachable && Boolean(page.host)}>
				<span className="site-icon" aria-hidden="true">
					<Icon name={page.host ? "globe" : "alert"} size={18} />
				</span>
				<div className="site-text">
					<strong>{siteTitle}</strong>
					<span>{siteDetail}</span>
				</div>
				{page.host && !page.reachable ? (
					<button
						type="button"
						className="icon-btn"
						onClick={onRefreshPage}
						title="Check the page again"
						aria-label="Retry page check"
					>
						<Icon name="refresh" size={16} />
					</button>
				) : null}
			</div>

			<div className="vault-toolbar">
				<div className="search-box">
					<Icon name="search" size={16} />
					<input
						type="search"
						value={search}
						onChange={(event) => onSearch(event.target.value)}
						placeholder="Search vault"
						aria-label="Search vault"
						spellCheck={false}
					/>
					{search ? (
						<button
							type="button"
							className="icon-btn icon-btn-sm"
							onClick={() => onSearch("")}
							aria-label="Clear search"
						>
							<Icon name="x" size={14} />
						</button>
					) : null}
				</div>
				<button
					type="button"
					className="btn btn-primary add-btn"
					onClick={onAdd}
					title="Add login"
					aria-label="Add login"
				>
					<Icon name="plus" size={18} />
				</button>
			</div>

			<div className="list-scroll">
				{items.length === 0 ? (
					<EmptyState
						icon="key"
						title="Your vault is empty"
						action={
							<button type="button" className="btn btn-primary" onClick={onAdd}>
								<Icon name="plus" size={16} /> Add your first login
							</button>
						}
					>
						Add a login to start autofilling this browser.
					</EmptyState>
				) : query && filtered.length === 0 ? (
					<EmptyState
						icon="search"
						title="No matching logins"
						action={
							<button type="button" className="btn btn-secondary" onClick={() => onSearch("")}>
								Clear search
							</button>
						}
					>
						Nothing in this vault matches “{search.trim()}”.
					</EmptyState>
				) : (
					<>
						{matching.length > 0 ? (
							<>
								<h3 className="list-heading">
									For {page.host} <span>{matching.length}</span>
								</h3>
								{renderRows(matching, true)}
							</>
						) : null}
						{others.length > 0 ? (
							<>
								<h3 className="list-heading">
									{query
										? `${filtered.length} result${filtered.length === 1 ? "" : "s"}`
										: matching.length > 0
											? "Other items"
											: "All items"}
									<span>{query ? filtered.length : others.length}</span>
								</h3>
								{renderRows(others, false)}
							</>
						) : null}
						{!query && matching.length > 0 && others.length === 0 ? (
							<p className="list-footnote">All logins in this vault are for {page.host}.</p>
						) : null}
					</>
				)}
			</div>
		</section>
	);
}

function ItemDetail({
	detail,
	canFill,
	fillHint,
	pageHost,
	now,
	confirmingDelete,
	onBack,
	onAutofill,
	onEdit,
	onAskDelete,
	onCancelDelete,
	onDelete,
	onCopy,
}: {
	detail: LoginDetail;
	canFill: boolean;
	fillHint: string;
	pageHost: string;
	now: number;
	confirmingDelete: boolean;
	onBack: () => void;
	onAutofill: () => void;
	onEdit: () => void;
	onAskDelete: () => void;
	onCancelDelete: () => void;
	onDelete: () => void;
	onCopy: (value: string, label: string) => void;
}) {
	const [revealPassword, setRevealPassword] = useState(false);
	const href = safeHref(detail.url);
	const savedHost = hostFromUrl(detail.url);

	return (
		<section className="detail" aria-label="Login details">
			<div className="subhead">
				<button type="button" className="icon-btn" onClick={onBack} aria-label="Back to vault">
					<Icon name="chevron-left" size={18} />
				</button>
				<span className="subhead-title">Login</span>
				<div className="subhead-actions">
					<button
						type="button"
						className="icon-btn"
						onClick={onEdit}
						title="Edit login"
						aria-label="Edit login"
					>
						<Icon name="edit" size={17} />
					</button>
					<button
						type="button"
						className="icon-btn icon-btn-danger"
						onClick={onAskDelete}
						title="Delete login"
						aria-label="Delete login"
					>
						<Icon name="trash" size={17} />
					</button>
				</div>
			</div>
			<div className="detail-scroll">
				<div className="detail-head">
					<span className="avatar avatar-lg" data-tone={avatarTone(detail.name)} aria-hidden="true">
						{initials(detail.name)}
					</span>
					<div className="detail-title">
						<h2>{detail.name}</h2>
						<p>{detail.username || "No username saved"}</p>
					</div>
				</div>

				<button
					type="button"
					className="btn btn-primary btn-block autofill-btn"
					onClick={onAutofill}
					disabled={!canFill}
					title={fillHint || `Autofill on ${pageHost}`}
				>
					<Icon name="key" size={17} />
					{canFill ? `Autofill on ${pageHost}` : "Autofill on this page"}
				</button>
				<p className="hint center-hint autofill-hint">
					{canFill ? (
						<>
							<Icon name="shield-check" size={13} /> Fills username, password, and 2FA code if the
							page has one.
						</>
					) : (
						fillHint
					)}
				</p>

				<div className="card detail-card">
					<div className="detail-row">
						<div className="detail-label">Username</div>
						<div className="detail-value-row">
							<span className={cx("detail-value", !detail.username && "muted")}>
								{detail.username || "—"}
							</span>
							<button
								type="button"
								className="icon-btn icon-btn-sm"
								onClick={() => onCopy(detail.username, "Username")}
								disabled={!detail.username}
								title="Copy username"
								aria-label="Copy username"
							>
								<Icon name="copy" size={15} />
							</button>
						</div>
					</div>
					<div className="detail-row">
						<div className="detail-label">Password</div>
						<div className="detail-value-row">
							<span className={cx("detail-value", revealPassword ? "mono" : "masked")}>
								{detail.password
									? revealPassword
										? detail.password
										: "••••••••••••"
									: "—"}
							</span>
							<span className="row-actions">
								<button
									type="button"
									className="icon-btn icon-btn-sm"
									onClick={() => setRevealPassword((current) => !current)}
									disabled={!detail.password}
									title={revealPassword ? "Hide password" : "Show password"}
									aria-label={revealPassword ? "Hide password" : "Show password"}
								>
									<Icon name={revealPassword ? "eye-off" : "eye"} size={15} />
								</button>
								<button
									type="button"
									className="icon-btn icon-btn-sm"
									onClick={() => onCopy(detail.password, "Password")}
									disabled={!detail.password}
									title="Copy password"
									aria-label="Copy password"
								>
									<Icon name="copy" size={15} />
								</button>
							</span>
						</div>
					</div>
					<div className="detail-row">
						<div className="detail-label">Website</div>
						<div className="detail-value-row">
							{href ? (
								<a
									className="detail-value detail-link"
									href={href}
									target="_blank"
									rel="noreferrer noopener"
									title="Open website in a new tab"
								>
									{savedHost || detail.url}
									<Icon name="external" size={13} />
								</a>
							) : (
								<span className="detail-value muted">No website saved</span>
							)}
							<button
								type="button"
								className="icon-btn icon-btn-sm"
								onClick={() => onCopy(detail.url, "Website")}
								disabled={!detail.url}
								title="Copy website URL"
								aria-label="Copy website URL"
							>
								<Icon name="copy" size={15} />
							</button>
						</div>
					</div>
					{detail.totp ? (
						<TotpRow secret={detail.totp} now={now} onCopy={onCopy} />
					) : null}
					{detail.notes ? (
						<div className="detail-row">
							<div className="detail-label">Notes</div>
							<div className="detail-value-row">
								<span className="detail-value notes-value">{detail.notes}</span>
								<button
									type="button"
									className="icon-btn icon-btn-sm"
									onClick={() => onCopy(detail.notes, "Notes")}
									title="Copy notes"
									aria-label="Copy notes"
								>
									<Icon name="copy" size={15} />
								</button>
							</div>
						</div>
					) : null}
				</div>

				{confirmingDelete ? (
					<div className="confirm-bar" role="alertdialog" aria-label="Confirm delete">
						<p>
							Delete “{detail.name}” from this vault? This cannot be undone.
						</p>
						<div className="confirm-actions">
							<button type="button" className="btn btn-secondary btn-sm" onClick={onCancelDelete}>
								Cancel
							</button>
							<button type="button" className="btn btn-danger btn-sm" onClick={onDelete}>
								<Icon name="trash" size={14} /> Delete login
							</button>
						</div>
					</div>
				) : null}
			</div>
		</section>
	);
}

function TotpRow({
	secret,
	now,
	onCopy,
}: {
	secret: string;
	now: number;
	onCopy: (value: string, label: string) => void;
}) {
	let state: TotpState | null = null;
	try {
		state = totpState(secret, now);
	} catch {
		state = null;
	}
	if (!state) {
		return (
			<div className="detail-row">
				<div className="detail-label">Authenticator code</div>
				<div className="detail-value-row">
					<span className="detail-value muted">Invalid authenticator key. Edit to fix it.</span>
				</div>
			</div>
		);
	}
	const remaining = Math.max(0, Math.min(state.period, state.remaining));
	const percent = Math.round((remaining / state.period) * 100);
	return (
		<div className="detail-row">
			<div className="detail-label">Authenticator code</div>
			<div className="detail-value-row">
				<div className="totp-block">
					<span className="detail-value mono totp-code">{formatCode(state.code)}</span>
					<div
						className="totp-progress"
						role="progressbar"
						aria-label="Time remaining for authenticator code"
						aria-valuemin={0}
						aria-valuemax={state.period}
						aria-valuenow={remaining}
					>
						<span style={{ width: `${percent}%` }} />
					</div>
				</div>
				<span className="totp-seconds" aria-hidden="true">
					{remaining}s
				</span>
				<button
					type="button"
					className="icon-btn icon-btn-sm"
					onClick={() => onCopy(state.code, "Authenticator code")}
					title="Copy authenticator code"
					aria-label="Copy authenticator code"
				>
					<Icon name="copy" size={15} />
				</button>
			</div>
		</div>
	);
}

function SettingsPanel({
	meta,
	storeJson,
	autoLockMinutes,
	sync,
	onAutoLockChange,
	onLock,
	onRestore,
	onDeleteVault,
	onChangePassword,
	onSyncRegister,
	onSyncJoin,
	onSyncPush,
	onSyncPull,
	onSyncDisconnect,
	notify,
}: {
	meta: VaultMeta | null;
	storeJson: string | null;
	autoLockMinutes: number;
	sync: SyncState | null;
	onAutoLockChange: (minutes: number) => void;
	onLock: () => void;
	onRestore: (json: string, password: string, fileName: string) => Promise<void>;
	onDeleteVault: () => Promise<void>;
	onChangePassword: (oldPassword: string, newPassword: string) => Promise<void>;
	onSyncRegister: (server: string, email: string, password: string) => Promise<string>;
	onSyncJoin: (
		server: string,
		email: string,
		password: string,
		replaceLocal: boolean,
	) => Promise<string>;
	onSyncPush: (password: string) => Promise<{ created: number; updated: number }>;
	onSyncPull: (password: string) => Promise<PullReport>;
	onSyncDisconnect: () => Promise<void>;
	notify: Notify;
}) {
	const [restoreOpen, setRestoreOpen] = useState(false);
	const [deleteOpen, setDeleteOpen] = useState(false);
	const [deleteConfirm, setDeleteConfirm] = useState("");
	const [deleting, setDeleting] = useState(false);
	const [changePasswordOpen, setChangePasswordOpen] = useState(false);
	const [changeOldPassword, setChangeOldPassword] = useState("");
	const [changeNewPassword, setChangeNewPassword] = useState("");
	const [changeConfirmPassword, setChangeConfirmPassword] = useState("");
	const [changingPassword, setChangingPassword] = useState(false);
	const [changeError, setChangeError] = useState<string | null>(null);

	function exportBackup() {
		if (!storeJson) {
			notify("No local vault to export.", "error");
			return;
		}
		downloadFile(
			`bearwarden-extension-backup-${todayStamp()}.json`,
			storeJson,
			"application/json",
		);
		notify("Encrypted backup downloaded", "ok");
	}

	async function confirmDelete() {
		if (deleteConfirm !== "DELETE") return;
		setDeleting(true);
		try {
			await onDeleteVault();
		} finally {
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
			await onChangePassword(changeOldPassword, changeNewPassword);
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
		<div className="panel-scroll settings-panel">
			<div className="panel-heading">
				<h2>Security</h2>
				<p>This extension keeps an encrypted local vault. Nothing syncs unless you connect a server below.</p>
			</div>
			<div className="card settings-card">
				<div className="settings-row">
					<div>
						<label htmlFor="autolock-select">Auto-lock</label>
						<p>Locks and frees keys from memory after this time. Closing the popup always locks.</p>
					</div>
					<select
						id="autolock-select"
						value={autoLockMinutes}
						onChange={(event) => onAutoLockChange(Number(event.target.value))}
					>
						{AUTO_LOCK_OPTIONS.map((minutes) => (
							<option key={minutes} value={minutes}>
								{minutes} minute{minutes === 1 ? "" : "s"}
							</option>
						))}
					</select>
				</div>
				<div className="settings-row">
					<div>
						<strong>Lock now</strong>
						<p>Clear decrypted items and keys from memory immediately.</p>
					</div>
					<button type="button" className="btn btn-secondary btn-sm" onClick={onLock}>
						<Icon name="lock" size={15} /> Lock
					</button>
				</div>
				<div className="settings-row">
					<div>
						<strong>Change master password</strong>
						<p>Re-wraps the account key with a new master password. Items are not re-encrypted.</p>
					</div>
					<button
						type="button"
						className="btn btn-secondary btn-sm"
						onClick={() => {
							setChangeOldPassword("");
							setChangeNewPassword("");
							setChangeConfirmPassword("");
							setChangeError(null);
							setChangePasswordOpen(true);
						}}
					>
						<Icon name="key" size={15} /> Change…
					</button>
				</div>
			</div>

			<div className="panel-heading">
				<h2>Server sync</h2>
				<p>Optional. Connect to Bearwarden Cloud or any self-hosted Vaultwarden server you trust. Only encrypted blobs are uploaded.</p>
			</div>
			<SyncCard
				sync={sync}
				onRegister={onSyncRegister}
				onJoin={onSyncJoin}
				onPush={onSyncPush}
				onPull={onSyncPull}
				onDisconnect={onSyncDisconnect}
				notify={notify}
			/>

			<div className="panel-heading">
				<h2>Backup</h2>
				<p>Backups contain encrypted ciphertext only. You need the same master password to open them.</p>
			</div>
			<div className="card settings-card">
				<div className="settings-row">
					<div>
						<strong>Encrypted backup</strong>
						<p>Download the vault document, for example to move it to another browser.</p>
					</div>
					<button type="button" className="btn btn-secondary btn-sm" onClick={exportBackup}>
						<Icon name="download" size={15} /> Export
					</button>
				</div>
				<div className="settings-row">
					<div>
						<strong>Restore from backup</strong>
						<p>Replace this extension's vault with an encrypted backup you can unlock.</p>
					</div>
					<button
						type="button"
						className="btn btn-secondary btn-sm"
						onClick={() => setRestoreOpen((current) => !current)}
						aria-expanded={restoreOpen}
					>
						<Icon name="upload" size={15} /> {restoreOpen ? "Close" : "Restore"}
					</button>
				</div>
				{restoreOpen ? (
					<div className="inline-restore">
						<RestoreBackup
							onRestore={onRestore}
							submitLabel="Unlock & replace vault"
						/>
					</div>
				) : null}
			</div>

			<div className="panel-heading">
				<h2>Danger zone</h2>
				<p>Erasing removes the local vault from this extension. Exported backups are not affected.</p>
			</div>
			<div className="card settings-card danger-card">
				{deleteOpen ? (
					<div className="delete-confirm">
						<label htmlFor="delete-confirm-input">
							Type <strong>DELETE</strong> to erase the local vault
						</label>
						<input
							id="delete-confirm-input"
							type="text"
							value={deleteConfirm}
							onChange={(event) => setDeleteConfirm(event.target.value)}
							autoComplete="off"
							spellCheck={false}
							autoFocus
						/>
						<div className="confirm-actions">
							<button
								type="button"
								className="btn btn-secondary btn-sm"
								onClick={() => {
									setDeleteOpen(false);
									setDeleteConfirm("");
								}}
								disabled={deleting}
							>
								Cancel
							</button>
							<button
								type="button"
								className="btn btn-danger btn-sm"
								onClick={() => void confirmDelete()}
								disabled={deleteConfirm !== "DELETE" || deleting}
							>
								{deleting ? <Spinner label="Erasing vault" /> : <Icon name="trash" size={14} />}
								{deleting ? "Erasing…" : "Erase vault"}
							</button>
						</div>
					</div>
				) : (
					<div className="settings-row">
						<div>
							<strong>Erase local vault</strong>
							<p>Deletes the encrypted vault from this extension and returns to setup.</p>
						</div>
						<button
							type="button"
							className="btn btn-danger-outline btn-sm"
							onClick={() => setDeleteOpen(true)}
						>
							<Icon name="trash" size={15} /> Erase…
						</button>
					</div>
				)}
			</div>

			{changePasswordOpen ? (
				<div className="card settings-card">
					<div className="panel-heading">
						<h2>Change master password</h2>
						<p>This re-wraps your account key with a new master password. Items are not re-encrypted.</p>
					</div>
					<div className="form-stack">
						{changeError ? (
							<p className="form-error" role="alert">
								{changeError}
							</p>
						) : null}
						<input
							id="change-old-password"
							type="password"
							value={changeOldPassword}
							onChange={(event) => setChangeOldPassword(event.target.value)}
							placeholder="Current master password"
							autoComplete="current-password"
							disabled={changingPassword}
							autoFocus
						/>
						<input
							id="change-new-password"
							type="password"
							value={changeNewPassword}
							onChange={(event) => setChangeNewPassword(event.target.value)}
							placeholder="New master password (12+ characters)"
							autoComplete="new-password"
							disabled={changingPassword}
						/>
						<input
							id="change-confirm-password"
							type="password"
							value={changeConfirmPassword}
							onChange={(event) => setChangeConfirmPassword(event.target.value)}
							placeholder="Confirm new master password"
							autoComplete="new-password"
							disabled={changingPassword}
						/>
						<div className="confirm-actions">
							<button
								type="button"
								className="btn btn-secondary btn-sm"
								onClick={() => setChangePasswordOpen(false)}
								disabled={changingPassword}
							>
								Cancel
							</button>
							<button
								type="button"
								className="btn btn-primary btn-sm"
								onClick={() => void runChangePassword()}
								disabled={
									changingPassword ||
									!changeOldPassword ||
									!changeNewPassword ||
									!changeConfirmPassword
								}
							>
								{changingPassword ? <Spinner label="Changing" /> : <Icon name="key" size={14} />}
								{changingPassword ? "Changing…" : "Change password"}
							</button>
						</div>
					</div>
				</div>
			) : null}

			<div className="panel-heading">
				<h2>About</h2>
			</div>
			<div className="card settings-card about-card">
				<div className="about-row">
					<span>Extension version</span>
					<strong>{extensionVersion()}</strong>
				</div>
				<div className="about-row">
					<span>Vault format</span>
					<strong>v{meta?.format ?? 2}</strong>
				</div>
				<div className="about-row">
					<span>Items</span>
					<strong>{meta?.items ?? 0}</strong>
				</div>
				<div className="about-row">
					<span>Key derivation</span>
					<strong>
						{meta ? `${meta.kdf} · m=${meta.mCost} KiB · t=${meta.tCost} · p=${meta.pCost}` : "Argon2id"}
					</strong>
				</div>
				<p className="hint">
					<Icon name="shield-check" size={14} /> MV3 extension on the shared Bearwarden Rust core
					(WASM). Offline by default; optional server sync requests permission for one server
					origin at a time.
				</p>
			</div>
		</div>
	);
}

function Toasts({
	toasts,
	onDismiss,
}: {
	toasts: ToastMessage[];
	onDismiss: (id: number) => void;
}) {
	return (
		<div className="toasts" aria-live="polite" aria-atomic="false">
			{toasts.map((toast) => (
				<div key={toast.id} className={cx("toast", `toast-${toast.tone}`)}>
					<Icon
						name={toast.tone === "error" ? "alert" : toast.tone === "ok" ? "check" : "shield"}
						size={15}
					/>
					<span>{toast.message}</span>
					<button
						type="button"
						className="toast-close"
						onClick={() => onDismiss(toast.id)}
						aria-label="Dismiss notification"
					>
						<Icon name="x" size={13} />
					</button>
				</div>
			))}
		</div>
	);
}
