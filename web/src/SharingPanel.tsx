// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useMemo, useState, type ChangeEvent } from "react";
import { Spinner, type ToastTone } from "./components";
import { Icon } from "./icons";
import { copyText, downloadFile } from "./lib";
import type { LoginSummary, Session } from "./wasm";

interface IdentityPublic {
	v: number;
	x25519: string;
	ml_kem: string;
	ed25519: string;
	ml_dsa: string;
}

interface OrgKeyInfo {
	id: string;
	memberCount: number;
	members: IdentityPublic[];
}

interface SharedItemInfo {
	id: string;
	orgKeyId: string;
	itemId: string;
}

interface DecryptedShare {
	id: string;
	name: string;
	username: string;
	password: string;
	url: string;
	notes: string;
	totp: string;
}

function short(value: string, length = 10): string {
	if (value.length <= length) return value;
	return `${value.slice(0, length)}…`;
}

function fingerprint(identity: IdentityPublic): string {
	return `X25519 ${identity.x25519.slice(0, 12)}… · Ed25519 ${identity.ed25519.slice(0, 12)}…`;
}

/**
 * Extract top-level JSON objects from free-form pasted text. Identity bundles
 * are pretty-printed and several may be pasted together, so a full-document
 * JSON.parse is not enough.
 */
function extractJsonValues(text: string): unknown[] {
	const trimmed = text.trim();
	if (!trimmed) return [];
	try {
		const whole = JSON.parse(trimmed) as unknown;
		return Array.isArray(whole) ? whole : [whole];
	} catch {
		// Fall through to scanning concatenated objects.
	}
	const values: unknown[] = [];
	let depth = 0;
	let start = -1;
	let inString = false;
	let escaped = false;
	for (let i = 0; i < trimmed.length; i += 1) {
		const char = trimmed[i];
		if (inString) {
			if (escaped) escaped = false;
			else if (char === "\\") escaped = true;
			else if (char === '"') inString = false;
			continue;
		}
		if (char === '"') {
			inString = true;
		} else if (char === "{") {
			if (depth === 0) start = i;
			depth += 1;
		} else if (char === "}") {
			depth -= 1;
			if (depth === 0 && start >= 0) {
				try {
					values.push(JSON.parse(trimmed.slice(start, i + 1)));
				} catch {
					// Ignore malformed fragments; the caller reports the count.
				}
				start = -1;
			}
		}
	}
	return values;
}

/** Parse one or more public identities (bare keys or signed bundles). */
function parseIdentities(text: string): IdentityPublic[] {
	const out: IdentityPublic[] = [];
	for (const value of extractJsonValues(text)) {
		if (!value || typeof value !== "object") continue;
		const record = value as Record<string, unknown>;
		const candidate = (record.public && typeof record.public === "object"
			? record.public
			: record) as Partial<IdentityPublic>;
		if (
			typeof candidate.x25519 === "string" &&
			typeof candidate.ml_kem === "string" &&
			typeof candidate.ed25519 === "string" &&
			typeof candidate.ml_dsa === "string"
		) {
			out.push({
				v: typeof candidate.v === "number" ? candidate.v : 2,
				x25519: candidate.x25519,
				ml_kem: candidate.ml_kem,
				ed25519: candidate.ed25519,
				ml_dsa: candidate.ml_dsa,
			});
		}
	}
	return out;
}

export function SharingPanel({
	session,
	persist,
	notify,
}: {
	session: Session;
	persist: (active: Session) => Promise<void>;
	notify: (message: string, tone?: ToastTone) => void;
}) {
	const [refresh, setRefresh] = useState(0);
	const [busy, setBusy] = useState<string | null>(null);
	const [error, setError] = useState<string | null>(null);
	const [memberInput, setMemberInput] = useState("");
	const [addMemberOrg, setAddMemberOrg] = useState("");
	const [addMemberInput, setAddMemberInput] = useState("");
	const [shareItemId, setShareItemId] = useState("");
	const [shareOrgId, setShareOrgId] = useState("");
	const [importText, setImportText] = useState("");
	const [decrypted, setDecrypted] = useState<DecryptedShare | null>(null);

	const identity = useMemo(() => {
		try {
			return session.identityPublic();
		} catch {
			return "";
		}
	}, [session, refresh]);

	const orgs = useMemo<OrgKeyInfo[]>(() => {
		try {
			return JSON.parse(session.listOrgKeys()) as OrgKeyInfo[];
		} catch {
			return [];
		}
	}, [session, refresh]);

	const shares = useMemo<SharedItemInfo[]>(() => {
		try {
			return JSON.parse(session.listSharedItems()) as SharedItemInfo[];
		} catch {
			return [];
		}
	}, [session, refresh]);

	const logins = useMemo<LoginSummary[]>(() => {
		try {
			return JSON.parse(session.list()) as LoginSummary[];
		} catch {
			return [];
		}
	}, [session, refresh]);

	async function run(key: string, action: () => Promise<void>) {
		setBusy(key);
		setError(null);
		try {
			await action();
			setRefresh((value) => value + 1);
		} catch (cause) {
			const message = cause instanceof Error ? cause.message : String(cause);
			setError(message);
			notify(message, "error");
		} finally {
			setBusy(null);
		}
	}

	function handleCreateOrg() {
		return run("create", async () => {
			const members = parseIdentities(memberInput);
			if (memberInput.trim() && members.length === 0) {
				throw new Error("No valid member identity found. Paste the public identity JSON from the member.");
			}
			const orgId = session.createOrgKey(JSON.stringify(members));
			await persist(session);
			setMemberInput("");
			notify(
				members.length === 0
					? "Org key created — add members before sharing a bundle."
					: `Org key created with ${members.length} member${members.length === 1 ? "" : "s"}.`,
				"ok",
			);
			if (!shareOrgId) setShareOrgId(orgId);
			if (!addMemberOrg) setAddMemberOrg(orgId);
		});
	}

	function handleAddMember() {
		return run("add-member", async () => {
			if (!addMemberOrg) throw new Error("Choose an org key first.");
			const members = parseIdentities(addMemberInput);
			if (members.length === 0) {
				throw new Error("Paste a valid member public identity JSON.");
			}
			for (const member of members) {
				session.addOrgMember(addMemberOrg, JSON.stringify(member));
			}
			await persist(session);
			setAddMemberInput("");
			notify(`Added ${members.length} member${members.length === 1 ? "" : "s"}. Export a new bundle so they receive the latest key envelope.`, "ok");
		});
	}

	function handleRemoveMember(orgId: string, member: IdentityPublic) {
		return run(`remove-${orgId}-${member.x25519}`, async () => {
			session.removeOrgMember(orgId, JSON.stringify(member));
			await persist(session);
			notify("Member removed from the org key envelope.", "info");
		});
	}

	function handleExportOrg(orgId: string) {
		return run(`export-org-${orgId}`, async () => {
			const bundle = session.exportOrgBundle(orgId);
			downloadFile(`bearwarden-org-${short(orgId, 8)}.share.json`, bundle, "application/json");
			notify("Encrypted bundle downloaded — only listed members can decrypt it.", "ok");
		});
	}

	function handleShareItem() {
		return run("share", async () => {
			if (!shareItemId || !shareOrgId) throw new Error("Choose a login and an org key.");
			session.shareItem(shareItemId, shareOrgId);
			await persist(session);
			notify("Login shared under the org key. Export the bundle to deliver it.", "ok");
		});
	}

	function handleDecrypt(sharedId: string) {
		return run(`decrypt-${sharedId}`, async () => {
			const parsed = JSON.parse(session.decryptSharedItem(sharedId)) as Partial<DecryptedShare>;
			setDecrypted({
				id: sharedId,
				name: parsed.name ?? "",
				username: parsed.username ?? "",
				password: parsed.password ?? "",
				url: parsed.url ?? "",
				notes: parsed.notes ?? "",
				totp: parsed.totp ?? "",
			});
		});
	}

	function handleExportShare(sharedId: string) {
		return run(`export-share-${sharedId}`, async () => {
			const bundle = session.exportShareBundle(sharedId);
			downloadFile(`bearwarden-share-${sharedId.slice(0, 8)}.share.json`, bundle, "application/json");
			notify("Encrypted share bundle downloaded.", "ok");
		});
	}

	function handleUnshare(sharedId: string) {
		return run(`unshare-${sharedId}`, async () => {
			session.unshareItem(sharedId);
			await persist(session);
			if (decrypted?.id === sharedId) setDecrypted(null);
			notify("Stopped sharing this item in this vault.", "info");
		});
	}

	function handleImport() {
		return run("import", async () => {
			if (!importText.trim()) throw new Error("Choose a bundle file or paste the bundle JSON.");
			const count = session.importShareBundle(importText.trim());
			await persist(session);
			setImportText("");
			notify(`Imported ${count} shared item${count === 1 ? "" : "s"}.`, "ok");
		});
	}

	async function readBundleFile(event: ChangeEvent<HTMLInputElement>) {
		const file = event.target.files?.[0];
		if (!file) return;
		try {
			setImportText(await file.text());
		} catch {
			setError("Could not read that file.");
		}
	}

	async function copy(text: string, label: string) {
		const ok = await copyText(text);
		notify(ok ? `${label} copied.` : "Copy failed.", ok ? "ok" : "error");
	}

	return (
		<div className="sharing-panel">
			<p className="settings-lead">
				Share logins end-to-end using post-quantum org keys. The server never sees an org key or
				an item key; bundles are encrypted and can travel over any channel. Members decrypt with
				their own account identity.
			</p>

			<div className="sharing-block">
				<h4>Your public identity</h4>
				<p className="hint">
					Send this to someone who wants to share with you. It contains only public keys.
				</p>
				<textarea
					className="sharing-identity"
					value={identity}
					readOnly
					rows={4}
					aria-label="Your public identity JSON"
				/>
				<button type="button" className="btn btn-secondary btn-small" onClick={() => void copy(identity, "Public identity")}>
					<Icon name="copy" size={14} /> Copy public identity
				</button>
			</div>

			<div className="sharing-block">
				<h4>Create org key</h4>
				<p className="hint">
					Paste one or more member public identities (or leave empty and add members later).
				</p>
				<textarea
					value={memberInput}
					onChange={(event) => setMemberInput(event.target.value)}
					placeholder="Paste member public identity JSON"
					rows={3}
					aria-label="Member public identities"
				/>
				<button
					type="button"
					className="btn btn-primary btn-small"
					onClick={() => void handleCreateOrg()}
					disabled={busy !== null}
				>
					{busy === "create" ? <Spinner label="Creating org key" /> : <Icon name="plus" size={14} />}
					Create org key
				</button>
			</div>

			{orgs.length > 0 ? (
				<div className="sharing-block">
					<h4>Org keys ({orgs.length})</h4>
					<ul className="sharing-list">
						{orgs.map((org) => (
							<li key={org.id} className="sharing-item">
								<div className="sharing-meta">
									<code className="sharing-code">{org.id}</code>
									<span className="hint">
										{org.memberCount} member{org.memberCount === 1 ? "" : "s"}
									</span>
								</div>
								{org.members.length > 0 ? (
									<ul className="sharing-members">
										{org.members.map((member) => (
											<li key={member.x25519}>
												<span className="hint">{fingerprint(member)}</span>
												<button
													type="button"
													className="btn btn-quiet btn-small"
													onClick={() => void handleRemoveMember(org.id, member)}
													disabled={busy !== null}
												>
													Remove
												</button>
											</li>
										))}
									</ul>
								) : (
									<p className="hint">No members yet. The creator can still decrypt with the account key.</p>
								)}
								<button
									type="button"
									className="btn btn-secondary btn-small"
									onClick={() => void handleExportOrg(org.id)}
									disabled={busy !== null}
								>
									<Icon name="download" size={14} /> Export org bundle
								</button>
							</li>
						))}
					</ul>
				</div>
			) : null}

			{orgs.length > 0 ? (
				<div className="sharing-block">
					<h4>Add member</h4>
					<div className="sharing-inline">
						<select
							value={addMemberOrg}
							onChange={(event) => setAddMemberOrg(event.target.value)}
							aria-label="Org key to add a member to"
						>
							<option value="">Choose org key…</option>
							{orgs.map((org) => (
								<option key={org.id} value={org.id}>
									{short(org.id, 12)} ({org.memberCount})
								</option>
							))}
						</select>
					</div>
					<textarea
						value={addMemberInput}
						onChange={(event) => setAddMemberInput(event.target.value)}
						placeholder="Paste the member's public identity JSON"
						rows={2}
						aria-label="Member public identity to add"
					/>
					<button
						type="button"
						className="btn btn-secondary btn-small"
						onClick={() => void handleAddMember()}
						disabled={busy !== null || !addMemberOrg || !addMemberInput.trim()}
					>
						<Icon name="plus" size={14} /> Add member
					</button>
				</div>
			) : null}

			{logins.length > 0 && orgs.length > 0 ? (
				<div className="sharing-block">
					<h4>Share a login</h4>
					<div className="sharing-inline">
						<select
							value={shareItemId}
							onChange={(event) => setShareItemId(event.target.value)}
							aria-label="Login to share"
						>
							<option value="">Choose login…</option>
							{logins.map((login) => (
								<option key={login.id} value={login.id}>
									{login.name}
								</option>
							))}
						</select>
						<select
							value={shareOrgId}
							onChange={(event) => setShareOrgId(event.target.value)}
							aria-label="Org key to share under"
						>
							<option value="">Choose org key…</option>
							{orgs.map((org) => (
								<option key={org.id} value={org.id}>
									{short(org.id, 12)}
								</option>
							))}
						</select>
						<button
							type="button"
							className="btn btn-primary btn-small"
							onClick={() => void handleShareItem()}
							disabled={busy !== null || !shareItemId || !shareOrgId}
						>
							<Icon name="lock" size={14} /> Share
						</button>
					</div>
				</div>
			) : null}

			<div className="sharing-block">
				<h4>Shared with you / shared items ({shares.length})</h4>
				{shares.length === 0 ? (
					<p className="hint">No shared items yet. Import a bundle or share one above.</p>
				) : (
					<ul className="sharing-list">
						{shares.map((share) => {
							const login = logins.find((item) => item.id === share.itemId);
							return (
								<li key={share.id} className="sharing-item">
									<div className="sharing-meta">
										<strong>{login?.name ?? `Shared item ${short(share.itemId, 8)}`}</strong>
										<span className="hint">
											org {short(share.orgKeyId, 10)} · share {short(share.id, 8)}
										</span>
									</div>
									<div className="sharing-actions">
										<button
											type="button"
											className="btn btn-secondary btn-small"
											onClick={() => void handleDecrypt(share.id)}
											disabled={busy !== null}
										>
											<Icon name="eye" size={14} /> Decrypt
										</button>
										<button
											type="button"
											className="btn btn-secondary btn-small"
											onClick={() => void handleExportShare(share.id)}
											disabled={busy !== null}
										>
											<Icon name="download" size={14} /> Export bundle
										</button>
										<button
											type="button"
											className="btn btn-quiet btn-small"
											onClick={() => void handleUnshare(share.id)}
											disabled={busy !== null}
										>
											Stop sharing
										</button>
									</div>
								</li>
							);
						})}
					</ul>
				)}
				{decrypted ? (
					<div className="sharing-decrypted" role="region" aria-label="Decrypted shared login">
						<div className="sharing-meta">
							<strong>{decrypted.name || "Shared login"}</strong>
							<button
								type="button"
								className="btn btn-quiet btn-small"
								onClick={() => setDecrypted(null)}
							>
								<Icon name="x" size={14} /> Hide
							</button>
						</div>
						<dl>
							<dt>Username</dt>
							<dd>
								{decrypted.username || "—"}{" "}
								{decrypted.username ? (
									<button type="button" className="btn btn-quiet btn-small" onClick={() => void copy(decrypted.username, "Username")}>
										<Icon name="copy" size={13} />
									</button>
								) : null}
							</dd>
							<dt>Password</dt>
							<dd>
								<code>{decrypted.password || "—"}</code>{" "}
								{decrypted.password ? (
									<button type="button" className="btn btn-quiet btn-small" onClick={() => void copy(decrypted.password, "Password")}>
										<Icon name="copy" size={13} />
									</button>
								) : null}
							</dd>
							{decrypted.url ? (
								<>
									<dt>Website</dt>
									<dd>{decrypted.url}</dd>
								</>
							) : null}
							{decrypted.notes ? (
								<>
									<dt>Notes</dt>
									<dd>{decrypted.notes}</dd>
								</>
							) : null}
						</dl>
					</div>
				) : null}
			</div>

			<div className="sharing-block">
				<h4>Import share bundle</h4>
				<p className="hint">
					Load a <code>bearwarden-share</code> bundle you received. Only members listed in the
					org key can decrypt it with their account identity.
				</p>
				<input
					type="file"
					accept=".json,application/json"
					onChange={(event) => void readBundleFile(event)}
					aria-label="Share bundle file"
				/>
				<textarea
					value={importText}
					onChange={(event) => setImportText(event.target.value)}
					placeholder="Or paste bundle JSON here"
					rows={3}
					aria-label="Share bundle JSON"
				/>
				<button
					type="button"
					className="btn btn-primary btn-small"
					onClick={() => void handleImport()}
					disabled={busy !== null || !importText.trim()}
				>
					{busy === "import" ? <Spinner label="Importing bundle" /> : <Icon name="upload" size={14} />}
					Import bundle
				</button>
			</div>

			{error ? (
				<p className="form-error" role="alert">
					{error}
				</p>
			) : null}
		</div>
	);
}
