// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useState } from "react";
import { CopyButton, Field, Logo, TotpField, type ToastTone } from "./components";
import { Icon } from "./icons";
import { cx, hostOf, initials, safeHref } from "./lib";
import type { Health, LoginDetail, LoginSummary, VaultMeta } from "./wasm";

export function VaultScreen({
	items,
	detail,
	detailError,
	meta,
	health,
	selectedId,
	onSelect,
	onAdd,
	onEdit,
	onDelete,
	onLock,
	onSettings,
	onGenerator,
	onHealth,
	notify,
}: {
	items: LoginSummary[];
	detail: LoginDetail | null;
	detailError: boolean;
	meta: VaultMeta | null;
	health: Health;
	selectedId: string | null;
	onSelect: (id: string | null) => void;
	onAdd: () => void;
	onEdit: (item: LoginDetail) => void;
	onDelete: (id: string) => Promise<void>;
	onLock: () => void;
	onSettings: () => void;
	onGenerator: () => void;
	onHealth: () => void;
	notify: (message: string, tone?: ToastTone) => void;
}) {
	const [query, setQuery] = useState("");
	const [confirmDelete, setConfirmDelete] = useState(false);
	const [deleting, setDeleting] = useState(false);

	const needle = query.trim().toLowerCase();
	const visible = needle
		? items.filter((item) =>
				[item.name, item.username, item.url].some((value) => value.toLowerCase().includes(needle)),
			)
		: items;

	const openMobileDetail = Boolean(selectedId);

	async function removeSelected() {
		if (!selectedId) return;
		setDeleting(true);
		try {
			await onDelete(selectedId);
			setConfirmDelete(false);
		} catch (cause) {
			notify(cause instanceof Error ? cause.message : "Could not delete the item", "error");
		} finally {
			setDeleting(false);
		}
	}

	return (
		<div className={cx("vault-shell", openMobileDetail && "detail-visible")}>
			<header className="topbar">
				<Logo compact />
				<div className="topbar-search">
					<Icon name="search" size={17} />
					<input
						id="vault-search"
						type="search"
						value={query}
						onChange={(event) => setQuery(event.target.value)}
						placeholder="Search vault"
						aria-label="Search vault"
						autoComplete="off"
						spellCheck={false}
					/>
					<kbd aria-hidden="true">/</kbd>
				</div>
				<div className="topbar-actions">
					<button type="button" className="btn btn-quiet" onClick={onGenerator} title="Password generator">
						<Icon name="key" size={17} />
						<span className="hide-sm">Generator</span>
					</button>
					<button type="button" className="icon-btn" onClick={onSettings} aria-label="Settings" title="Settings">
						<Icon name="settings" size={18} />
					</button>
					<button type="button" className="btn btn-secondary" onClick={onLock} title="Lock vault">
						<Icon name="lock" size={16} />
						<span className="hide-sm">Lock</span>
					</button>
				</div>
			</header>

			<main className="vault-body">
				<aside className="sidebar" aria-label="Vault items">
					<div className="sidebar-head">
						<div>
							<h2>Your vault</h2>
							<p>
								{items.length} item{items.length === 1 ? "" : "s"}
								{meta ? ` · format v${meta.format}` : ""}
							</p>
						</div>
						<button type="button" className="btn btn-primary btn-small" onClick={onAdd}>
							<Icon name="plus" size={16} /> New
						</button>
					</div>

					<div className="item-list" role="list">
						{visible.map((item) => (
							<button
								key={item.id}
								type="button"
								role="listitem"
								className={cx("item-row", selectedId === item.id && "selected")}
								onClick={() => {
									setConfirmDelete(false);
									onSelect(item.id);
								}}
								aria-current={selectedId === item.id ? "true" : undefined}
							>
								<span className="avatar" aria-hidden="true">
									{initials(item.name)}
								</span>
								<span className="item-text">
									<span className="item-name">{item.name}</span>
									<span className="item-sub">{item.username || hostOf(item.url) || "No username"}</span>
								</span>
								{item.hasTotp ? (
									<span className="badge" title="Has a one-time password" aria-label="Has a one-time password">
										<Icon name="clock" size={13} /> TOTP
									</span>
								) : null}
							</button>
						))}

						{visible.length === 0 && items.length > 0 ? (
							<p className="list-empty">No items match “{query}”.</p>
						) : null}

						{items.length === 0 ? (
							<div className="list-empty-card">
								<span className="empty-icon" aria-hidden="true">
									<Icon name="shield" size={26} />
								</span>
								<p className="list-empty-title">Your vault is empty</p>
								<p className="list-empty-copy">
									Add your first login. It is encrypted before it is stored.
								</p>
								<button type="button" className="btn btn-primary btn-small" onClick={onAdd}>
									<Icon name="plus" size={16} /> Add an item
								</button>
							</div>
						) : null}
					</div>

					<footer className="sidebar-foot">
						{health.unreadable > 0 ? (
							<span className="health health-warn" role="status">
								<Icon name="alert" size={14} /> {health.unreadable} unreadable
							</span>
						) : (
							<span className="health" role="status">
								<Icon name="check" size={14} /> All items readable
							</span>
						)}
						<span className="sidebar-hint">
							<button type="button" className="health-link-btn" onClick={onHealth}>
								<Icon name="shield" size={13} /> Password health
							</button>
						</span>
					</footer>
				</aside>

				<section className="detail" aria-label="Item details">
					{detail ? (
						<>
							<button type="button" className="back-btn" onClick={() => onSelect(null)}>
								<Icon name="chevron-left" size={17} /> All items
							</button>

							<header className="detail-head">
								<span className="avatar avatar-lg" aria-hidden="true">
									{initials(detail.name)}
								</span>
								<div className="detail-title">
									<h2>{detail.name}</h2>
									{detail.url ? (
										<a href={safeHref(detail.url) ?? undefined} target="_blank" rel="noreferrer noopener">
											<Icon name="globe" size={14} /> {hostOf(detail.url)}
										</a>
									) : (
										<p className="muted">No website</p>
									)}
								</div>
								<div className="detail-actions">
									<button type="button" className="btn btn-secondary btn-small" onClick={() => onEdit(detail)}>
										<Icon name="edit" size={16} /> Edit
									</button>
									<button
										type="button"
										className="icon-btn danger"
										onClick={() => setConfirmDelete(true)}
										aria-label="Delete item"
										title="Delete item"
									>
										<Icon name="trash" size={17} />
									</button>
								</div>
							</header>

							{confirmDelete ? (
								<div className="confirm-bar" role="alertdialog" aria-label="Confirm deletion">
									<span>Delete “{detail.name}” permanently?</span>
									<div>
										<button
											type="button"
											className="btn btn-quiet btn-small"
											onClick={() => setConfirmDelete(false)}
											disabled={deleting}
										>
											Cancel
										</button>
										<button
											type="button"
											className="btn btn-danger btn-small"
											onClick={() => void removeSelected()}
											disabled={deleting}
										>
											{deleting ? "Deleting…" : "Delete"}
										</button>
									</div>
								</div>
							) : null}

							<div className="detail-fields">
								<Field label="Username" value={detail.username} notify={notify} />
								<Field label="Password" value={detail.password} secret notify={notify} />
								<Field
									label="Website"
									value={detail.url}
									href={safeHref(detail.url)}
									notify={notify}
								/>
								{detail.totp ? <TotpField secret={detail.totp} notify={notify} /> : null}
								<Field label="Notes" value={detail.notes} multiline notify={notify} />
							</div>

							<footer className="detail-foot">
								<span>
									<Icon name="lock" size={14} /> Encrypted with AES-256-GCM · context-bound AAD
								</span>
								<CopyButton
									value={`${detail.username}\n${detail.password}`}
									label="Credentials"
									notify={notify}
								/>
							</footer>
						</>
					) : detailError ? (
						<div className="detail-empty">
							<span className="empty-icon warn" aria-hidden="true">
								<Icon name="alert" size={28} />
							</span>
							<h2>This item cannot be decrypted</h2>
							<p>
								The ciphertext does not match this vault's keys, or the item was tampered with.
								It is never shown partially. You can delete it and re-add the login.
							</p>
							<button
								type="button"
								className="btn btn-danger btn-small"
								onClick={() => setConfirmDelete(true)}
							>
								<Icon name="trash" size={16} /> Delete unreadable item
							</button>
							{confirmDelete && selectedId ? (
								<div className="confirm-bar">
									<span>Delete this unreadable item?</span>
									<div>
										<button
											type="button"
											className="btn btn-quiet btn-small"
											onClick={() => setConfirmDelete(false)}
											disabled={deleting}
										>
											Cancel
										</button>
										<button
											type="button"
											className="btn btn-danger btn-small"
											onClick={() => void removeSelected()}
											disabled={deleting}
										>
											{deleting ? "Deleting…" : "Delete"}
										</button>
									</div>
								</div>
							) : null}
						</div>
					) : (
						<div className="detail-empty">
							<span className="empty-icon" aria-hidden="true">
								<Icon name="shield-check" size={30} />
							</span>
							<h2>{items.length === 0 ? "A quiet, empty vault" : "Select an item"}</h2>
							<p>
								{items.length === 0
									? "Add a login and it will be encrypted locally before it is written to storage."
									: "Pick a login from the list to view, copy, or edit it."}
							</p>
							<button type="button" className="btn btn-primary btn-small" onClick={onAdd}>
								<Icon name="plus" size={16} /> New item
							</button>
						</div>
					)}
				</section>
			</main>
		</div>
	);
}
