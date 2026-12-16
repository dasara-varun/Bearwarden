// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useState, type FormEvent } from "react";
import { Icon } from "@web/icons";
import { generatePassword, type LoginDetail } from "@web/wasm";
import { InlineError, SecretField, Spinner } from "./ui";

export interface LoginFields {
	name: string;
	username: string;
	password: string;
	url: string;
	notes: string;
	totp: string;
}

export function ItemForm({
	mode,
	initial,
	defaultUrl,
	onCancel,
	onSubmit,
}: {
	mode: "create" | "edit";
	initial?: LoginDetail;
	defaultUrl: string;
	onCancel: () => void;
	onSubmit: (fields: LoginFields) => Promise<void>;
}) {
	const [name, setName] = useState(initial?.name ?? "");
	const [username, setUsername] = useState(initial?.username ?? "");
	const [password, setPassword] = useState(initial?.password ?? "");
	const [url, setUrl] = useState(initial?.url ?? defaultUrl);
	const [notes, setNotes] = useState(initial?.notes ?? "");
	const [totp, setTotp] = useState(initial?.totp ?? "");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState<string | null>(null);

	async function handleSubmit(event: FormEvent) {
		event.preventDefault();
		if (busy) return;
		if (!name.trim()) {
			setError("Give this login a name.");
			return;
		}
		setBusy(true);
		setError(null);
		try {
			await onSubmit({
				name: name.trim(),
				username: username.trim(),
				password,
				url: url.trim(),
				notes,
				totp: totp.trim(),
			});
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Could not save this login.");
			setBusy(false);
		}
	}

	return (
		<form className="item-form" onSubmit={handleSubmit}>
			<div className="subhead">
				<button type="button" className="icon-btn" onClick={onCancel} aria-label="Cancel">
					<Icon name="chevron-left" size={18} />
				</button>
				<h2>{mode === "create" ? "New login" : "Edit login"}</h2>
			</div>
			<div className="form-scroll">
				<div className="input-group">
					<label htmlFor="item-name">Name</label>
					<input
						id="item-name"
						type="text"
						value={name}
						onChange={(event) => setName(event.target.value)}
						placeholder="GitHub"
						autoComplete="off"
						autoFocus
						required
					/>
				</div>
				<div className="input-group">
					<label htmlFor="item-username">Username or email</label>
					<input
						id="item-username"
						type="text"
						value={username}
						onChange={(event) => setUsername(event.target.value)}
						placeholder="you@example.com"
						autoComplete="off"
						spellCheck={false}
					/>
				</div>
				<SecretField
					id="item-password"
					label="Password"
					value={password}
					onChange={setPassword}
					placeholder="Leave empty for passkey-only or username-only logins"
					autoComplete="new-password"
					onGenerate={() => setPassword(generatePassword(24))}
				/>
				<div className="input-group">
					<label htmlFor="item-url">Website</label>
					<input
						id="item-url"
						type="text"
						inputMode="url"
						value={url}
						onChange={(event) => setUrl(event.target.value)}
						placeholder="https://github.com"
						autoComplete="off"
						spellCheck={false}
					/>
					<p className="hint">Autofill is offered only when this host matches the current page.</p>
				</div>
				<div className="input-group">
					<label htmlFor="item-totp">Authenticator key or otpauth URI</label>
					<input
						id="item-totp"
						type="text"
						value={totp}
						onChange={(event) => setTotp(event.target.value)}
						placeholder="otpauth://totp/... or base32 secret"
						autoComplete="off"
						spellCheck={false}
					/>
					<p className="hint">Optional. Generates 6-digit codes locally while the popup is open.</p>
				</div>
				<div className="input-group">
					<label htmlFor="item-notes">Notes</label>
					<textarea
						id="item-notes"
						rows={2}
						value={notes}
						onChange={(event) => setNotes(event.target.value)}
						placeholder="Optional private notes"
					/>
				</div>
				<InlineError>{error}</InlineError>
			</div>
			<div className="form-footer">
				<button type="button" className="btn btn-secondary" onClick={onCancel} disabled={busy}>
					Cancel
				</button>
				<button type="submit" className="btn btn-primary" disabled={busy}>
					{busy ? <Spinner label="Saving login" /> : <Icon name="check" size={16} />}
					{busy ? "Saving…" : mode === "create" ? "Save login" : "Save changes"}
				</button>
			</div>
		</form>
	);
}
