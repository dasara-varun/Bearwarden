// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useState, type FormEvent } from "react";
import { Dialog, Spinner, type ToastTone } from "./components";
import { Icon } from "./icons";
import type { LoginDetail } from "./wasm";
import { generatePassword } from "./wasm";

export interface EditorValues {
	name: string;
	username: string;
	password: string;
	url: string;
	notes: string;
	totp: string;
}

export function ItemEditor({
	initial,
	onSave,
	onClose,
	notify,
}: {
	initial?: LoginDetail;
	onSave: (values: EditorValues) => Promise<void>;
	onClose: () => void;
	notify: (message: string, tone?: ToastTone) => void;
}) {
	const [values, setValues] = useState<EditorValues>({
		name: initial?.name ?? "",
		username: initial?.username ?? "",
		password: initial?.password ?? "",
		url: initial?.url ?? "",
		notes: initial?.notes ?? "",
		totp: initial?.totp ?? "",
	});
	const [reveal, setReveal] = useState(false);
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState<string | null>(null);

	function update<K extends keyof EditorValues>(key: K, value: EditorValues[K]) {
		setValues((current) => ({ ...current, [key]: value }));
	}

	function generate() {
		const next = generatePassword(20);
		update("password", next);
		setReveal(true);
		notify("Generated a 20-character password", "ok");
	}

	async function submit(event: FormEvent) {
		event.preventDefault();
		if (!values.name.trim()) {
			setError("Give the item a name.");
			return;
		}
		setBusy(true);
		setError(null);
		try {
			await onSave(values);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Could not save the item.");
			setBusy(false);
		}
	}

	return (
		<Dialog
			title={initial ? "Edit item" : "New item"}
			description={initial ? "Changes are re-encrypted before they are stored." : "The item is encrypted in your browser before it is saved."}
			onClose={onClose}
		>
			<form className="form-stack" onSubmit={submit}>
				<div className="input-group">
					<label htmlFor="item-name">Name</label>
					<input
						id="item-name"
						value={values.name}
						onChange={(event) => update("name", event.target.value)}
						autoFocus
						placeholder="GitHub"
						maxLength={512}
						required
					/>
				</div>
				<div className="grid-2">
					<div className="input-group">
						<label htmlFor="item-username">Username or email</label>
						<input
							id="item-username"
							value={values.username}
							onChange={(event) => update("username", event.target.value)}
							autoComplete="off"
							placeholder="you@example.com"
						/>
					</div>
					<div className="input-group">
						<label htmlFor="item-url">Website</label>
						<input
							id="item-url"
							value={values.url}
							onChange={(event) => update("url", event.target.value)}
							autoComplete="off"
							placeholder="example.com"
						/>
					</div>
				</div>
				<div className="input-group">
					<label htmlFor="item-password">Password</label>
					<div className="input-with-action">
						<input
							id="item-password"
							type={reveal ? "text" : "password"}
							value={values.password}
							onChange={(event) => update("password", event.target.value)}
							autoComplete="new-password"
							placeholder="Leave empty to fill in later"
						/>
						<button
							type="button"
							className="icon-btn input-action"
							onClick={() => setReveal((current) => !current)}
							aria-label={reveal ? "Hide password" : "Show password"}
						>
							<Icon name={reveal ? "eye-off" : "eye"} size={17} />
						</button>
					</div>
					<button type="button" className="btn btn-quiet btn-small align-start" onClick={generate}>
						<Icon name="sparkles" size={16} /> Generate a strong password
					</button>
				</div>
				<div className="input-group">
					<label htmlFor="item-totp">One-time password secret</label>
					<input
						id="item-totp"
						value={values.totp}
						onChange={(event) => update("totp", event.target.value)}
						autoComplete="off"
						placeholder="otpauth://totp/... or a base32 secret"
						spellCheck={false}
						className="mono"
					/>
					<p className="hint">Stored encrypted. Codes are generated locally.</p>
				</div>
				<div className="input-group">
					<label htmlFor="item-notes">Notes</label>
					<textarea
						id="item-notes"
						value={values.notes}
						onChange={(event) => update("notes", event.target.value)}
						rows={3}
						placeholder="Recovery codes, account details, anything else"
					/>
				</div>
				{error ? (
					<p className="form-error" role="alert">
						{error}
					</p>
				) : null}
				<div className="dialog-actions">
					<button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
						Cancel
					</button>
					<button type="submit" className="btn btn-primary" disabled={busy}>
						{busy ? <Spinner label="Saving item" /> : <Icon name="check" size={17} />}
						{busy ? "Saving…" : initial ? "Save changes" : "Add item"}
					</button>
				</div>
			</form>
		</Dialog>
	);
}
