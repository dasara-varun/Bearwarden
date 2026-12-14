// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { totpState } from "./wasm";
import { Icon } from "./icons";
import { copyText, cx, scheduleClipboardClear, scorePassword } from "./lib";

export type ToastTone = "ok" | "error" | "info";
export interface ToastMessage {
	id: number;
	message: string;
	tone: ToastTone;
}

export function Logo({ compact = false }: { compact?: boolean }) {
	return (
		<span className={cx("logo", compact && "logo-compact")}>
			<span className="logo-mark" aria-hidden="true">
				<Icon name="shield-check" size={compact ? 20 : 22} strokeWidth={2} />
			</span>
			<span className="logo-word">Bearwarden</span>
		</span>
	);
}

export function Spinner({ label = "Working" }: { label?: string }) {
	return <span className="spinner" role="status" aria-label={label} />;
}

export function Toasts({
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
						size={17}
					/>
					<span>{toast.message}</span>
					<button
						type="button"
						className="toast-close"
						onClick={() => onDismiss(toast.id)}
						aria-label="Dismiss notification"
					>
						<Icon name="x" size={14} />
					</button>
				</div>
			))}
		</div>
	);
}

export function Dialog({
	title,
	description,
	onClose,
	children,
	size = "normal",
}: {
	title: string;
	description?: string;
	onClose: () => void;
	children: ReactNode;
	size?: "normal" | "wide" | "narrow";
}) {
	const ref = useRef<HTMLDialogElement>(null);
	const titleId = useRef(`dialog-${Math.random().toString(36).slice(2)}`).current;

	useEffect(() => {
		const dialog = ref.current;
		if (dialog && !dialog.open) dialog.showModal();
	}, []);

	return (
		<dialog
			ref={ref}
			className={cx("dialog", `dialog-${size}`)}
			aria-labelledby={titleId}
			onCancel={(event) => {
				event.preventDefault();
				onClose();
			}}
			onClick={(event) => {
				if (event.target === ref.current) onClose();
			}}
		>
			<div className="dialog-card">
				<header className="dialog-head">
					<div>
						<h2 id={titleId}>{title}</h2>
						{description ? <p className="dialog-description">{description}</p> : null}
					</div>
					<button type="button" className="icon-btn" onClick={onClose} aria-label="Close dialog">
						<Icon name="x" size={18} />
					</button>
				</header>
				<div className="dialog-body">{children}</div>
			</div>
		</dialog>
	);
}

export function StrengthMeter({ password }: { password: string }) {
	const score = scorePassword(password);
	const labels = ["", "Weak", "Fair", "Strong", "Excellent"];
	const hints = [
		"",
		"Use at least 12 characters.",
		"Add length or another character class.",
		"Good. A longer phrase is even better.",
		"Excellent master password.",
	];
	return (
		<div className="strength" aria-live="polite">
			<div className="strength-bars" aria-hidden="true">
				{[1, 2, 3, 4].map((level) => (
					<span key={level} className={cx("strength-bar", score >= level && `on-${score}`)} />
				))}
			</div>
			<p className="strength-label">
				{password ? (
					<>
						<strong>{labels[score]}</strong> — {hints[score]}
					</>
				) : (
					"At least 12 characters. A long passphrase is ideal."
				)}
			</p>
		</div>
	);
}

export function CopyButton({
	value,
	label,
	notify,
	className,
}: {
	value: string;
	label: string;
	notify: (message: string, tone?: ToastTone) => void;
	className?: string;
}) {
	const [copied, setCopied] = useState(false);
	return (
		<button
			type="button"
			className={cx("icon-btn", className)}
			aria-label={`Copy ${label}`}
			title={`Copy ${label}`}
			onClick={async () => {
				const ok = await copyText(value);
				if (ok) {
					scheduleClipboardClear(value);
					setCopied(true);
					window.setTimeout(() => setCopied(false), 1400);
					notify(`${label} copied · clears in 30s`, "ok");
				} else {
					notify("Clipboard permission denied", "error");
				}
			}}
		>
			<Icon name={copied ? "check" : "copy"} size={16} />
		</button>
	);
}

export function Field({
	label,
	value,
	secret = false,
	href,
	multiline = false,
	empty = "Not set",
	notify,
}: {
	label: string;
	value: string;
	secret?: boolean;
	href?: string | null;
	multiline?: boolean;
	empty?: string;
	notify: (message: string, tone?: ToastTone) => void;
}) {
	const [revealed, setRevealed] = useState(false);
	if (!value) {
		return (
			<div className="field">
				<span className="field-label">{label}</span>
				<span className="field-empty">{empty}</span>
			</div>
		);
	}
	const display = secret && !revealed ? "•".repeat(Math.min(value.length, 24)) : value;
	return (
		<div className={cx("field", multiline && "field-multiline")}>
			<span className="field-label">{label}</span>
			<div className="field-row">
				{multiline ? (
					<span className="field-value field-notes">{value}</span>
				) : href ? (
					<a className="field-value field-link" href={href} target="_blank" rel="noreferrer noopener">
						{value}
						<Icon name="external" size={14} />
					</a>
				) : (
					<span className={cx("field-value", secret && "field-secret")}>{display}</span>
				)}
				<div className="field-actions">
					{secret ? (
						<button
							type="button"
							className="icon-btn"
							onClick={() => setRevealed((current) => !current)}
							aria-label={revealed ? `Hide ${label}` : `Reveal ${label}`}
							title={revealed ? `Hide ${label}` : `Reveal ${label}`}
						>
							<Icon name={revealed ? "eye-off" : "eye"} size={16} />
						</button>
					) : null}
					<CopyButton value={value} label={label} notify={notify} />
				</div>
			</div>
		</div>
	);
}

export function TotpField({
	secret,
	notify,
}: {
	secret: string;
	notify: (message: string, tone?: ToastTone) => void;
}) {
	const [now, setNow] = useState(() => Date.now() / 1000);
	const [state, setState] = useState<{ code: string; period: number; remaining: number } | null>(
		null,
	);
	const [error, setError] = useState(false);

	useEffect(() => {
		const tick = () => setNow(Date.now() / 1000);
		tick();
		const timer = window.setInterval(tick, 1000);
		return () => window.clearInterval(timer);
	}, []);

	useEffect(() => {
		try {
			const next = totpState(secret, now);
			setState(next);
			setError(false);
		} catch {
			setError(true);
		}
	}, [secret, now]);

	if (error) {
		return (
			<div className="field">
				<span className="field-label">One-time code</span>
				<span className="field-error">
					<Icon name="alert" size={15} /> Invalid TOTP secret
				</span>
			</div>
		);
	}
	if (!state) {
		return (
			<div className="field">
				<span className="field-label">One-time code</span>
				<Spinner label="Computing one-time code" />
			</div>
		);
	}

	const progress = 1 - state.remaining / state.period;
	const code = state.code.replace(/(\d{3})(?=\d)/, "$1 ");
	return (
		<div className="field field-totp">
			<span className="field-label">One-time code</span>
			<div className="totp-row">
				<span className="totp-code" aria-label={`One-time code ${state.code}`}>
					{code}
				</span>
				<span
					className="totp-ring"
					style={{ "--totp-progress": `${Math.max(0, Math.min(1, progress)) * 360}deg` } as CSSProperties}
					aria-hidden="true"
				/>
				<span className="totp-remaining">{state.remaining}s</span>
				<CopyButton value={state.code} label="One-time code" notify={notify} />
			</div>
		</div>
	);
}
