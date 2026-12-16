// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useState, type ReactNode } from "react";
import { Icon } from "@web/icons";
import { cx, scorePassword } from "@web/lib";

export function Logo({ markOnly = false }: { markOnly?: boolean }) {
	return (
		<span className={cx("logo", markOnly && "logo-mark-only")}>
			<span className="logo-mark" aria-hidden="true">
				<Icon name="shield-check" size={markOnly ? 18 : 20} strokeWidth={2} />
			</span>
			{markOnly ? null : <span className="logo-word">Bearwarden</span>}
		</span>
	);
}

export function Spinner({ label = "Working" }: { label?: string }) {
	return <span className="spinner" role="status" aria-label={label} />;
}

export function StrengthHint({ password }: { password: string }) {
	const score = scorePassword(password);
	const labels = ["", "Weak", "Fair", "Strong", "Excellent"];
	const messages = [
		"Use at least 12 characters. A long passphrase works well.",
		"Too short or too simple. Aim for 12+ characters.",
		"Add length or another character type.",
		"Good. A longer phrase is even better.",
		"Excellent master password.",
	];
	return (
		<div className="strength" aria-live="polite">
			<div className="strength-bars" aria-hidden="true">
				{[1, 2, 3, 4].map((level) => (
					<span
						key={level}
						className={cx("strength-bar", score >= level && `on-${score}`)}
					/>
				))}
			</div>
			<p>
				{password ? (
					<>
						<strong>{labels[score]}</strong> — {messages[score]}
					</>
				) : (
					messages[0]
				)}
			</p>
		</div>
	);
}

export function SecretField({
	id,
	label,
	value,
	onChange,
	placeholder,
	autoComplete,
	required = false,
	autoFocus = false,
	disabled = false,
	onGenerate,
}: {
	id: string;
	label: string;
	value: string;
	onChange: (value: string) => void;
	placeholder?: string;
	autoComplete?: string;
	required?: boolean;
	autoFocus?: boolean;
	disabled?: boolean;
	onGenerate?: () => void;
}) {
	const [visible, setVisible] = useState(false);
	return (
		<div className="input-group">
			<label htmlFor={id}>{label}</label>
			<div className="input-wrap">
				<input
					id={id}
					type={visible ? "text" : "password"}
					value={value}
					onChange={(event) => onChange(event.target.value)}
					placeholder={placeholder}
					autoComplete={autoComplete}
					required={required}
					autoFocus={autoFocus}
					disabled={disabled}
					spellCheck={false}
				/>
				<span className="input-actions">
					{onGenerate ? (
						<button
							type="button"
							className="icon-btn icon-btn-sm"
							onClick={onGenerate}
							title="Generate a strong password"
							aria-label={`Generate ${label.toLowerCase()}`}
						>
							<Icon name="sparkles" size={15} />
						</button>
					) : null}
					<button
						type="button"
						className="icon-btn icon-btn-sm"
						onClick={() => setVisible((current) => !current)}
						title={visible ? "Hide" : "Show"}
						aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
					>
						<Icon name={visible ? "eye-off" : "eye"} size={15} />
					</button>
				</span>
			</div>
		</div>
	);
}

export function InlineError({ children }: { children: ReactNode }) {
	if (!children) return null;
	return (
		<p className="form-error" role="alert">
			<Icon name="alert" size={15} />
			<span>{children}</span>
		</p>
	);
}

export function EmptyState({
	icon = "key",
	title,
	children,
	action,
}: {
	icon?: "key" | "search" | "globe" | "database";
	title: string;
	children?: ReactNode;
	action?: ReactNode;
}) {
	return (
		<div className="empty-state">
			<span className="empty-icon" aria-hidden="true">
				<Icon name={icon} size={24} />
			</span>
			<h3>{title}</h3>
			{children ? <p>{children}</p> : null}
			{action}
		</div>
	);
}
