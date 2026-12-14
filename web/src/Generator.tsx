// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useEffect, useState } from "react";
import { CopyButton, Dialog, type ToastTone } from "./components";
import { Icon } from "./icons";
import { cx } from "./lib";
import { generatePassphrase, generatePassword } from "./wasm";

export function Generator({
	onClose,
	notify,
}: {
	onClose: () => void;
	notify: (message: string, tone?: ToastTone) => void;
}) {
	const [mode, setMode] = useState<"password" | "passphrase">("password");
	const [length, setLength] = useState(20);
	const [words, setWords] = useState(10);
	const [value, setValue] = useState("");
	const [round, setRound] = useState(0);

	useEffect(() => {
		setValue(mode === "password" ? generatePassword(length) : generatePassphrase(words));
	}, [mode, length, words, round]);

	const bits = mode === "password" ? Math.round(length * 6.5) : words * 8;

	return (
		<Dialog
			title="Password generator"
			description="Generated locally by the Rust core. Nothing is sent anywhere."
			onClose={onClose}
		>
			<div className="segmented" role="tablist" aria-label="Generator type">
				<button
					type="button"
					role="tab"
					aria-selected={mode === "password"}
					className={cx("segmented-item", mode === "password" && "active")}
					onClick={() => setMode("password")}
				>
					Password
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={mode === "passphrase"}
					className={cx("segmented-item", mode === "passphrase" && "active")}
					onClick={() => setMode("passphrase")}
				>
					Passphrase
				</button>
			</div>

			<div className="generator-output" aria-live="polite">
				<code>{value}</code>
				<div className="generator-output-actions">
					<button
						type="button"
						className="icon-btn"
						onClick={() => setRound((current) => current + 1)}
						aria-label="Generate another"
						title="Generate another"
					>
						<Icon name="refresh" size={17} />
					</button>
					<CopyButton value={value} label="Generated secret" notify={notify} />
				</div>
			</div>

			<div className="generator-controls">
				{mode === "password" ? (
					<div className="input-group">
						<label htmlFor="gen-length">
							Length <strong>{length}</strong>
						</label>
						<input
							id="gen-length"
							type="range"
							min={12}
							max={64}
							value={length}
							onChange={(event) => setLength(Number(event.target.value))}
						/>
					</div>
				) : (
					<div className="input-group">
						<label htmlFor="gen-words">
							Words <strong>{words}</strong>
						</label>
						<input
							id="gen-words"
							type="range"
							min={10}
							max={24}
							value={words}
							onChange={(event) => setWords(Number(event.target.value))}
						/>
					</div>
				)}
				<p className="hint">
					<Icon name="shield" size={15} /> About {bits} bits of entropy.{" "}
					{mode === "password"
						? "Uppercase, lowercase, digits, and symbols are all included."
						: "Each word is drawn from a 256-word list and joined with hyphens."}
				</p>
			</div>

			<div className="dialog-actions">
				<button type="button" className="btn btn-secondary" onClick={onClose}>
					Done
				</button>
			</div>
		</Dialog>
	);
}
