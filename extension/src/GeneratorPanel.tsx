// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useEffect, useState } from "react";
import { Icon } from "@web/icons";
import { copyText, scheduleClipboardClear } from "@web/lib";
import { generatePassphrase, generatePassword } from "@web/wasm";

export type Notify = (message: string, tone?: "ok" | "error" | "info") => void;

function entropyLabel(mode: "password" | "passphrase", length: number, words: number): string {
	const bits = mode === "password" ? Math.round(length * Math.log2(74)) : words * 8;
	return `≈ ${bits} bits of entropy`;
}

export function GeneratorPanel({ notify }: { notify: Notify }) {
	const [mode, setMode] = useState<"password" | "passphrase">("password");
	const [length, setLength] = useState(24);
	const [words, setWords] = useState(12);
	const [value, setValue] = useState(() => generatePassword(24));
	const [nonce, setNonce] = useState(0);

	useEffect(() => {
		setValue(mode === "password" ? generatePassword(length) : generatePassphrase(words));
		// `nonce` lets Regenerate re-run even when settings are unchanged.
	}, [mode, length, words, nonce]);

	async function copy() {
		const ok = await copyText(value);
		if (ok) {
			scheduleClipboardClear(value);
			notify("Copied · clears in 30s", "ok");
		} else {
			notify("Clipboard permission denied", "error");
		}
	}

	return (
		<div className="generator">
			<div className="segmented" role="tablist" aria-label="Generator type">
				<button
					type="button"
					role="tab"
					aria-selected={mode === "password"}
					className={`segmented-item${mode === "password" ? " active" : ""}`}
					onClick={() => setMode("password")}
				>
					<Icon name="key" size={15} /> Password
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={mode === "passphrase"}
					className={`segmented-item${mode === "passphrase" ? " active" : ""}`}
					onClick={() => setMode("passphrase")}
				>
					<Icon name="sparkles" size={15} /> Passphrase
				</button>
			</div>

			<div className="generator-output">
				<output className="generator-value" aria-live="polite" aria-label="Generated secret">
					{value}
				</output>
				<div className="generator-meta">
					<span>{mode === "password" ? `${length} characters` : `${words} words`}</span>
					<span>{entropyLabel(mode, length, words)}</span>
				</div>
				<div className="generator-actions">
					<button type="button" className="btn btn-secondary" onClick={() => setNonce((n) => n + 1)}>
						<Icon name="refresh" size={16} /> Regenerate
					</button>
					<button type="button" className="btn btn-primary" onClick={copy}>
						<Icon name="copy" size={16} /> Copy
					</button>
				</div>
			</div>

			<div className="card settings-card generator-options">
				{mode === "password" ? (
					<div className="range-row">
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
						<p className="hint">Includes upper, lower, numbers, and symbols. Ambiguous characters are avoided.</p>
					</div>
				) : (
					<div className="range-row">
						<label htmlFor="gen-words">
							Words <strong>{words}</strong>
						</label>
						<input
							id="gen-words"
							type="range"
							min={10}
							max={20}
							value={words}
							onChange={(event) => setWords(Number(event.target.value))}
						/>
						<p className="hint">Hyphen-separated words from a fixed 256-word list, 8 bits per word.</p>
					</div>
				)}
			</div>
			<p className="hint center-hint">
				<Icon name="shield-check" size={14} /> Generated locally by the Rust core. Nothing leaves this popup.
			</p>
		</div>
	);
}
