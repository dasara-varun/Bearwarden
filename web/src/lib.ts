// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

export function cx(...values: Array<string | false | null | undefined>): string {
	return values.filter(Boolean).join(" ");
}

export function hostOf(url: string): string {
	if (!url.trim()) return "";
	try {
		const parsed = new URL(url.includes("://") ? url : `https://${url}`);
		return parsed.hostname.replace(/^www\./, "");
	} catch {
		return url;
	}
}

export function safeHref(url: string): string | null {
	const trimmed = url.trim();
	if (!trimmed) return null;
	try {
		const parsed = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
		if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
		return parsed.toString();
	} catch {
		return null;
	}
}

export function initials(name: string): string {
	const words = name.trim().split(/\s+/).filter(Boolean);
	if (words.length === 0) return "?";
	if (words.length === 1) return [...words[0]].slice(0, 2).join("").toUpperCase();
	return (words[0][0] + words[words.length - 1][0]).toUpperCase();
}

export async function copyText(text: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(text);
		return true;
	} catch {
		try {
			const area = document.createElement("textarea");
			area.value = text;
			area.setAttribute("readonly", "");
			area.style.position = "fixed";
			area.style.opacity = "0";
			document.body.appendChild(area);
			area.select();
			const ok = document.execCommand("copy");
			document.body.removeChild(area);
			return ok;
		} catch {
			return false;
		}
	}
}

/** Best-effort clipboard clear so copied secrets do not linger. */
export function scheduleClipboardClear(value: string, delayMs = 30_000): void {
	window.setTimeout(() => {
		navigator.clipboard
			?.readText()
			.then((current) => {
				if (current === value) navigator.clipboard.writeText("");
			})
			.catch(() => {});
	}, delayMs);
}

export function downloadFile(filename: string, contents: string, mime: string): void {
	const blob = new Blob([contents], { type: mime });
	const url = URL.createObjectURL(blob);
	const anchor = document.createElement("a");
	anchor.href = url;
	anchor.download = filename;
	anchor.rel = "noopener";
	document.body.appendChild(anchor);
	anchor.click();
	anchor.remove();
	window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** Rough entropy estimate for the strength meter. Not a security boundary. */
export function scorePassword(password: string): number {
	if (!password) return 0;
	let pool = 0;
	if (/[a-z]/.test(password)) pool += 26;
	if (/[A-Z]/.test(password)) pool += 26;
	if (/[0-9]/.test(password)) pool += 10;
	if (/[^A-Za-z0-9]/.test(password)) pool += 33;
	const bits = password.length * Math.log2(pool || 1);
	if (bits < 40) return 1;
	if (bits < 60) return 2;
	if (bits < 80) return 3;
	return 4;
}

export function todayStamp(): string {
	return new Date().toISOString().slice(0, 10);
}
