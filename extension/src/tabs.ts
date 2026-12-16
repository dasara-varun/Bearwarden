// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Active-tab plumbing. The extension requests no host permissions: the popup
// injects content.js into the current tab on demand under activeTab, which is
// granted when the user opens the toolbar popup.

import { hostFromUrl } from "./match";

export interface ActivePage {
	tabId: number | null;
	url: string;
	host: string;
	/** True when content.js answered on the active tab and can accept fills. */
	reachable: boolean;
}

export interface FillCredentials {
	username: string;
	password: string;
	totp: string;
}

export interface FillResult {
	ok: boolean;
	filledUsername: boolean;
	filledPassword: boolean;
	filledTotp: boolean;
	error?: string;
}

interface PingResponse {
	ok?: boolean;
	url?: string;
}

function chromeApi(): typeof chrome | null {
	return (globalThis as { chrome?: typeof chrome }).chrome ?? null;
}

function sendTabMessage<T>(
	tabId: number,
	message: unknown,
): Promise<T> {
	const api = chromeApi();
	if (!api?.tabs?.sendMessage) {
		return Promise.reject(new Error("Tabs messaging is unavailable"));
	}
	return new Promise<T>((resolve, reject) => {
		api.tabs.sendMessage(tabId, message, (response: unknown) => {
			const error = api.runtime?.lastError;
			if (error) {
				reject(new Error(error.message));
				return;
			}
			resolve(response as T);
		});
	});
}

/** Query the active tab, inject the filler on demand, and confirm it answers. */
export async function getActivePage(): Promise<ActivePage> {
	const api = chromeApi();
	const empty: ActivePage = { tabId: null, url: "", host: "", reachable: false };
	if (!api?.tabs?.query || !api.scripting?.executeScript) return empty;
	let tab: chrome.tabs.Tab | undefined;
	try {
		[tab] = await api.tabs.query({ active: true, currentWindow: true });
	} catch {
		return empty;
	}
	const tabId = typeof tab?.id === "number" ? tab.id : null;
	const url = tab?.url ?? tab?.pendingUrl ?? "";
	const host = hostFromUrl(url);
	if (tabId === null || !host) return { ...empty, tabId, url, host };
	try {
		await api.scripting.executeScript({
			target: { tabId },
			files: ["content.js"],
		});
		const response = await sendTabMessage<PingResponse>(tabId, { type: "bw:ping" });
		return { tabId, url, host, reachable: response?.ok === true };
	} catch {
		return { tabId, url, host, reachable: false };
	}
}

/** Ask content.js to fill the active tab. The caller must verify URL match. */
export async function fillActiveTab(
	tabId: number,
	credentials: FillCredentials,
): Promise<FillResult> {
	const response = await sendTabMessage<Partial<FillResult>>(tabId, {
		type: "bw:fill",
		credentials,
	});
	if (!response?.ok) {
		throw new Error(response?.error || "The page did not accept the fill request");
	}
	return {
		ok: true,
		filledUsername: response.filledUsername === true,
		filledPassword: response.filledPassword === true,
		filledTotp: response.filledTotp === true,
	};
}

/** Best-effort content ping without injecting; used only for diagnostics. */
export async function pingTab(tabId: number): Promise<boolean> {
	try {
		const response = await sendTabMessage<PingResponse>(tabId, { type: "bw:ping" });
		return response?.ok === true;
	} catch {
		return false;
	}
}

export function extensionVersion(): string {
	const api = chromeApi();
	try {
		return api?.runtime?.getManifest?.().version ?? "0.1.0";
	} catch {
		return "0.1.0";
	}
}
