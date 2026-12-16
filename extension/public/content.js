// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors
//
// Injected on demand into the active tab by the popup via chrome.scripting
// after the user opens the extension (activeTab permission only). It never
// reads page data on its own: it only fills fields when the popup explicitly
// asks, and the popup decides first whether the login's saved URL matches the
// tab's URL.

(() => {
	if (globalThis.__bearwardenAutofillLoaded) return;
	globalThis.__bearwardenAutofillLoaded = true;

	function isUsable(element) {
		if (!element || element.disabled || element.readOnly) return false;
		if (element.type === "hidden") return false;
		if (element.getAttribute("aria-hidden") === "true") return false;
		const style = getComputedStyle(element);
		if (style.display === "none" || style.visibility === "hidden") return false;
		return true;
	}

	function visibleInputs(selector) {
		return Array.from(document.querySelectorAll(selector)).filter(
			(element) => element instanceof HTMLInputElement && isUsable(element),
		);
	}

	function passwordFields() {
		return visibleInputs('input[type="password"]');
	}

	function usernameFields(passwordField) {
		const candidates = visibleInputs(
			[
				'input[autocomplete*="username" i]',
				'input[autocomplete*="email" i]',
				'input[type="email"]',
				'input[type="text"]',
				'input[type="tel"]',
				'input:not([type])',
				'input[name*="user" i]',
				'input[name*="email" i]',
				'input[name*="login" i]',
				'input[id*="user" i]',
				'input[id*="email" i]',
				'input[id*="login" i]',
			].join(","),
		);
		const seen = new Set();
		const unique = candidates.filter((element) => {
			if (seen.has(element)) return false;
			seen.add(element);
			return true;
		});
		if (unique.length === 0) return unique;
		// Prefer a username field that precedes the password field in document
		// order; fall back to the first field (multi-step email-first logins).
		if (passwordField) {
			const preceding = unique.filter(
				(element) =>
					element.compareDocumentPosition(passwordField) &
					Node.DOCUMENT_POSITION_FOLLOWING,
			);
			if (preceding.length > 0) {
				const explicit = preceding.find((element) => {
					const hint = [
						element.name,
						element.id,
						element.getAttribute("autocomplete") || "",
					]
						.join(" ")
						.toLowerCase();
					return /user|email|login/.test(hint);
				});
				return [explicit || preceding[preceding.length - 1]];
			}
		}
		const explicit = unique.find((element) => {
			const hint = [
				element.name,
				element.id,
				element.getAttribute("autocomplete") || "",
			]
				.join(" ")
				.toLowerCase();
			return /user|email|login/.test(hint);
		});
		return [explicit || unique[0]];
	}

	function otpFields() {
		const explicit = visibleInputs('input[autocomplete="one-time-code"]');
		const generic = visibleInputs('input[type="text"], input[type="tel"], input:not([type])');
		const named = generic.filter((element) => {
			if (element.autocomplete === "one-time-code") return false;
			const hint = [element.name, element.id, element.placeholder || ""]
				.join(" ")
				.toLowerCase();
			return /otp|totp|2fa|mfa|one[-_ ]?time|verification code/.test(hint);
		});
		return [...explicit, ...named];
	}

	function setValue(element, value) {
		const descriptor = Object.getOwnPropertyDescriptor(
			HTMLInputElement.prototype,
			"value",
		);
		if (descriptor && descriptor.set) descriptor.set.call(element, value);
		else element.value = value;
		element.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: value }));
		element.dispatchEvent(new Event("change", { bubbles: true }));
	}

	function fill(credentials) {
		const username = typeof credentials?.username === "string" ? credentials.username : "";
		const password = typeof credentials?.password === "string" ? credentials.password : "";
		const totp = typeof credentials?.totp === "string" ? credentials.totp : "";
		const passwords = passwordFields();
		// Prefer a current-password field over a signup form's new-password field.
		const passwordField =
			passwords.find((element) => element.autocomplete === "current-password") ||
			passwords.find((element) => element.autocomplete !== "new-password") ||
			passwords[0];
		let filledUsername = false;
		let filledPassword = false;
		let filledTotp = false;

		if (username) {
			const fields = usernameFields(passwordField);
			const usernameField = fields.find((element) => element.type !== "password");
			if (usernameField) {
				setValue(usernameField, username);
				filledUsername = true;
			}
		}
		if (password && passwordField) {
			setValue(passwordField, password);
			filledPassword = true;
		}
		if (totp) {
			const otpField = otpFields().find((element) => element !== passwordField);
			if (otpField) {
				setValue(otpField, totp.replace(/\s+/g, ""));
				filledTotp = true;
			}
		}
		if (filledPassword) passwordField.focus();
		else if (filledUsername) {
			const field = usernameFields(passwordField)[0];
			if (field) field.focus();
		}
		return { filledUsername, filledPassword, filledTotp };
	}

	chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
		if (!message || typeof message.type !== "string") return undefined;
		if (message.type === "bw:ping") {
			sendResponse({ ok: true, url: location.href });
			return undefined;
		}
		if (message.type === "bw:fill") {
			try {
				const result = fill(message.credentials || {});
				sendResponse({ ok: true, ...result, url: location.href });
			} catch (error) {
				sendResponse({ ok: false, error: String(error) });
			}
			return undefined;
		}
		return undefined;
	});
})();
