// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Apply the stored theme before first paint to avoid a flash. Kept as an
// external file so the served page can use a strict script-src CSP.
try {
	var stored = localStorage.getItem("bearwarden.theme");
	var prefersDark = matchMedia("(prefers-color-scheme: dark)").matches;
	var theme = stored === "light" || stored === "dark" ? stored : prefersDark ? "dark" : "light";
	document.documentElement.dataset.theme = theme;
} catch (_) {}
