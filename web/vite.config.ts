// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Relative base so the same build works at a domain root, a subpath, or from a
// static host. The WASM module is fetched from the same origin as the app.
export default defineConfig({
	base: "./",
	plugins: [react()],
	build: {
		target: "es2022",
		sourcemap: false,
	},
	server: {
		port: 5173,
		strictPort: true,
	},
});
