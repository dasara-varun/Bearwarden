// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const webSrc = fileURLToPath(new URL("../web/src", import.meta.url));

// The popup is a normal React app sharing the web client's typed WASM wrapper,
// icon set, and helper library. Public files (manifest, content script, icons)
// are copied verbatim to dist/; Chrome loads the folder as an unpacked MV3
// extension. base "./" keeps asset URLs relative to the extension origin.
export default defineConfig({
	base: "./",
	plugins: [react()],
	resolve: {
		alias: {
			"@web": webSrc,
		},
	},
	build: {
		target: "es2022",
		sourcemap: false,
		rollupOptions: {
			input: {
				popup: fileURLToPath(new URL("./popup.html", import.meta.url)),
			},
		},
	},
});
