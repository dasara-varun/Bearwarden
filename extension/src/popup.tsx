// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { createRoot } from "react-dom/client";
import App from "./App";
import "./popup.css";

const root = document.getElementById("root");
if (!root) throw new Error("missing #root");

createRoot(root).render(<App />);
