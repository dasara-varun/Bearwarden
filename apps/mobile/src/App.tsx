// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import React, { useState } from "react";
import { Pressable, SafeAreaView, StyleSheet, Text, View } from "react-native";
import { VaultScreen } from "./screens/VaultScreen";
import { GeneratorScreen } from "./screens/GeneratorScreen";
import { HealthScreen } from "./screens/HealthScreen";
import { SharingScreen } from "./screens/SharingScreen";
import { SettingsScreen } from "./screens/SettingsScreen";

type Tab = "vault" | "generator" | "health" | "sharing" | "settings";

const TABS: { id: Tab; label: string }[] = [
	{ id: "vault", label: "Vault" },
	{ id: "generator", label: "Generator" },
	{ id: "health", label: "Health" },
	{ id: "sharing", label: "Sharing" },
	{ id: "settings", label: "Settings" },
];

export default function App() {
	const [tab, setTab] = useState<Tab>("vault");

	return (
		<SafeAreaView style={styles.root}>
			<View style={styles.content}>
				{tab === "vault" ? <VaultScreen /> : null}
				{tab === "generator" ? <GeneratorScreen /> : null}
				{tab === "health" ? <HealthScreen /> : null}
				{tab === "sharing" ? <SharingScreen /> : null}
				{tab === "settings" ? <SettingsScreen /> : null}
			</View>
			<View style={styles.tabbar} accessibilityRole="tablist">
				{TABS.map((entry) => {
					const active = entry.id === tab;
					return (
						<Pressable
							key={entry.id}
							accessibilityRole="tab"
							accessibilityState={{ selected: active }}
							onPress={() => setTab(entry.id)}
							style={styles.tab}
						>
							<Text style={[styles.tabLabel, active && styles.tabActive]}>
								{entry.label}
							</Text>
						</Pressable>
					);
				})}
			</View>
		</SafeAreaView>
	);
}

const styles = StyleSheet.create({
	root: { flex: 1, backgroundColor: "#f6f8fc" },
	content: { flex: 1 },
	tabbar: {
		flexDirection: "row",
		borderTopWidth: StyleSheet.hairlineWidth,
		borderTopColor: "#d5dbe8",
		backgroundColor: "#ffffff",
	},
	tab: { flex: 1, paddingVertical: 12, alignItems: "center" },
	tabLabel: { fontSize: 12, color: "#5b6478", fontWeight: "600" },
	tabActive: { color: "#1d67d7" },
});
