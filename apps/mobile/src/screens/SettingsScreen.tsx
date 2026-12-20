// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import React, { useState } from "react";
import { Pressable, StyleSheet, Text, View } from "react-native";

const AUTO_LOCK = ["1 min", "5 min", "15 min", "30 min"];

/**
 * Settings tab scaffold: auto-lock, biometric unlock toggle, server sync,
 * emergency access, local wipe. Biometric/keychain hooks are documented in
 * apps/mobile/security and docs/mobile.md.
 */
export function SettingsScreen() {
	const [autoLock, setAutoLock] = useState("5 min");

	return (
		<View style={styles.root}>
			<Text style={styles.title}>Settings</Text>
			<Text style={styles.label}>Auto-lock</Text>
			<View style={styles.options}>
				{AUTO_LOCK.map((option) => {
					const active = option === autoLock;
					return (
						<Pressable
							key={option}
							onPress={() => setAutoLock(option)}
							style={[styles.option, active && styles.optionActive]}
						>
							<Text style={[styles.optionText, active && styles.optionTextActive]}>
								{option}
							</Text>
						</Pressable>
					);
				})}
			</View>
			<View style={styles.card}>
				<Text style={styles.cardTitle}>Security</Text>
				<Text style={styles.copy}>
					Screen-capture protection is enabled at the native window level. Third-party
					keyboard warnings are shown before entering a master password.
				</Text>
				<Text style={styles.copy}>
					Biometric quick-unlock stores a key-wrapped copy in Android Keystore / iOS
					Keychain; the master password is never stored.
				</Text>
			</View>
			<View style={styles.card}>
				<Text style={styles.cardTitle}>Remote wipe</Text>
				<Text style={styles.copy}>
					Wiping clears the local encrypted vault, sync metadata, and cached sessions.
					Server data is removed separately from the hosted account.
				</Text>
			</View>
		</View>
	);
}

const styles = StyleSheet.create({
	root: { flex: 1, padding: 16, gap: 12 },
	title: { fontSize: 24, fontWeight: "700", color: "#101828" },
	label: { fontSize: 13, fontWeight: "600", color: "#5b6478" },
	options: { flexDirection: "row", gap: 8 },
	option: {
		flex: 1,
		paddingVertical: 8,
		borderRadius: 8,
		borderWidth: 1,
		borderColor: "#d5dbe8",
		alignItems: "center",
	},
	optionActive: { backgroundColor: "#eef3fd", borderColor: "#1d67d7" },
	optionText: { fontSize: 12, color: "#5b6478", fontWeight: "600" },
	optionTextActive: { color: "#1d67d7" },
	card: { padding: 14, borderRadius: 12, borderWidth: 1, borderColor: "#d5dbe8", gap: 6 },
	cardTitle: { fontSize: 15, fontWeight: "650", color: "#101828" },
	copy: { fontSize: 13, color: "#5b6478", lineHeight: 19 },
});
