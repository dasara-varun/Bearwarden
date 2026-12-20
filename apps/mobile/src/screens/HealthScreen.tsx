// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import React from "react";
import { StyleSheet, Text, View } from "react-native";

/**
 * Health tab scaffold. Once the vault is unlocked in the shared app state, this
 * screen mirrors the web/CLI local password health checks (weak and reused
 * passwords) and offers the opt-in HIBP k-anonymity breach check. No data is
 * sent anywhere unless the user runs the breach check.
 */
export function HealthScreen() {
	return (
		<View style={styles.root}>
			<Text style={styles.title}>Password health</Text>
			<Text style={styles.copy}>
				Unlock a vault to check for weak and reused passwords locally. Breach checking is
				opt-in and sends only the first five characters of a password&apos;s SHA-1 hash.
			</Text>
			<View style={styles.card}>
				<Text style={styles.cardTitle}>Local checks</Text>
				<Text style={styles.copy}>Weak · reused · common patterns · short passwords</Text>
			</View>
			<View style={styles.card}>
				<Text style={styles.cardTitle}>Breach check</Text>
				<Text style={styles.copy}>Have I Been Pwned k-anonymity · runs only on tap</Text>
			</View>
		</View>
	);
}

const styles = StyleSheet.create({
	root: { flex: 1, padding: 16, gap: 12 },
	title: { fontSize: 24, fontWeight: "700", color: "#101828" },
	copy: { fontSize: 14, color: "#5b6478", lineHeight: 20 },
	card: { padding: 14, borderRadius: 12, borderWidth: 1, borderColor: "#d5dbe8", gap: 4 },
	cardTitle: { fontSize: 15, fontWeight: "650", color: "#101828" },
});
