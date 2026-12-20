// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import React from "react";
import { StyleSheet, Text, View } from "react-native";

/**
 * Sharing tab scaffold: org keys and shared items use the same v2 envelopes
 * as the web/CLI clients. Export your public identity for team members,
 * import encrypted `bearwarden-share` bundles, and decrypt items with your own
 * identity key on-device.
 */
export function SharingScreen() {
	return (
		<View style={styles.root}>
			<Text style={styles.title}>Sharing</Text>
			<View style={styles.card}>
				<Text style={styles.cardTitle}>Your public identity</Text>
				<Text style={styles.copy}>
					Share the public hybrid identity (X25519 + ML-KEM-768) so teammates can wrap an
					org key to you. Private keys never leave the device.
				</Text>
			</View>
			<View style={styles.card}>
				<Text style={styles.cardTitle}>Portable bundles</Text>
				<Text style={styles.copy}>
					Import a `bearwarden-share` bundle exported from the web or CLI app. Bundles
					contain ciphertext and wrapped keys only.
				</Text>
			</View>
			<Text style={styles.footnote}>
				Native file import/export and QR identity exchange are follow-up work; see
				docs/sharing.md.
			</Text>
		</View>
	);
}

const styles = StyleSheet.create({
	root: { flex: 1, padding: 16, gap: 12 },
	title: { fontSize: 24, fontWeight: "700", color: "#101828" },
	card: { padding: 14, borderRadius: 12, borderWidth: 1, borderColor: "#d5dbe8", gap: 4 },
	cardTitle: { fontSize: 15, fontWeight: "650", color: "#101828" },
	copy: { fontSize: 14, color: "#5b6478", lineHeight: 20 },
	footnote: { fontSize: 12, color: "#5b6478", lineHeight: 18 },
});
