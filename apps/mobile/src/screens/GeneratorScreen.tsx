// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import React, { useState } from "react";
import { Pressable, StyleSheet, Text, TextInput, View } from "react-native";
import { nativeCore } from "../native/bearwarden";

export function GeneratorScreen() {
	const [length, setLength] = useState("20");
	const [password, setPassword] = useState("");
	const [error, setError] = useState<string | null>(null);

	function generate() {
		try {
			const size = Math.min(64, Math.max(12, Number.parseInt(length, 10) || 20));
			setPassword(nativeCore.generatePassword(size));
			setError(null);
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Generator unavailable.");
		}
	}

	return (
		<View style={styles.root}>
			<Text style={styles.title}>Generator</Text>
			<Text style={styles.label}>Length (12–64)</Text>
			<TextInput
				style={styles.input}
				keyboardType="number-pad"
				value={length}
				onChangeText={setLength}
			/>
			<Pressable style={styles.button} onPress={generate}>
				<Text style={styles.buttonText}>Generate password</Text>
			</Pressable>
			{password ? (
				<View style={styles.result}>
					<Text selectable style={styles.password}>
						{password}
					</Text>
				</View>
			) : null}
			{error ? <Text style={styles.error}>{error}</Text> : null}
			<Text style={styles.hint}>
				Passwords are generated on-device with the OS secure RNG through the shared Rust core.
			</Text>
		</View>
	);
}

const styles = StyleSheet.create({
	root: { flex: 1, padding: 16, gap: 12 },
	title: { fontSize: 24, fontWeight: "700", color: "#101828" },
	label: { fontSize: 13, fontWeight: "600", color: "#5b6478" },
	input: {
		borderWidth: 1,
		borderColor: "#d5dbe8",
		borderRadius: 10,
		paddingHorizontal: 12,
		paddingVertical: 10,
		backgroundColor: "#fff",
	},
	button: {
		backgroundColor: "#1d67d7",
		borderRadius: 10,
		paddingVertical: 12,
		alignItems: "center",
	},
	buttonText: { color: "#fff", fontWeight: "700" },
	result: { backgroundColor: "#eef3fd", borderRadius: 10, padding: 14 },
	password: { fontSize: 16, fontWeight: "600", color: "#101828" },
	error: { color: "#b42318" },
	hint: { fontSize: 12, color: "#5b6478", lineHeight: 18 },
});
