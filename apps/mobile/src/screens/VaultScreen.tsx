// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import React, { useRef, useState } from "react";
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";
import { nativeCore, parseRows, type LoginRow, type NativeVault } from "../native/bearwarden";

/**
 * Vault tab: create/unlock a local vault and browse logins.
 *
 * Persistence is delegated to the platform secure storage module
 * (`bearwarden.vault` in Keychain/Keystore-backed storage once wired); this
 * scaffold keeps the encrypted document in memory so the screen is reviewable
 * without native modules linked.
 */
export function VaultScreen() {
	const [password, setPassword] = useState("");
	const [query, setQuery] = useState("");
	const [rows, setRows] = useState<LoginRow[]>([]);
	const [locked, setLocked] = useState(true);
	const [error, setError] = useState<string | null>(null);
	const [selected, setSelected] = useState<LoginRow | null>(null);
	const vaultRef = useRef<NativeVault | null>(null);

	function unlock(existing: boolean) {
		try {
			const store = existing ? null : nativeCore.createVault(password, true);
			if (!store) {
				setError("Import an encrypted vault backup to unlock an existing vault.");
				return;
			}
			const vault = nativeCore.unlockVault(store, password);
			vaultRef.current = vault;
			setRows(parseRows(vault.listLogins()));
			setLocked(false);
			setError(null);
			setPassword("");
		} catch (cause) {
			setError(cause instanceof Error ? cause.message : "Could not unlock.");
		}
	}

	function lock() {
		vaultRef.current?.lock();
		vaultRef.current = null;
		setRows([]);
		setSelected(null);
		setLocked(true);
	}

	if (locked) {
		return (
			<View style={styles.center}>
				<Text style={styles.title}>Bearwarden</Text>
				<Text style={styles.subtitle}>Zero-knowledge, post-quantum vault</Text>
				<TextInput
					style={styles.input}
					placeholder="Master password"
					secureTextEntry
					value={password}
					onChangeText={setPassword}
					autoCapitalize="none"
					autoCorrect={false}
				/>
				<Pressable style={styles.button} onPress={() => unlock(false)}>
					<Text style={styles.buttonText}>Create local vault</Text>
				</Pressable>
				{error ? <Text style={styles.error}>{error}</Text> : null}
			</View>
		);
	}

	const needle = query.trim().toLowerCase();
	const visible = needle
		? rows.filter((row) =>
				[row.name, row.username, row.url].some((value) => value.toLowerCase().includes(needle)),
			)
		: rows;

	return (
		<View style={styles.root}>
			<View style={styles.header}>
				<Text style={styles.title}>Vault</Text>
				<Pressable onPress={lock}>
					<Text style={styles.link}>Lock</Text>
				</Pressable>
			</View>
			<TextInput
				style={styles.input}
				placeholder="Search vault"
				value={query}
				onChangeText={setQuery}
			/>
			<ScrollView>
				{visible.length === 0 ? (
					<Text style={styles.empty}>No logins match.</Text>
				) : (
					visible.map((row) => (
						<Pressable key={row.id} style={styles.row} onPress={() => setSelected(row)}>
							<Text style={styles.rowName}>{row.name}</Text>
							<Text style={styles.rowSub}>{row.username || "No username"}</Text>
						</Pressable>
					))
				)}
			</ScrollView>
			{selected ? (
				<View style={styles.selection}>
					<Text style={styles.rowName}>{selected.name}</Text>
					<Text style={styles.rowSub}>{selected.url || "No website"}</Text>
					<Pressable onPress={() => setSelected(null)}>
						<Text style={styles.link}>Close</Text>
					</Pressable>
				</View>
			) : null}
		</View>
	);
}

const styles = StyleSheet.create({
	root: { flex: 1, padding: 16, gap: 12 },
	center: { flex: 1, justifyContent: "center", padding: 24, gap: 12 },
	header: { flexDirection: "row", alignItems: "center", justifyContent: "space-between" },
	title: { fontSize: 24, fontWeight: "700", color: "#101828" },
	subtitle: { fontSize: 14, color: "#5b6478" },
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
	link: { color: "#1d67d7", fontWeight: "600" },
	error: { color: "#b42318" },
	empty: { color: "#5b6478", padding: 16, textAlign: "center" },
	row: {
		paddingVertical: 12,
		borderBottomWidth: StyleSheet.hairlineWidth,
		borderBottomColor: "#d5dbe8",
	},
	rowName: { fontSize: 15, fontWeight: "600", color: "#101828" },
	rowSub: { fontSize: 12, color: "#5b6478" },
	selection: { padding: 12, backgroundColor: "#eef3fd", borderRadius: 10, gap: 4 },
});
