// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// End-to-end checks for the Wasm boundary. These run the real Rust core in
// Node, so they cover serialization, KDF, item envelopes, import/export, and
// tamper handling exactly as the browser will.

"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");

const wasm = require(path.join(__dirname, "..", "target", "wasm-node", "bearwarden_wasm.js"));

const PASSWORD = "correct horse battery staple";
let checks = 0;
function check(name, fn) {
	fn();
	checks += 1;
	console.log(`ok ${checks} - ${name}`);
}

check("creates a v1 vault document", () => {
	const store = wasm.createVault(PASSWORD, true);
	const meta = JSON.parse(wasm.vaultMeta(store));
	assert.equal(meta.format, 2);
	assert.equal(meta.storeVersion, 1);
	assert.equal(meta.items, 0);
	assert.ok(store.includes('"wrapped_account_key"'));
	assert.ok(!store.includes(PASSWORD));
});

check("rejects a short master password", () => {
	assert.throws(() => wasm.createVault("short", true), /at least 12/);
});

check("rejects a wrong password", () => {
	const store = wasm.createVault(PASSWORD, true);
	assert.throws(() => wasm.unlockVault(store, "wrong password 123"), /decrypt|authentication|password/i);
});

check("adds, lists, reads, renames, and removes a login", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const id = session.addLogin(
		"GitHub",
		"octocat",
		"s3cret-value",
		"https://github.com",
		"work account",
		"JBSWY3DPEHPK3PXP",
	);
	const persisted = session.storeJson();
	assert.ok(!persisted.includes("s3cret-value"));
	assert.ok(!persisted.includes("octocat"));

	const reopened = wasm.unlockVault(persisted, PASSWORD);
	const rows = JSON.parse(reopened.list());
	assert.equal(rows.length, 1);
	assert.equal(rows[0].id, id);
	assert.equal(rows[0].name, "GitHub");
	assert.equal(rows[0].hasTotp, true);
	assert.equal(rows[0].hasPassword, true);
	assert.equal(reopened.getField(id, "username"), "octocat");
	assert.equal(reopened.getField(id, "password"), "s3cret-value");
	assert.equal(JSON.parse(reopened.getLogin(id)).notes, "work account");

	reopened.renameLogin(id, "GitHub Work");
	assert.equal(JSON.parse(reopened.list())[0].name, "GitHub Work");
	assert.equal(JSON.parse(reopened.getLogin(id)).name, "GitHub Work");

	const afterRename = wasm.unlockVault(reopened.storeJson(), PASSWORD);
	assert.equal(JSON.parse(afterRename.getLogin(id)).name, "GitHub Work");

	reopened.remove(id);
	assert.equal(JSON.parse(reopened.list()).length, 0);
	assert.equal(JSON.parse(reopened.health()).total, 0);
});

check("binds ciphertext to the item context", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const id = session.addLogin("Bank", "alice", "pw", "", "", "");
	const document = JSON.parse(session.storeJson());
	document.items[0].id = "moved-item";
	const moved = JSON.stringify(document);
	const reopened = wasm.unlockVault(moved, PASSWORD);
	assert.equal(JSON.parse(reopened.list()).length, 0);
	assert.equal(JSON.parse(reopened.health()).unreadable, 1);
	assert.throws(() => reopened.getLogin("moved-item"));
	assert.equal(id, session.list() && JSON.parse(session.list())[0].id);
});

check("detects tampered item ciphertext", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	session.addLogin("Bank", "alice", "pw", "", "", "");
	const document = JSON.parse(session.storeJson());
	const ciphertext = document.items[0].envelope.payload.ciphertext;
	document.items[0].envelope.payload.ciphertext = "AAAA" + ciphertext.slice(4);
	const reopened = wasm.unlockVault(JSON.stringify(document), PASSWORD);
	assert.equal(JSON.parse(reopened.list()).length, 0);
	assert.equal(JSON.parse(reopened.health()).unreadable, 1);
});

check("imports Bitwarden JSON and skips secure notes", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const payload = JSON.stringify({
		encrypted: false,
		items: [
			{
				type: 1,
				name: "Mail",
				login: { username: "alice", password: "p", uris: [{ uri: "https://mail.example" }] },
			},
			{ type: 2, name: "Note" },
		],
	});
	const report = JSON.parse(session.import("bitwarden", payload, false));
	assert.deepEqual(report, { added: 1, skipped: 1 });
	const rows = JSON.parse(session.list());
	assert.equal(rows[0].name, "Mail");
	assert.equal(rows[0].url, "https://mail.example");
});

check("skip_existing is idempotent", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const csv = "name,username,password\nBank,alice,pw\n";
	assert.equal(JSON.parse(session.import("csv", csv, true)).added, 1);
	assert.deepEqual(JSON.parse(session.import("csv", csv, true)), { added: 0, skipped: 1 });
	assert.equal(JSON.parse(session.list()).length, 1);
});

check("exports Bitwarden JSON that imports back", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	session.addLogin("Mail", "alice", "pw", "https://mail.example", "note", "");
	const exported = session.export("bitwarden");
	assert.ok(exported.includes('"encrypted": false'));
	const target = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const report = JSON.parse(target.import("bitwarden", exported, false));
	assert.equal(report.added, 1);
	assert.equal(JSON.parse(target.list())[0].name, "Mail");
});

check("rejects an encrypted Bitwarden export", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	assert.throws(() => session.import("bitwarden", '{"encrypted":true,"items":[]}', false), /decrypt/i);
});

check("generates passwords and passphrases", () => {
	const password = wasm.generatePassword(24);
	assert.equal(password.length, 24);
	assert.match(password, /[A-Z]/);
	assert.match(password, /[a-z]/);
	assert.match(password, /[0-9]/);
	assert.match(password, /[^A-Za-z0-9]/);
	assert.notEqual(wasm.generatePassword(24), password);

	const phrase = wasm.generatePassphrase(10);
	assert.equal(phrase.split("-").length, 10);
	assert.equal(wasm.generatePassphrase(1).split("-").length, 10);
});

check("computes TOTP codes from an otpauth URI", () => {
	const plain = JSON.parse(
		wasm.totpCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59),
	);
	assert.equal(plain.code, "287082");
	assert.equal(plain.period, 30);
	assert.equal(plain.remaining, 1);

	const uri = JSON.parse(
		wasm.totpCode(
			"otpauth://totp/Bearwarden:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA1",
			59,
		),
	);
	assert.equal(uri.code, "84755224");
	assert.equal(uri.digits, 8);
	assert.equal(uri.period, 60);
	assert.equal(uri.remaining, 1);
	assert.throws(() => wasm.totpCode("otpauth://hotp/x?secret=MZXW6", 59));
});

check("exposes the public identity only", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const identity = session.identity();
	assert.ok(identity.includes("ml_dsa_signature"));
	assert.ok(identity.includes("ed25519"));
	assert.ok(!identity.includes("secret"));
});

check("shares an item through an org key and portable bundle", () => {
	const alice = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const bob = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const itemId = alice.addLogin("Team bank", "alice", "shared-secret", "", "", "");
	const bobIdentity = bob.identityPublic();
	assert.ok(bobIdentity.includes("ml_kem"));
	assert.ok(!bobIdentity.includes("seed"));

	const orgId = alice.createOrgKey(JSON.stringify([JSON.parse(bobIdentity)]));
	assert.equal(orgId.length, 32);
	const orgKeys = JSON.parse(alice.listOrgKeys());
	assert.equal(orgKeys.length, 1);
	assert.equal(orgKeys[0].id, orgId);
	assert.equal(orgKeys[0].memberCount, 1);
	assert.equal(orgKeys[0].members[0].x25519, JSON.parse(bobIdentity).x25519);

	const sharedId = alice.shareItem(itemId, orgId);
	assert.equal(alice.listSharedItems().includes(sharedId), true);
	// Sharing again updates in place.
	assert.equal(alice.shareItem(itemId, orgId), sharedId);
	assert.equal(JSON.parse(alice.listSharedItems()).length, 1);
	assert.equal(JSON.parse(alice.decryptSharedItem(sharedId)).password, "shared-secret");

	const bundle = alice.exportShareBundle(sharedId);
	assert.ok(!bundle.includes("shared-secret"));
	assert.ok(!bundle.includes("alice"));
	// Bob imports the encrypted bundle and decrypts with his identity.
	const bobStore = wasm.importShareBundle(bob.storeJson(), bundle);
	const bobReloaded = wasm.unlockVault(bobStore, PASSWORD);
	const plain = JSON.parse(bobReloaded.decryptSharedItem(sharedId));
	assert.equal(plain.name, "Team bank");
	assert.equal(plain.username, "alice");
	assert.equal(plain.password, "shared-secret");

	// A third vault that is not a member cannot decrypt.
	const carol = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const carolReloaded = wasm.unlockVault(
		wasm.importShareBundle(carol.storeJson(), bundle),
		PASSWORD,
	);
	assert.throws(() => carolReloaded.decryptSharedItem(sharedId));
	alice.unshareItem(sharedId);
	assert.equal(JSON.parse(alice.listSharedItems()).length, 0);
});

check("stores, rotates, and changes the master password", () => {
	const store = wasm.createVault(PASSWORD, true);
	const session = wasm.unlockVault(store, PASSWORD);
	const id = session.addLogin("Mail", "alice", "pw", "", "", "");
	const saved = session.storeJson();
	const changed = wasm.changePassword(saved, PASSWORD, "new correct horse staple 2", 8192, 1, 1);
	assert.throws(() => wasm.unlockVault(changed, PASSWORD));
	const reopened = wasm.unlockVault(changed, "new correct horse staple 2");
	assert.equal(JSON.parse(reopened.list())[0].id, id);
	assert.equal(JSON.parse(reopened.getLogin(id)).password, "pw");
	assert.throws(() => wasm.rotateAccountKey(saved, "wrong password 123"));
	const rotated = wasm.rotateAccountKey(saved, PASSWORD);
	const reopenedRotated = wasm.unlockVault(rotated, PASSWORD);
	assert.equal(JSON.parse(reopenedRotated.getLogin(id)).password, "pw");
});

check("derives server auth hash and registration keys", () => {
	const store = wasm.createVault(PASSWORD, true);
	const hash = wasm.authHash(PASSWORD, "Alice@Example.com", 1000);
	assert.equal(hash.length, 44);
	assert.equal(hash, wasm.authHash(PASSWORD, "alice@example.com", 1000));
	assert.notEqual(hash, wasm.authHash(PASSWORD, "bob@example.com", 1000));
	assert.throws(() => wasm.authHash(PASSWORD, "a@example.com", 0));
	const keys = JSON.parse(wasm.registrationKeys(store));
	assert.ok(keys.key.startsWith("bw2."));
	assert.ok(keys.publicKey.length > 100);
	assert.ok(keys.wrappedPrivateKey.length > 20);
});

check("joins a fresh device from an account key envelope", () => {
	const original = wasm.createVault(PASSWORD, true);
	const originalSession = wasm.unlockVault(original, PASSWORD);
	const itemId = originalSession.addLogin("Joined", "alice", "joined-secret", "", "", "");
	const keys = JSON.parse(wasm.registrationKeys(originalSession.storeJson()));
	// The registered device rebinds to the server profile id before uploading.
	originalSession.rebindOwner("server-profile-1");
	const blob = originalSession.blobForItem(itemId);

	const joined = wasm.vaultFromAccountKey(keys.key, "server-profile-1");
	const meta = JSON.parse(wasm.vaultMeta(joined));
	assert.equal(meta.items, 0);
	assert.equal(meta.ownerId, "server-profile-1");
	const session = wasm.unlockVault(joined, PASSWORD);
	assert.equal(session.ownerId(), "server-profile-1");
	assert.equal(JSON.parse(session.list()).length, 0);
	assert.throws(() => wasm.unlockVault(joined, "wrong password 123"));
	const pull = JSON.parse(session.pullCiphers(JSON.stringify([{ id: "c1", type: 1, data: blob }])));
	assert.equal(pull.added, 1);
	assert.deepEqual(pull.failed, []);
	assert.equal(JSON.parse(session.getLogin(itemId)).password, "joined-secret");
	// A blob encrypted for another owner still fails closed.
	const otherOwner = wasm.vaultFromAccountKey(keys.key, "other-owner");
	const otherSession = wasm.unlockVault(otherOwner, PASSWORD);
	const cross = JSON.parse(otherSession.pullCiphers(JSON.stringify([{ id: "c1", type: 1, data: blob }])));
	assert.equal(cross.added, 0);
	assert.equal(cross.failed.length, 1);
	// Classic or malformed account keys are rejected.
	assert.throws(() => wasm.vaultFromAccountKey("2.abc|def|", "owner"));
	assert.throws(() => wasm.vaultFromAccountKey(keys.key, " "));
});

check("produces and merges v2 cipher blobs with AAD binding", () => {
	const session = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const id = session.addLogin("GitHub", "octocat", "s3cret", "https://github.com", "", "");
	const blobText = session.blobForItem(id);
	const blob = JSON.parse(blobText);
	assert.equal(blob.format_version, 2);
	assert.equal(blob.id, id);
	assert.equal(blob.kind, "login");
	assert.ok(!blobText.includes("s3cret"));
	assert.ok(!blobText.includes("octocat"));

	// Pulling our own active cipher reports it as already present and maps ids.
	const pull = JSON.parse(
		session.pullCiphers(JSON.stringify([{ id: "server-1", type: 1, data: blobText }])),
	);
	assert.equal(pull.added, 0);
	assert.equal(pull.present, 1);
	assert.deepEqual(pull.failed, []);
	assert.deepEqual(pull.items, [{ id, serverId: "server-1" }]);

	// A tampered cipher is reported as failed rather than crashing.
	const tampered = blobText.replace(/"ciphertext":"[^"]+"/, '"ciphertext":"AAAA"');
	const bad = JSON.parse(
		session.pullCiphers(JSON.stringify([{ id: "server-2", type: 1, data: tampered }])),
	);
	assert.equal(bad.added, 0);
	assert.equal(bad.failed.length, 1);
	assert.equal(bad.failed[0].serverId, "server-2");

	// Re-binding changes the owner and keeps items readable under the new owner.
	const newOwner = "11111111-1111-4111-8111-111111111111";
	session.rebindOwner(newOwner);
	assert.equal(session.ownerId(), newOwner);
	const rebound = wasm.unlockVault(session.storeJson(), PASSWORD);
	assert.equal(JSON.parse(rebound.getLogin(id)).password, "s3cret");

	// Cross-vault pulls fail closed because the AAD owner differs.
	const other = wasm.unlockVault(wasm.createVault(PASSWORD, true), PASSWORD);
	const cross = JSON.parse(
		other.pullCiphers(JSON.stringify([{ id: "server-1", type: 1, data: blobText }])),
	);
	assert.equal(cross.added, 0);
	assert.equal(cross.failed.length, 1);
});

check("creates and claims an emergency-access grant after the delay", () => {
	const ownerStore = wasm.createVault(PASSWORD, true);
	const contactStore = wasm.createVault("contact password 12345", true);
	const contact = wasm.unlockVault(contactStore, "contact password 12345");
	const grant = wasm.createEmergencyGrant(
		ownerStore,
		PASSWORD,
		contact.identityPublic(),
		24,
		1_700_000_000,
	);
	assert.ok(grant.includes("wrapped_grant_key"));
	assert.ok(!grant.includes("account_key"));
	// Too early is rejected.
	assert.throws(
		() => wasm.claimEmergencyGrant(grant, contactStore, "contact password 12345", 1_700_000_000 + 23 * 3600),
		/not available/,
	);
	const payload = JSON.parse(
		wasm.claimEmergencyGrant(grant, contactStore, "contact password 12345", 1_700_000_000 + 24 * 3600),
	);
	assert.equal(typeof payload.account_key, "string");
	assert.ok(payload.owner_envelope && payload.owner_envelope.identity);
	// A different contact cannot claim.
	const otherStore = wasm.createVault("other password 123456", true);
	assert.throws(
		() => wasm.claimEmergencyGrant(grant, otherStore, "other password 123456", 1_800_000_000),
	);
});

console.log(`\nWASM smoke: ${checks} checks passed.`);
