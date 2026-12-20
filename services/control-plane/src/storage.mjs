// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

// Storage backend configuration for hosted cells. The control plane never
// receives vault plaintext or encryption keys. It only records which encrypted
// object-store prefix a tenant cell should use and enforces quota metadata.

export function resolveStorageConfig(env = process.env) {
	const backend = (env.STORAGE_BACKEND ?? "local").toLowerCase();
	if (backend === "local") {
		return { backend: "local", root: env.STORAGE_DIR || "./data/storage" };
	}
	if (backend === "s3") {
		const required = [
			"STORAGE_BUCKET",
			"STORAGE_REGION",
			"STORAGE_ACCESS_KEY_ID",
			"STORAGE_SECRET_ACCESS_KEY",
		];
		const missing = required.filter((name) => !env[name]);
		if (missing.length > 0) {
			throw new Error(`s3 storage backend is missing: ${missing.join(", ")}`);
		}
		const forcePathStyle = String(env.STORAGE_FORCE_PATH_STYLE ?? "false") === "true";
		return {
			backend: "s3",
			bucket: env.STORAGE_BUCKET,
			region: env.STORAGE_REGION,
			accessKeyId: env.STORAGE_ACCESS_KEY_ID,
			secretAccessKey: env.STORAGE_SECRET_ACCESS_KEY,
			endpoint: env.STORAGE_ENDPOINT || null,
			forcePathStyle,
		};
	}
	throw new Error(`unsupported STORAGE_BACKEND: ${backend}`);
}

/** Public (credential-free) storage description for a tenant. */
export function describeStorage(config, tenantId) {
	const prefix = `tenants/${tenantId}/`;
	if (config.backend === "local") {
		return { backend: "local", prefix, root: config.root };
	}
	return {
		backend: "s3",
		prefix,
		bucket: config.bucket,
		region: config.region,
		endpoint: config.endpoint,
		forcePathStyle: config.forcePathStyle,
	};
}
