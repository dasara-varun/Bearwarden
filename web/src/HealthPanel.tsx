// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import { useMemo, useState } from "react";
import { Dialog, Spinner } from "./components";
import { Icon } from "./icons";
import type { LoginSummary, Session } from "./wasm";
import {
	analyzeHealth,
	checkBreaches,
	type HealthItem,
} from "./health";

export function HealthPanel({
	session,
	items,
	onSelect,
	onClose,
}: {
	session: Session;
	items: LoginSummary[];
	onSelect: (id: string) => void;
	onClose: () => void;
}) {
	const healthItems = useMemo<HealthItem[]>(() => {
		const result: HealthItem[] = [];
		for (const summary of items) {
			try {
				const detail = JSON.parse(session.getLogin(summary.id)) as {
					password?: string;
					username?: string;
				};
				result.push({
					id: summary.id,
					name: summary.name,
					username: detail.username ?? summary.username,
					password: detail.password ?? "",
				});
			} catch {
				// Unreadable items are shown in the vault health strip.
			}
		}
		return result;
	}, [session, items]);

	const report = useMemo(() => analyzeHealth(healthItems), [healthItems]);
	const [breachState, setBreachState] = useState<
		{ status: "idle" } | { status: "running"; done: number; total: number } | { status: "done" } | { status: "error"; message: string }
	>({ status: "idle" });
	const [breaches, setBreaches] = useState<Map<string, number> | null>(null);

	const breachedItems = useMemo(() => {
		if (!breaches) return [];
		return healthItems
			.map((item) => ({ item, count: breaches.get(item.id) ?? 0 }))
			.filter((entry) => entry.count > 0)
			.sort((left, right) => right.count - left.count);
	}, [breaches, healthItems]);

	async function runBreachCheck() {
		const unique = new Set(healthItems.map((item) => item.password).filter(Boolean)).size;
		setBreachState({ status: "running", done: 0, total: unique });
		try {
			const result = await checkBreaches(healthItems, {
				onProgress: (done, total) => setBreachState({ status: "running", done, total }),
			});
			setBreaches(result);
			setBreachState({ status: "done" });
		} catch (cause) {
			setBreachState({
				status: "error",
				message: cause instanceof Error ? cause.message : "Could not reach the breach service.",
			});
		}
	}

	function openItem(id: string) {
		onSelect(id);
		onClose();
	}

	const strongCount = report.total - report.weak.length;

	return (
		<Dialog
			title="Password health"
			description="Checks run locally on your unlocked vault."
			onClose={onClose}
			size="wide"
		>
			<div className="health-panel">
				<div className="health-summary">
					<div className="health-stat">
						<strong>{report.total}</strong>
						<span>logins</span>
					</div>
					<div className={report.weak.length ? "health-stat health-stat-warn" : "health-stat"}>
						<strong>{report.weak.length}</strong>
						<span>weak</span>
					</div>
					<div className={report.reused.length ? "health-stat health-stat-warn" : "health-stat"}>
						<strong>{report.reused.length}</strong>
						<span>reused passwords</span>
					</div>
					<div className={breaches && breachedItems.length ? "health-stat health-stat-danger" : "health-stat"}>
						<strong>{breaches ? breachedItems.length : "—"}</strong>
						<span>breached</span>
					</div>
				</div>

				{report.total === 0 ? (
					<p className="health-empty">Add a login to see password health.</p>
				) : (
					<p className="health-lead">
						<Icon name={report.weak.length === 0 ? "check" : "alert"} size={15} />{" "}
						{report.weak.length === 0
							? `All ${report.total} saved passwords pass the local strength check.`
							: `${strongCount} of ${report.total} logins pass the local strength check.`}
					</p>
				)}

				{report.weak.length > 0 ? (
					<section className="health-section">
						<h3>Weak passwords</h3>
						<ul className="health-list">
							{report.weak.map(({ item, reasons }) => (
								<li key={item.id}>
									<button type="button" className="health-item" onClick={() => openItem(item.id)}>
										<span className="health-item-name">
											{item.name}
											<span className="health-item-sub">{item.username || "No username"}</span>
										</span>
										<span className="health-item-reasons">{reasons.join(" · ")}</span>
										<Icon name="chevron-left" size={14} className="health-open" />
									</button>
								</li>
							))}
						</ul>
					</section>
				) : null}

				{report.reused.length > 0 ? (
					<section className="health-section">
						<h3>Reused passwords</h3>
						<ul className="health-list">
							{report.reused.map((group) => (
								<li key={group.items[0].id} className="health-reuse-row">
									<span className="health-reuse-count">{group.items.length}×</span>
									<span className="health-reuse-items">
										{group.items.map((item, index) => (
											<span key={item.id}>
												{index > 0 ? ", " : ""}
												<button type="button" className="health-link" onClick={() => openItem(item.id)}>
													{item.name}
												</button>
											</span>
										))}
									</span>
								</li>
							))}
						</ul>
					</section>
				) : null}

				<section className="health-section health-breach">
					<h3>Breach check</h3>
					<p className="health-breach-copy">
						Optional: checks saved passwords against Have I Been Pwned using k-anonymity. Only the
						first five characters of each password&apos;s SHA-1 hash are sent over TLS; your
						passwords never leave this browser.
					</p>
					<div className="health-breach-actions">
						<button
							type="button"
							className="btn btn-secondary btn-small"
							onClick={() => void runBreachCheck()}
							disabled={breachState.status === "running" || healthItems.length === 0}
						>
							{breachState.status === "running" ? (
								<Spinner label="Checking breaches" />
							) : (
								<Icon name="shield" size={15} />
							)}
							{breachState.status === "running"
								? `Checking… ${breachState.done}/${breachState.total}`
								: breaches
									? "Check again"
									: "Check breaches"}
						</button>
						{breachState.status === "done" && breaches ? (
							<span className="health-breach-result" role="status">
								{breachedItems.length === 0
									? "No saved password appeared in known breaches."
									: `${breachedItems.length} password${breachedItems.length === 1 ? "" : "s"} found in known breaches.`}
							</span>
						) : null}
					</div>
					{breachState.status === "error" ? (
						<p className="form-error" role="alert">
							{breachState.message}
						</p>
					) : null}
					{breaches && breachedItems.length > 0 ? (
						<ul className="health-list">
							{breachedItems.map(({ item, count }) => (
								<li key={item.id}>
									<button type="button" className="health-item health-item-danger" onClick={() => openItem(item.id)}>
										<span className="health-item-name">
											{item.name}
											<span className="health-item-sub">{item.username || "No username"}</span>
										</span>
										<span className="health-item-reasons">
											Seen {count.toLocaleString()} time{count === 1 ? "" : "s"} in breaches — change it
										</span>
										<Icon name="chevron-left" size={14} className="health-open" />
									</button>
								</li>
							))}
						</ul>
					) : null}
				</section>
			</div>
		</Dialog>
	);
}
