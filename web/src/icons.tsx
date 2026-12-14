// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

import type { JSX } from "react";

export type IconName =
	| "shield"
	| "shield-check"
	| "lock"
	| "search"
	| "plus"
	| "copy"
	| "eye"
	| "eye-off"
	| "edit"
	| "trash"
	| "settings"
	| "key"
	| "sun"
	| "moon"
	| "globe"
	| "clock"
	| "x"
	| "check"
	| "alert"
	| "download"
	| "upload"
	| "chevron-left"
	| "refresh"
	| "external"
	| "menu"
	| "sparkles"
	| "database";

const paths: Record<IconName, JSX.Element> = {
	shield: <path d="M12 3l7 2.6v5.7c0 4.4-2.9 7.6-7 9.7-4.1-2.1-7-5.3-7-9.7V5.6z" />,
	"shield-check": (
		<>
			<path d="M12 3l7 2.6v5.7c0 4.4-2.9 7.6-7 9.7-4.1-2.1-7-5.3-7-9.7V5.6z" />
			<path d="M8.8 12.2l2.2 2.2 4.4-4.6" />
		</>
	),
	lock: (
		<>
			<rect x="4.5" y="10.5" width="15" height="10" rx="2.2" />
			<path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" />
		</>
	),
	search: (
		<>
			<circle cx="11" cy="11" r="6.5" />
			<path d="M16 16l4.5 4.5" />
		</>
	),
	plus: <path d="M12 5v14M5 12h14" />,
	copy: (
		<>
			<rect x="9" y="9" width="11" height="11" rx="2" />
			<path d="M5 15V6a2 2 0 0 1 2-2h9" />
		</>
	),
	eye: (
		<>
			<path d="M2.5 12S6 5.8 12 5.8 21.5 12 21.5 12 18 18.2 12 18.2 2.5 12 2.5 12z" />
			<circle cx="12" cy="12" r="2.8" />
		</>
	),
	"eye-off": (
		<>
			<path d="M4 4l16 16" />
			<path d="M9.9 5.2A9.8 9.8 0 0 1 12 5c6 0 9.5 7 9.5 7a16 16 0 0 1-3.2 4.1" />
			<path d="M6.3 6.8A16.4 16.4 0 0 0 2.5 12S6 19 12 19a9.7 9.7 0 0 0 4.3-1" />
			<path d="M10.2 10.2a2.8 2.8 0 0 0 3.7 3.9" />
		</>
	),
	edit: (
		<>
			<path d="M4 20h4l10.5-10.5a2.1 2.1 0 0 0-3-3L5 17z" />
			<path d="M13.5 6.5l3 3" />
		</>
	),
	trash: (
		<>
			<path d="M4 7h16M9 7V5h6v2M6.5 7l.8 12a1.6 1.6 0 0 0 1.6 1.5h6.2a1.6 1.6 0 0 0 1.6-1.5l.8-12" />
			<path d="M10 11v6M14 11v6" />
		</>
	),
	settings: (
		<>
			<path d="M4 7h10M18 7h2M4 17h2M10 17h10" />
			<circle cx="16" cy="7" r="2" />
			<circle cx="8" cy="17" r="2" />
		</>
	),
	key: (
		<>
			<circle cx="8" cy="8" r="4" />
			<path d="M11 11l8.5 8.5M16 16l2-2M18.5 18.5l2-2" />
		</>
	),
	sun: (
		<>
			<circle cx="12" cy="12" r="4" />
			<path d="M12 2v2M12 20v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M2 12h2M20 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4" />
		</>
	),
	moon: <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z" />,
	globe: (
		<>
			<circle cx="12" cy="12" r="8.5" />
			<path d="M3.5 12h17M12 3.5c2.4 2.4 3.6 5.4 3.6 8.5S14.4 18.1 12 20.5c-2.4-2.4-3.6-5.4-3.6-8.5S9.6 5.9 12 3.5z" />
		</>
	),
	clock: (
		<>
			<circle cx="12" cy="12" r="8.5" />
			<path d="M12 7v5.2l3.2 2" />
		</>
	),
	x: <path d="M6 6l12 12M18 6L6 18" />,
	check: <path d="M5 12.5l4.5 4.5L19 7" />,
	alert: (
		<>
			<path d="M12 3.8L21 19H3z" />
			<path d="M12 9.5v4.2M12 16.7v.1" />
		</>
	),
	download: (
		<>
			<path d="M12 4v11M7.5 10.5L12 15l4.5-4.5" />
			<path d="M4 19h16" />
		</>
	),
	upload: (
		<>
			<path d="M12 16V5M7.5 9.5L12 5l4.5 4.5" />
			<path d="M4 19h16" />
		</>
	),
	"chevron-left": <path d="M15 5l-7 7 7 7" />,
	refresh: (
		<>
			<path d="M20 11a8 8 0 1 0-2.3 6.3" />
			<path d="M20 4v7h-7" />
		</>
	),
	external: (
		<>
			<path d="M14 4h6v6" />
			<path d="M20 4l-9 9" />
			<path d="M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4" />
		</>
	),
	menu: <path d="M4 7h16M4 12h16M4 17h16" />,
	sparkles: (
		<>
			<path d="M12 3l1.5 4.5L18 9l-4.5 1.5L12 15l-1.5-4.5L6 9l4.5-1.5z" />
			<path d="M18.5 15l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z" />
		</>
	),
	database: (
		<>
			<ellipse cx="12" cy="6" rx="7.5" ry="3" />
			<path d="M4.5 6v6c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V6" />
			<path d="M4.5 12v6c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3v-6" />
		</>
	),
};

export function Icon({
	name,
	size = 18,
	className,
	strokeWidth = 1.8,
}: {
	name: IconName;
	size?: number;
	className?: string;
	strokeWidth?: number;
}) {
	return (
		<svg
			className={className}
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke="currentColor"
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
			aria-hidden="true"
			focusable="false"
		>
			{paths[name]}
		</svg>
	);
}
