"use client";

import Link from "next/link";
import { ArrowRight, ArrowUpRight, Menu, X } from "lucide-react";
import { AUDREN } from "@/lib/protocol";

export type NavSection =
  | "home"
  | "compare"
  | "developers"
  | "gateways"
  | "how-it-works"
  | "demo"
  | "permissions"
  | "architecture"
  | "faq"
  | "privacy"
  | "terms";

const NAV_LINKS = [
  ["how-it-works", "How it works"],
  ["compare", "Compare"],
  ["developers", "Developers"],
  ["architecture", "Architecture"],
  ["gateways", "Gateways"],
  ["faq", "FAQ"],
] as const;

function closeMenu() {
  document.getElementById("site-menu")?.hidePopover?.();
}

function NavigationLinks({ current }: { current: NavSection }) {
  return (
    <>
      {NAV_LINKS.map(([route, label]) => (
        <Link
          key={route}
          onNavigate={closeMenu}
          href={`/${route}/`}
          aria-current={current === route ? "page" : undefined}
        >
          {label}
        </Link>
      ))}
      <Link
        href="/demo/?mode=permissions"
        onNavigate={closeMenu}
        aria-current={current === "permissions" ? "page" : undefined}
      >
        Permissions
      </Link>
    </>
  );
}

export function SiteHeader({ current = "home" }: { current?: NavSection }) {
  return (
    <header className="site-header">
      <div className="container header-inner">
        <Link className="brand-mark" href="/" aria-label="Audren home">
          <svg className="brand-glyph" viewBox="0 0 28 28" fill="none" aria-hidden="true">
            <rect width="28" height="28" rx="2" fill="#121210" />
            <path d="M14 5.5L21 21.5H17.3L14 13.7L10.7 21.5H7L14 5.5Z" fill="#F4F1EA" />
            <rect x="11.5" y="19.2" width="5" height="2" fill="#B8332A" />
          </svg>
          <span className="brand-name">Audren</span>
        </Link>

        <nav className="header-nav" aria-label="Primary navigation">
          <NavigationLinks current={current} />
        </nav>

        <div className="header-actions">
          <button type="button" className="nav-toggle" popoverTarget="site-menu">
            <Menu size={16} aria-hidden="true" /> Menu
          </button>
          <a className="header-ghost-link" href={AUDREN.githubCore} target="_blank" rel="noreferrer">
            GitHub <ArrowUpRight size={13} />
          </a>
          <Link
            className={`header-demo-btn ${current === "demo" ? "is-active" : ""}`}
            href="/demo/"
            aria-current={current === "demo" ? "page" : undefined}
          >
            Open App <ArrowRight size={14} />
          </Link>
        </div>
      </div>

      <nav id="site-menu" popover="auto" className="mobile-subnav" aria-label="Site navigation">
        <button className="nav-close" type="button" popoverTarget="site-menu" popoverTargetAction="hide">
          <X size={16} aria-hidden="true" /> Close
        </button>
        <NavigationLinks current={current} />
        <Link href="/demo/?mode=sandbox" onNavigate={closeMenu}>
          Browser sandbox
        </Link>
      </nav>
    </header>
  );
}
