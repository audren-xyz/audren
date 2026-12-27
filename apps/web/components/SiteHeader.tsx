"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowDown, ArrowRight, ArrowUpRight, Menu, X } from "lucide-react";
import { AUDREN } from "@/lib/protocol";
import { appHref, sampleHref } from "@/lib/payment-example";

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

export interface SiteNavProps {
  current?: NavSection;
  sandboxHref?: string;
  cluster?: "mainnet-beta" | "devnet";
}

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

function returnToMenuButton() {
  closeMenu();
  document.querySelector<HTMLButtonElement>('[popoverTarget="site-menu"]')?.focus({ preventScroll: true });
}

function focusMain() {
  const main = document.getElementById("main");
  main?.focus({ preventScroll: true });
  if (window.location.hash === "#main") main?.scrollIntoView({ behavior: "instant" });
}

export function SiteBrand({ home }: { home: boolean }) {
  return (
    <Link
      className="brand-mark"
      href={home ? "#main" : "/"}
      aria-label="Audren home"
      onNavigate={home ? focusMain : undefined}
    >
      <svg className="brand-glyph" viewBox="0 0 28 28" fill="none" aria-hidden="true">
        <rect width="28" height="28" rx="2" fill="#121210" />
        <path d="M14 5.5L21 21.5H17.3L14 13.7L10.7 21.5H7L14 5.5Z" fill="#F4F1EA" />
        <rect x="11.5" y="19.2" width="5" height="2" fill="#B8332A" />
      </svg>
      <span className="brand-name">Audren</span>
    </Link>
  );
}

function NavigationLinks({ current, cluster }: SiteNavProps) {
  return (
    <>
      {NAV_LINKS.map(([route, label]) => (
        <Link
          prefetch={false}
          key={route}
          onNavigate={closeMenu}
          href={`/${route}/`}
          aria-current={current === route ? "page" : undefined}
        >
          {label}
        </Link>
      ))}
      <Link
        prefetch={false}
        href={appHref("/demo/?mode=permissions", cluster)}
        onNavigate={closeMenu}
        aria-current={current === "permissions" ? "page" : undefined}
      >
        Permissions
      </Link>
    </>
  );
}

type WalletTarget = "actions" | "vault-unlock" | "seed-backup-toggle";

function jumpToWallet(id: WalletTarget) {
  const target = document.getElementById(id);
  if (!target) return;
  const selected = target.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]:enabled');
  (selected ?? target).focus({ preventScroll: true });
  target.scrollIntoView({ block: id === "actions" ? "start" : "center" });
}

export function SiteHeader({ current = "home", sandboxHref = sampleHref(), cluster, walletTarget }: SiteNavProps & {
  walletTarget?: WalletTarget;
}) {
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    if (!menuOpen) return;
    const wide = window.matchMedia("(min-width: 1051px)");
    wide.addEventListener("change", closeMenu);
    return () => wide.removeEventListener("change", closeMenu);
  }, [menuOpen]);

  return (
    <header className="site-header">
      <Link
        className="skip-link"
        href="#main"
        prefetch={false}
        onNavigate={(event) => {
          // Move the reading position without replacing a receipt fragment
          // or adding an extra history entry to the payment journey.
          const main = document.getElementById("main");
          if (!main) return;
          event.preventDefault();
          main.focus({ preventScroll: true });
          main.scrollIntoView({ behavior: "instant" });
        }}
      >
        Skip to content
      </Link>
      <div className="container header-inner">
        <SiteBrand home={current === "home"} />

        <nav className="header-nav" aria-label="Primary navigation">
          <NavigationLinks current={current} cluster={cluster} />
        </nav>

        <div className="header-actions">
          <button type="button" className="nav-toggle" popoverTarget="site-menu" aria-expanded={menuOpen} aria-controls="site-menu">
            <Menu size={16} aria-hidden="true" /> Menu
          </button>
          <a className="header-ghost-link" href={AUDREN.githubCore} target="_blank" rel="noreferrer">
            GitHub <ArrowUpRight size={13} />
          </a>
          {walletTarget ? (
            <button
              type="button"
              className="header-demo-btn is-active"
              aria-controls={walletTarget}
              onClick={() => jumpToWallet(walletTarget)}
            >
              {walletTarget === "actions" ? "Actions" : walletTarget === "vault-unlock" ? "Unlock" : "Backup"}
              <ArrowDown size={14} aria-hidden="true" />
            </button>
          ) : (
            <Link className="header-demo-btn" prefetch={false} href={appHref("/demo/", cluster)}>
              {current === "demo" || current === "permissions" ? "Wallet" : "Open App"} <ArrowRight size={14} />
            </Link>
          )}
        </div>
      </div>

      <nav
        id="site-menu"
        popover="auto"
        className="mobile-subnav"
        aria-label="Site navigation"
        onToggle={(event) => {
          const open = event.currentTarget.matches(":popover-open");
          setMenuOpen(open);
          if (open) event.currentTarget.querySelector("button")?.focus();
        }}
        onKeyDown={(event) => {
          if (event.key === "Escape" ||
            (event.key === "Tab" && event.shiftKey && event.target === event.currentTarget.querySelector("button"))) {
            event.preventDefault();
            returnToMenuButton();
          }
        }}
        onBlur={(event) => {
          if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) closeMenu();
        }}
      >
        <button className="nav-close" type="button" popoverTarget="site-menu" popoverTargetAction="hide" onClick={returnToMenuButton}>
          <X size={16} aria-hidden="true" /> Close
        </button>
        <NavigationLinks current={current} cluster={cluster} />
        <Link href={appHref(sandboxHref, cluster)} onNavigate={closeMenu}>
          Browser sandbox
        </Link>
      </nav>
    </header>
  );
}
