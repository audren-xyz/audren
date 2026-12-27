"use client";

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import Link from "next/link";
import { ArrowLeft, ChevronDown } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { FAQ_ENTRIES } from "@/lib/faq-data";
import s from "./SubpageShell.module.css";

export function FaqExperience() {
  const [openId, setOpenId] = useState<string>("what-is-audren");

  const anchor = useRef("");
  const clicked = useRef<HTMLButtonElement | null>(null);

  // Collapsing a long answer above the next question can move the selected
  // heading behind the sticky navigation. Leave it alone when it is in view.
  useLayoutEffect(() => {
    const question = clicked.current;
    clicked.current = null;
    if (!openId || !question || question.closest("article")?.id !== openId) return;
    const { top, bottom } = question.getBoundingClientRect();
    const header = document.querySelector(".site-header")?.getBoundingClientRect().bottom ?? 0;
    if (top < header || bottom > window.innerHeight - 80) {
      question.scrollIntoView({ block: "start" });
    }
  }, [openId]);

  useEffect(() => {
    const validIds = new Set(FAQ_ENTRIES.map((f) => f.id));
    const syncHash = () => {
      const hash = window.location.hash.replace(/^#/, "");
      if (hash && validIds.has(hash)) {
        anchor.current = hash;
        setOpenId(hash);
      }
    };
    syncHash();
    window.addEventListener("hashchange", syncHash);
    return () => window.removeEventListener("hashchange", syncHash);
  }, []);

  // Closing the previous answer moves the target after Next's initial hash scroll.
  useEffect(() => {
    if (!openId || anchor.current !== openId) return;
    const frame = requestAnimationFrame(() => {
      document.getElementById(openId)?.scrollIntoView({ block: "start" });
      anchor.current = "";
    });
    return () => cancelAnimationFrame(frame);
  }, [openId]);

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="faq" />
      <main id="main" tabIndex={-1}>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Frequently asked questions.</h1>
              <p className={s.heroLead}>
                Plain-language answers on privacy boundaries, everyday costs, device recovery, DeFi swaps, long-term
                cryptography, emergency pause limits, and optional gateways.
              </p>
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            <div className={s.faqList}>
              {FAQ_ENTRIES.map((item) => {
                const isOpen = openId === item.id;
                return (
                  <article key={item.id} id={item.id} className={s.faqItem}>
                    <button
                      type="button"
                      className={s.faqQ}
                      aria-expanded={isOpen}
                      aria-controls={`faq-panel-${item.id}`}
                      onClick={(event) => {
                        clicked.current = event.currentTarget;
                        const next = isOpen ? "" : item.id;
                        setOpenId(next);
                        const url = new URL(window.location.href);
                        url.hash = next;
                        window.history.replaceState(window.history.state, "", url);
                      }}
                    >
                      <span>
                        <span className={s.faqCatTag}>{item.category}</span> {item.q}
                      </span>
                      <ChevronDown
                        size={18}
                        className={s.faqChevron}
                        style={{ transform: isOpen ? "rotate(180deg)" : "none" }}
                        aria-hidden="true"
                      />
                    </button>
                    <div
                      id={`faq-panel-${item.id}`}
                      className={s.faqA}
                      hidden={!isOpen}
                    >
                      {item.a.split("\n\n").map((paragraph) => <p key={paragraph}>{paragraph}</p>)}
                    </div>
                  </article>
                );
              })}
            </div>
            <p className={s.editorialNote} style={{ marginTop: 24 }}>
              Looking for instruction specs, compute profiles, or cryptographic parameters?{" "}
              <Link href="/architecture/" className={s.textLink}>
                Read the full technical architecture →
              </Link>
            </p>
          </div>
        </section>
      </main>
      <SiteFooter current="faq" />
    </div>
  );
}
