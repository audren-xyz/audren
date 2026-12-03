'use client'

import { useState } from 'react'
import Link from 'next/link'
import { ArrowLeft, ArrowRight, ChevronDown } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { CATEGORIES, FAQS, type CategoryId } from '@/lib/faq-data'
import styles from '@/components/SubpageShell.module.css'

export function FaqExperience() {
  const [cat, setCat] = useState<CategoryId>('all')
  const [openIds, setOpenIds] = useState<Set<string>>(
    () => new Set(['boundaries', 'holdings-proof', 'pause-mpc', 'quantum-readiness']),
  )

  const visible = cat === 'all' ? FAQS : FAQS.filter((f) => f.category === cat)
  const allOpen = visible.every((f) => openIds.has(f.id))

  const toggle = (id: string) => {
    setOpenIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const toggleAll = () => {
    if (allOpen) setOpenIds(new Set())
    else setOpenIds(new Set(visible.map((f) => f.id)))
  }

  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="faq" />

      <main>
        <section className={styles.hero}>
          <div className="container">
          <Link href="/" className={styles.backLink}>
            <ArrowLeft size={13} /> audren.xyz
          </Link>
          <div className={styles.heroSingle}>
            <h1>Frequently asked questions</h1>
            <p className={styles.heroLead}>
              Straight answers on what Audren hides and what it does not, how private balance proofs
              and wallet sync work, DeFi through the escrow, quantum readiness, recovery,
              authorities, and audit status.
            </p>
          </div>

          <div className={styles.heroMetaStrip}>
            <div className={styles.heroMetaCell}>
              <span className={styles.heroMetaLabel}>Real privacy set</span>
              <span className={styles.heroMetaValue}>Grows with independent pool activity, not raw TVL</span>
            </div>
            <div className={styles.heroMetaCell}>
              <span className={styles.heroMetaLabel}>Self-custodial</span>
              <span className={styles.heroMetaValue}>Spending keys never leave your browser or device</span>
            </div>
            <div className={styles.heroMetaCell}>
              <span className={styles.heroMetaLabel}>Wallets &amp; sync</span>
              <span className={styles.heroMetaValue}>Phantom, Solflare, Backpack · direct Solana RPC</span>
            </div>
            <div className={styles.heroMetaCell}>
              <span className={styles.heroMetaLabel}>Status</span>
              <span className={styles.heroMetaValue}>Apache-2.0 open source · pre-audit release</span>
            </div>
          </div>
          </div>
        </section>

        <section className={styles.section}>
          <div className="container">
          <div className={styles.faqControls}>
            <div className={styles.tabBar} style={{ marginBottom: 0, flex: 1 }} role="tablist" aria-label="FAQ categories">
              {CATEGORIES.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  role="tab"
                  aria-selected={cat === c.id}
                  onClick={() => setCat(c.id)}
                  className={`${styles.tabBtn} ${cat === c.id ? styles.tabBtnActive : ''}`}
                >
                  {c.label}
                </button>
              ))}
            </div>
            <button type="button" className={styles.faqToggleBtn} onClick={toggleAll}>
              {allOpen ? 'Collapse all' : 'Expand all'}
            </button>
          </div>

          <div className={styles.faqList}>
            {visible.map((item) => {
              const isOpen = openIds.has(item.id)
              return (
                <div key={item.id} className={styles.faqItem}>
                  <button
                    type="button"
                    className={styles.faqQ}
                    aria-expanded={isOpen}
                    aria-controls={`faq-a-${item.id}`}
                    onClick={() => toggle(item.id)}
                  >
                    <span>
                      <span className={styles.faqCatTag}>{item.catLabel}</span>
                      {item.q}
                    </span>
                    <ChevronDown
                      size={18}
                      className={styles.faqChevron}
                      data-open={isOpen ? 'true' : 'false'}
                    />
                  </button>
                  <div
                    id={`faq-a-${item.id}`}
                    className={styles.faqPanel}
                    data-open={isOpen ? 'true' : 'false'}
                    inert={!isOpen}
                  >
                    <div className={styles.faqPanelInner}>
                      <div className={styles.faqA}>{item.a}</div>
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
          </div>
        </section>

        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Want the full comparison or byte-level spec?</h2>
              <p>
                Compare Audren side-by-side against other Solana privacy approaches or read the
                cryptographic specification directly.
              </p>
            </div>
            <div className={styles.closingActions}>
              <Link href="/compare" className="btn-paper">
                Compare privacy models
              </Link>
              <Link href="/architecture" className={styles.closingLink}>
                Protocol specification <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter current="faq" />
    </div>
  )
}
