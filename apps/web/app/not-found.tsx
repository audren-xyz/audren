import Link from "next/link";
import { SiteFooter } from "@/components/SiteFooter";
import { SiteHeader } from "@/components/SiteHeader";

export default function NotFound() {
  return (
    <div className="page-shell">
      <SiteHeader />
      <main id="main" tabIndex={-1} className="container missing-page">
        <span className="mono">404</span>
        <h1>Page not found</h1>
        <p>Check the link or return to Audren. If you received a Claim Link, ask the sender for the complete link.</p>
        <div>
          <Link className="btn-ink" href="/">Go to homepage</Link>
          <Link className="btn-secondary" href="/demo/">Open app</Link>
        </div>
      </main>
      <SiteFooter />
    </div>
  );
}
