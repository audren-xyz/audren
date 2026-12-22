"use client";

// A GET form without fields drops the query and opens the live wallet instead
// of the sandbox. Reload the current URL, including any client-only fragment.
export default function GlobalError() {
  return (
    <html lang="en">
      <body style={{ margin: 0, background: "#f4f1ea", color: "#121210", fontFamily: "system-ui, sans-serif" }}>
        <title>Reload Audren</title>
        <main style={{ maxWidth: 460, margin: "12vh auto", padding: "0 24px" }}>
          <strong style={{ color: "#184433" }}>Audren</strong>
          <h1 style={{ font: "normal 32px/1.12 Georgia, serif", margin: "16px 0 12px", textWrap: "balance" }}>This page couldn’t load.</h1>
          <p style={{ lineHeight: 1.5 }}>Check your connection and reload to return to the same page.</p>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 20, alignItems: "center", marginTop: 24 }}>
            <button
              type="button"
              onClick={() => window.location.reload()}
              style={{ font: "inherit", background: "#184433", color: "white", border: 0, borderRadius: 4, padding: "13px 24px", cursor: "pointer" }}
            >
              Reload
            </button>
            {typeof window !== "undefined" && window.history.length > 1 && (
              <button
                type="button"
                onClick={() => window.history.back()}
                style={{ font: "inherit", color: "#184433", background: "none", border: 0, padding: "13px 8px", cursor: "pointer", textDecoration: "underline" }}
              >
                Back
              </button>
            )}
          </div>
        </main>
      </body>
    </html>
  );
}
