"use client";

import { useEffect, useRef } from "react";
import { usePathname } from "next/navigation";

/**
 * Ensures forward cross-page navigation starts cleanly at the top of the new route
 * while preserving browser scroll restoration on popstate (Back / Forward) and #hash anchors.
 */
export function RouteScrollReset() {
  const pathname = usePathname();
  const prevPathRef = useRef<string | null>(null);
  const popstateRef = useRef(false);

  useEffect(() => {
    const onPop = () => {
      popstateRef.current = true;
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    if (prevPathRef.current !== null && prevPathRef.current !== pathname) {
      if (!popstateRef.current && !window.location.hash) {
        window.scrollTo({ top: 0, left: 0, behavior: "instant" as ScrollBehavior });
      }
      popstateRef.current = false;
    }
    prevPathRef.current = pathname;
  }, [pathname]);

  return null;
}
