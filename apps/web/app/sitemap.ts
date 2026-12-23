import type { MetadataRoute } from "next";

export const dynamic = "force-static";

const LAST_MODIFIED = new Date("2026-12-23T00:00:00.000Z");

const ROUTES: Array<{ path: string; priority: number; changeFrequency: "daily" | "weekly" | "monthly" }> = [
  { path: "/", priority: 1.0, changeFrequency: "weekly" },
  { path: "/demo/", priority: 0.95, changeFrequency: "weekly" },
  { path: "/how-it-works/", priority: 0.9, changeFrequency: "weekly" },
  { path: "/architecture/", priority: 0.9, changeFrequency: "weekly" },
  { path: "/developers/", priority: 0.9, changeFrequency: "weekly" },
  { path: "/gateways/", priority: 0.85, changeFrequency: "weekly" },
  { path: "/compare/", priority: 0.85, changeFrequency: "weekly" },
  { path: "/faq/", priority: 0.8, changeFrequency: "weekly" },
  { path: "/privacy/", priority: 0.6, changeFrequency: "monthly" },
  { path: "/terms/", priority: 0.6, changeFrequency: "monthly" },
];

export default function sitemap(): MetadataRoute.Sitemap {
  return ROUTES.map(({ path, priority, changeFrequency }) => ({
    url: `https://audren.xyz${path}`,
    lastModified: LAST_MODIFIED,
    changeFrequency,
    priority,
  }));
}
