import type { MetadataRoute } from "next";

export const dynamic = "force-static";

const ROUTES = [
  "",
  "/how-it-works/",
  "/compare/",
  "/demo/",
  "/developers/",
  "/architecture/",
  "/gateways/",
  "/faq/",
  "/privacy/",
  "/terms/",
];

export default function sitemap(): MetadataRoute.Sitemap {
  return ROUTES.map((path) => ({
    url: `https://audren.xyz${path}`,
    changeFrequency: "weekly",
    priority: path === "" ? 1.0 : 0.8,
  }));
}
