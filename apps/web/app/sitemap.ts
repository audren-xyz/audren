import type { MetadataRoute } from 'next'

export const dynamic = 'force-static'

const ENTRIES: ReadonlyArray<{
  path: string
  changeFrequency: MetadataRoute.Sitemap[number]['changeFrequency']
  priority: number
}> = [
  { path: '', changeFrequency: 'weekly', priority: 1.0 },
  { path: 'demo/', changeFrequency: 'weekly', priority: 0.9 },
  { path: 'developers/', changeFrequency: 'weekly', priority: 0.9 },
  { path: 'gateways/', changeFrequency: 'weekly', priority: 0.9 },
  { path: 'architecture/', changeFrequency: 'monthly', priority: 0.9 },
  { path: 'compare/', changeFrequency: 'monthly', priority: 0.85 },
  { path: 'how-it-works/', changeFrequency: 'monthly', priority: 0.85 },
  { path: 'faq/', changeFrequency: 'weekly', priority: 0.85 },
  { path: 'llms.txt', changeFrequency: 'weekly', priority: 0.8 },
  { path: 'llms-full.txt', changeFrequency: 'weekly', priority: 0.8 },
  { path: 'privacy/', changeFrequency: 'monthly', priority: 0.5 },
  { path: 'terms/', changeFrequency: 'monthly', priority: 0.5 },
]

export default function sitemap(): MetadataRoute.Sitemap {
  const lastModified = new Date('2026-12-11T00:00:00Z')
  return ENTRIES.map(({ path, changeFrequency, priority }) => ({
    url: `https://audren.xyz/${path}`,
    lastModified,
    changeFrequency,
    priority,
  }))
}
