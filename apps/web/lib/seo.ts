import type { Metadata } from 'next'

const LLMS_ALTERNATE_TYPES: NonNullable<NonNullable<Metadata['alternates']>['types']> = {
  'text/plain': [
    { url: 'https://audren.xyz/llms.txt', title: 'Audren LLM & AI Agent Index' },
    { url: 'https://audren.xyz/llms-full.txt', title: 'Audren Complete AI Agent Reference' },
  ],
  'text/markdown': [
    { url: 'https://audren.xyz/llms-full.txt', title: 'Audren Complete AI Agent Reference (Markdown)' },
  ],
}

export function pageAlternates(canonical: string): NonNullable<Metadata['alternates']> {
  return {
    canonical,
    types: LLMS_ALTERNATE_TYPES,
  }
}

export function jsonLdScript(data: Record<string, unknown>): string {
  return JSON.stringify(data).replace(/</g, '\\u003c')
}

export function breadcrumbList(
  items: ReadonlyArray<{ name: string; url: string }>,
): Record<string, unknown> {
  return {
    '@type': 'BreadcrumbList',
    itemListElement: items.map((item, idx) => ({
      '@type': 'ListItem',
      position: idx + 1,
      name: item.name,
      item: item.url,
    })),
  }
}
