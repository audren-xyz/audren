import type { KeyboardEvent } from 'react'

/** Move keyboard focus and activate the same tab, including across wrapped rows. */
export function selectTabWithKey(event: KeyboardEvent<HTMLButtonElement>) {
  if (event.altKey || event.ctrlKey || event.metaKey) return
  const tabs = Array.from(
    event.currentTarget.closest('[role="tablist"]')?.querySelectorAll<HTMLButtonElement>(
      'button[role="tab"]:not(:disabled)',
    ) ?? [],
  )
  const current = tabs.indexOf(event.currentTarget)
  if (current < 0) return
  let next: number
  switch (event.key) {
    case 'ArrowRight': next = (current + 1) % tabs.length; break
    case 'ArrowLeft': next = (current + tabs.length - 1) % tabs.length; break
    case 'Home': next = 0; break
    case 'End': next = tabs.length - 1; break
    default: return
  }
  event.preventDefault()
  tabs[next].focus()
  tabs[next].click()
}
