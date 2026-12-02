'use client'

import { Pause, Play } from 'lucide-react'
import { SceneCaption } from './SceneControls'
import { useAutoStepper, useInView } from './hooks'
import m from './motion.module.css'
import r from './EscrowRail.module.css'
import { dockStyle, useDocks, usePhase } from './useDocks'

export interface RailFlow {
  id: string
  tab: string
  /** The two public middle stops. */
  stops: readonly [string, string]
  stopNotes: readonly [string, string]
  /** Chip label at each of the four stops. */
  chips: readonly [string, string, string, string]
  caption: string
}

export const RAIL_FLOWS: readonly RailFlow[] = [
  {
    id: 'dex',
    tab: 'DEX swap',
    stops: ['Shared escrow', 'DEX route'],
    stopNotes: ['Executes the trade', 'Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute'],
    chips: ['private note', '100 USDC', 'SOL ≥ min out', 'private note'],
    caption:
      'Your private balance funds a shared escrow that runs the swap through live Solana liquidity, enforces your minimum output, and immediately shields what comes back in the same transaction.',
  },
  {
    id: 'lend',
    tab: 'Lending',
    stops: ['Shared escrow', 'Kamino Lending'],
    stopNotes: ['Executes the supply', 'Kamino Lending USDC'],
    chips: ['private note', '100 USDC', 'cUSDC', 'private note'],
    caption:
      'Live on Mainnet: supply shielded USDC to Kamino Lending in one transaction, hold interest-bearing cUSDC privately, and redeem back the same way.',
  },
  {
    id: 'vault',
    tab: 'Yield vault',
    stops: ['Shared escrow', 'Yield vault'],
    stopNotes: ['Executes the deposit', 'Kamino Prime USDC'],
    chips: ['private note', '100 USDC', 'vault shares', 'private note'],
    caption:
      'Live on Mainnet: deposit shielded USDC into a single-call yield vault such as Kamino Prime USDC, hold your vault shares privately, and withdraw back to USDC anytime.',
  },
  {
    id: 'stake',
    tab: 'Liquid staking',
    stops: ['Shared escrow', 'LST route'],
    stopNotes: ['Executes the trade', 'Swaps SOL for JitoSOL'],
    chips: ['private note', '2 SOL', 'JitoSOL', 'private note'],
    caption:
      'Swap shielded SOL into a liquid staking token like JitoSOL in one step, without any wallet linked to you ever holding it.',
  },
  {
    id: 'lp',
    tab: 'Perp LP',
    stops: ['Shared escrow', 'JLP route'],
    stopNotes: ['Executes the trade', 'Buys or sells JLP'],
    chips: ['private note', '100 USDC', 'JLP', 'private note'],
    caption:
      'Buy or sell pooled liquidity tokens such as Jupiter JLP in one transaction and hold them privately.',
  },
  {
    id: 'session',
    tab: 'Sessions',
    stops: ['Fresh wallet', 'Borrow or perps'],
    stopNotes: ['Funded with zero prior SOL', 'Stateful Solana DeFi'],
    chips: ['private note', '2 SOL', 'positions public', 'swept back'],
    caption:
      'For protocols that keep an open position (like borrowing or perps), fund a fresh session wallet straight from the pool with zero prior SOL, trade normally, and sweep everything back when you finish.',
  },
]

const FLOW_MS = 6200
const PHASE_TIMES = [700, 1900, 3100] as const

/**
 * One escrow primitive, many DeFi programs. The wrapper exposes
 * `data-active-flow` so sibling cards can highlight with `:has()`.
 */
export function EscrowRail() {
  const [viewRef, inView] = useInView<HTMLDivElement>()
  const stepper = useAutoStepper({ count: RAIL_FLOWS.length, durations: FLOW_MS, active: inView })
  const flow = RAIL_FLOWS[stepper.step] ?? RAIL_FLOWS[0]
  const phase = usePhase(`${flow.id}-${stepper.cycle}`, stepper.reduced, PHASE_TIMES)
  const stageRef = useDocks<HTMLDivElement>(`${flow.id}-${phase}`)

  return (
    <div ref={viewRef} className={r.wrap} data-active-flow={flow.id}>
      <div className={r.head}>
        <button
          type="button"
          className={m.playBtn}
          onClick={stepper.togglePlay}
          aria-label={stepper.playing ? 'Pause DeFi walkthrough' : 'Play DeFi walkthrough'}
        >
          {stepper.playing ? <Pause size={13} aria-hidden="true" /> : <Play size={13} aria-hidden="true" />}
        </button>
        <div className={r.tabs} role="group" aria-label="DeFi flows through the escrow">
          {RAIL_FLOWS.map((f, idx) => (
            <button
              key={f.id}
              type="button"
              aria-pressed={idx === stepper.step}
              className={r.tab}
              data-selected={idx === stepper.step ? 'true' : 'false'}
              onClick={() => stepper.select(idx)}
            >
              {f.tab}
            </button>
          ))}
        </div>
      </div>

      <div className={r.scene}>
        <div ref={stageRef} className={r.stage} data-flow={flow.id} aria-hidden="true">
          <div className={r.privateBand} data-side="start">
            <span className={r.bandLabel}>Private</span>
          </div>
          <div className={r.publicBand}>
            <span className={r.bandLabel}>Public on Solana</span>
          </div>
          <div className={r.privateBand} data-side="end">
            <span className={r.bandLabel}>Private</span>
          </div>

          {[
            { title: 'Shared pool', note: 'Your sealed note' },
            { title: flow.stops[0], note: flow.stopNotes[0] },
            { title: flow.stops[1], note: flow.stopNotes[1] },
            {
              title: 'Shared pool',
              note: flow.id === 'session' ? 'Public deposit → private note' : 'Reshielded as private note',
            },
          ].map((node, idx) => (
            <div
              key={idx}
              className={r.node}
              data-idx={idx}
              data-reached={phase >= idx ? 'true' : 'false'}
            >
              <span className={r.nodeIdx}>{idx + 1}</span>
              <span className={r.nodeTitle}>{node.title}</span>
              <span className={r.nodeNote}>{node.note}</span>
              <span className={r.dock} data-dock={`n${idx}`} />
            </div>
          ))}

          <span
            className={`${m.chip} ${r.chip}`}
            data-tone={phase === 0 || phase === 3 ? 'sealed' : 'public'}
            style={dockStyle(`n${phase}`)}
          >
            <span key={flow.chips[phase]} className={r.chipLabel}>
              {flow.chips[phase]}
            </span>
          </span>
        </div>
      </div>

      <SceneCaption
        className={r.caption}
        texts={RAIL_FLOWS.map((f) => f.caption)}
        index={stepper.step}
        live={!stepper.playing}
      />
    </div>
  )
}
