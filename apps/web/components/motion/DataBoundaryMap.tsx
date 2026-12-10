'use client'

import { KeyRound, Lock } from 'lucide-react'
import { SceneCaption, SceneControls } from './SceneControls'
import { useAutoStepper, useInView } from './hooks'
import m from './motion.module.css'
import x from './SubScenes.module.css'
import { dockStyle, useDocks, usePhase } from './useDocks'

const ZONES = [
  {
    id: 'device',
    kicker: 'Stays on your device',
    title: 'Local keys & prover',
    items: [
      'Spend, nk & X-Wing viewing key derivation',
      'ChaCha20-Poly1305 memo scan',
      'BLS12-381 Groth16 Worker proving',
      'nk-pq1 AES-256-GCM IndexedDB cache',
    ],
    foot: 'Never sent in ordinary RPC, swap, or Gateway calls',
  },
  {
    id: 'infra',
    kicker: 'Infrastructure operators',
    title: 'Web host, DEXs & Gateway',
    items: [
      'Worker: IP, page reads & isolate-RAM limits',
      '6 DEX aggregators: mints, amount & escrow PDA',
      'Gateway (optional): daily-salted RAM IP limits',
      'Zero user spend keys, viewing keys, or seeds',
    ],
    foot: 'Pluggable Gateway (or zero gateway) · self-host web/RPC to split views',
  },
  {
    id: 'chain',
    kicker: 'Public Solana chain',
    title: 'On-chain visibility',
    items: [
      'Private transfer: hidden mint, amount & key',
      'Deposit / Exit: public amounts',
      'DeFi CPI & session wallets: public legs',
      'Root ring index, fee payer & timing',
    ],
    foot: 'Permanent public blockchain record',
  },
] as const

const STEPS = [
  {
    label: 'Keys stay local',
    focus: 'device',
    caption:
      'Spending and viewing keys, nk-pq1 IndexedDB cache encryption, X-Wing & self-memo decryption, and BLS12-381 Groth16 proving all run locally in your browser. Keys never leave your device.',
  },
  {
    label: 'Requests',
    focus: 'infra',
    caption:
      'To sync and quote swaps, your browser talks to the web host (forwarding ordinary Rendezvous HRW RPC reads and 6-aggregator swap routes using shared escrow PDAs) and optionally a Gateway. They see connection metadata, never your keys.',
  },
  {
    label: 'Transactions',
    focus: 'infra',
    caption:
      'A finished transaction is submitted directly via your RPC (paid by your wallet or a pre-funded one-time burner wallet) or through an optional Audren Gateway to Solana. A Gateway pays Solana fees and rent so your public wallet stays off-chain.',
  },
  {
    label: 'Public record',
    focus: 'chain',
    caption:
      'Solana keeps everything it receives forever: deposit and exit amounts, DeFi legs, fee payers, and timing. A private transfer adds sealed notes, encrypted memos, spent marks, and its proof, with no readable amounts or recipients.',
  },
] as const

const PHASE_TIMES = [350, 1350, 2400] as const

/** Three visibility zones with what actually crosses between them. */
export function DataBoundaryMap() {
  const [ref, inView] = useInView<HTMLDivElement>()
  const stepper = useAutoStepper({ count: STEPS.length, durations: 5200, active: inView })
  const step = stepper.step
  const current = STEPS[step] ?? STEPS[0]
  const phase = usePhase(`map-${stepper.cycle}`, stepper.reduced, PHASE_TIMES)
  const stageRef = useDocks<HTMLDivElement>(`${step}-${phase}`)

  let packet: { label: string; at: string; tone: 'proof' | 'public' } | null = null
  if (step === 1) packet = { label: 'page reads · IP', at: phase >= 1 ? 'infra' : 'device', tone: 'public' }
  if (step === 2) {
    packet = {
      label: 'signed tx · 192 B proof',
      at: phase >= 2 ? 'chain' : phase >= 1 ? 'infra' : 'device',
      tone: 'proof',
    }
  }

  return (
    <div ref={ref} className={x.boundary}>
      <div ref={stageRef} className={x.boundaryStage}>
        {ZONES.map((zone) => (
          <div
            key={zone.id}
            className={x.zone}
            data-zone={zone.id}
            data-focus={current.focus === zone.id ? 'true' : 'false'}
          >
            <span className={x.zoneKicker}>{zone.kicker}</span>
            <span className={x.zoneTitle}>{zone.title}</span>
            <ul className={x.zoneItems}>
              {zone.items.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
            {zone.id === 'device' ? (
              <span
                className={`${m.chip} ${x.zoneKey}`}
                data-tone="key"
                data-focus={step === 0 ? 'true' : 'false'}
                aria-hidden="true"
              >
                <KeyRound size={11} /> keys stay here <Lock size={10} />
              </span>
            ) : zone.id === 'infra' ? (
              <span className={`${m.chip} ${x.zoneKey}`} data-tone="fee" aria-hidden="true">
                network metadata only
              </span>
            ) : (
              <span className={`${m.chip} ${x.zoneKey}`} data-tone="public" aria-hidden="true">
                public ledger record
              </span>
            )}
            <span className={x.zoneFoot}>{zone.foot}</span>
            <span className={x.zoneDock} data-dock={zone.id} />
          </div>
        ))}
        {packet ? (
          <span
            key={`pkt-${step}-${stepper.cycle}`}
            className={`${m.chip} ${x.zonePacket}`}
            data-tone={packet.tone}
            style={dockStyle(packet.at)}
            aria-hidden="true"
          >
            {packet.label}
          </span>
        ) : null}
      </div>

      <SceneCaption texts={STEPS.map((s) => s.caption)} index={step} live={!stepper.playing} />

      <SceneControls
        steps={STEPS.map((s) => s.label)}
        step={step}
        playing={stepper.playing}
        running={stepper.running}
        duration={stepper.duration}
        cycle={stepper.cycle}
        onSelect={stepper.select}
        onTogglePlay={stepper.togglePlay}
        label="Data boundary walkthrough"
      />
    </div>
  )
}
