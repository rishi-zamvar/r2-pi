# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Delegated: Svelte, built as a static PWA on the Mac and served by the Pi (bundle target under about 100 KB). Chosen because the UI is state-heavy (live timeline, state patches, live browser view) and must stay light on an 8 GB Pi. Server-sent events for the event stream, a WebSocket for live-view frames.

## Users

One person: the owner, a university student who builds and runs a fleet of personal machines (Mac, Windows PC, Orange Pi, R2) and many personal projects. Uses R2 on the go and at a desk. Also reads short replies on Even G2 smart glasses.

## Product Purpose

R2 is a portable personal assistant on a Raspberry Pi 5 that knows the owner's mail, calendar, messages, files and accounts and acts on their behalf: researching, buying, scheduling, sending, trading, running their services. Success: the owner hands R2 their daily admin and trusts what it does because they can always see what it is doing and approve what matters.

## Positioning

A private, self-hosted assistant the owner physically carries. Claude (Opus) does the reasoning and work; real secrets never leave the device; every agent is a creature the owner raises, whose growth reflects how well it actually performs.

## Operating Context

- Screens: phone (portrait PWA), and a landscape layout that scales from a 7-inch touch display on R2 itself (about 1280x720) to an iPad or Mac. G2 glasses for short replies and approvals.
- Daily rituals: a morning brief and an evening wrap.
- Approvals arrive as push notifications and in-app cards: Approve, Deny, Take over.
- Connectivity varies: home Wi-Fi, public Wi-Fi with captive portals, R2's own hotspot, offline.

## Capabilities and Constraints

- Agents: operator (Claude), browser, privacy guard, scheduler and watchdog, local worker (gemma), plus agents the owner adds.
- Connectors planned: Gmail, Google Calendar, contacts, iMessage/SMS/Notes/Reminders via the Mac relay, WhatsApp, Signal, Telegram, Robinhood (full trading within owner-set limits), Canvas, Spotify, shipping, Actual Budget, WorkoutCoach, ClearHead, Home Assistant, the owner's music tools, and fleet monitoring.
- Robinhood: full trading within owner-set limits, every order logged and alerted.
- Secrets (keys, passwords, cards, bank numbers, government IDs) are shown only as named placeholders, never as values.
- Must work offline in a reduced mode.
- 8 GB RAM shared with the local model and a browser: the UI must be light.

## Brand Commitments

- Name: R2.
- Warm 8-bit pixel art with a cream and cocoa palette (owner-specified: "cute, pixel art, warm colours").
- Each agent is a Pokémon in a party (owner-specified): Riolu, Gastly, Charcadet, Chimchar, Eevee, with evolutions and a care/bond system; new agents or new sprites hatch from eggs. Real fan-made sprites live only on the Pi; any page hosted off the Pi uses placeholder creatures.
- Solid feedback so nothing ever looks stalled (owner-specified).

## Evidence on Hand

- Measured on R2: gemma4:e2b 9.7 to 11.2 tok/s, e4b 3.5 to 4.4 tok/s.
- Design docs: docs/superpowers/specs/2026-12-25-r2-overview.md, 2026-12-25-privacy-core-design.md.
- No real usage data yet; all screen content is sample.

## Product Principles

1. Always visible: the owner can see what every agent is doing and how long it has been at it.
2. The owner holds the keys: spending, sending, deleting and trading go through approvals or limits the owner set.
3. Trust is earned and shown: an agent's growth reflects its real track record.
4. Calm by default: R2 surfaces what needs the owner and keeps the rest one tap away.

## Accessibility & Inclusion

Readable body text (pixel fonts for display only), status never by colour alone, 44px touch targets, reduced-motion support.
