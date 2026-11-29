# CYVORA Sentinel — Product and technical plan

## Objective
An Android companion that proactively warns users when supported SMS apps post suspicious message notifications. It complements the CYVORA web platform.

## Architecture
- Android/Kotlin: notification listener, local rules, warning notifications and settings.
- Django REST API: reuse the authenticated ThreatScan engine.
- Supabase: existing identity provider and shared database.
- Existing web frontend: display Sentinel-originated scans in ThreatScan history and Command Centre.

## MVP flow
1. User sees a clear disclosure and explicitly enables Android notification access.
2. Listener accepts notifications only from supported SMS client packages.
3. Local rules analyse visible message previews. Content remains on-device in this MVP.
4. Sentinel displays a warning. It never deletes, blocks, replies to, or modifies the original SMS.

## Existing backend reuse
The existing authenticated POST /api/v1/threat-scan/analyze/ endpoint accepts scan_type=message and channel=sms, and calls the shared run_threat_scan engine. Reuse it for cloud analysis; do not create a parallel scanner.

Before enabling cloud analysis, add explicit per-user consent, a mobile source marker, idempotency keys, payload limits, dedicated throttling, sensitive-data handling and retention controls. The app must authenticate using Supabase sessions and must not embed a service-role key.

## Phases
A. Local prototype: Kotlin app, user-controlled notification access, SMS package allowlist, local-only checks and warnings.
B. Authenticated cloud analysis: Supabase Android sign-in, secure token refresh, explicit opt-in, reuse Django endpoint and persist source metadata.
C. Reliability: mobile scan history, duplicate suppression, bounded offline queue, device testing and false-positive measurement.
D. Later: share-to-CYVORA from WhatsApp, email integration through supported APIs, and call screening after separate platform and policy review.

## Acceptance criteria
- No monitoring until notification access is granted.
- Only allowlisted SMS notifications are inspected.
- Message content is not uploaded or logged.
- Suspicious samples produce a separate warning.
- OTP-only messages are not flagged merely because they contain a code.
- Revoking notification access stops monitoring.
- The app explains notification visibility limitations.
