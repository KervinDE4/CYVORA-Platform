# CYVORA Sentinel — Android MVP
Native Kotlin companion prototype for local SMS-notification screening.

## Current scope
- User enables Android notification access through system settings.
- Only notifications from an initial allowlist of common SMS apps are inspected.
- Visible notification text is screened locally for links, urgency, account-blocking claims, and requests for credentials or OTPs.
- A separate CYVORA warning notification appears when local rules reach the warning threshold.
- No SMS inbox reading, sending, blocking, uploading, or backend calls.

## Limitations
1. Notification access is user-granted. Content varies by SMS app, device and lock-screen privacy settings; every SMS is not guaranteed to be visible.
2. The SMS package allowlist requires real-device testing and expansion.
3. Local keyword rules are heuristics, not proof of maliciousness. False positives and false negatives are expected.
4. Supabase sign-in and backend submission are intentionally not enabled yet. Cloud analysis requires authenticated sessions, explicit opt-in, data minimisation, throttling and retention controls.
5. Google Play distribution requires policy review of notification access, prominent disclosure, privacy policy and data safety declarations.

## Build
Open this folder in Android Studio with Android SDK 35 and JDK 17. Sync Gradle, build the app module, install on a physical Android device, then enable notification access in the app.


## CI download
The GitHub Actions build publishes `app-debug.apk` as the `cyvora-sentinel-debug-apk` artifact when the current workflow completes successfully.
