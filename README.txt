RDesk Signaling Worker - MVP
============================

This package is an initial protocol implementation inferred from the uploaded
Flutter client files lib/signaling.dart, lib/protocol.dart and lib/app_state.dart.
The separate rdesk-signaling/docs/PROTOCOL.md was not present in the uploaded archive,
so this must be integration-tested against the complete client before real users use it.

Deploy:
1. Install Node.js LTS and Wrangler: npm install -g wrangler
2. In this folder: wrangler login
3. Run: wrangler deploy
4. Test: https://rdesk-signaling.<your-account-subdomain>.workers.dev/health
5. WebSocket URL: wss://rdesk-signaling.<your-account-subdomain>.workers.dev/ws

Important:
- This is a signaling relay only; it does not carry audio/video.
- TURN credentials are not implemented; ready/session messages currently return turn:null.
- Direct peer-to-peer WebRTC may fail on restrictive mobile/carrier/NAT networks without TURN.
- Before public release, test two Android devices, add abuse/rate limits, durable session cleanup,
  observability, privacy/retention policy, and TURN service.
- A single Durable Object is the coordination point. Load testing and architecture review are
  required before hundreds/thousands of concurrent users.
