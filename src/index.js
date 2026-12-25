/**
 * RDesk signaling worker (Cloudflare Workers + Durable Objects)
 *
 * WebSocket lifecycle:
 * - /ws accepts WebSocket upgrades only.
 * - Server sends a one-time challenge.
 * - Client authenticates with its Ed25519 identity.
 * - Socket becomes online only after authentication.
 * - New authenticated connections replace older connections.
 *
 * This worker relays signaling messages only.
 * It does not relay WebRTC media.
 */

const MAX_MESSAGE_BYTES = 256 * 1024;
const MAX_SDP_CHARS = 192 * 1024;
const PAIR_CODE_TTL_MS = 5 * 60_000;
const PAIR_PENDING_TTL_MS = 2 * 60_000;
const PENDING_SESSION_TTL_MS = 90_000;
const ACTIVE_SESSION_TTL_MS = 4 * 60 * 60_000;
const MAX_PAIR_ATTEMPTS = 5;

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return json({
        ok: true,
        service: "rdesk-signaling",
        version: 4,
      });
    }

    if (url.pathname === "/app-config") {
      return json(getAppConfig(env));
    }

    if (url.pathname === "/presence/ping" || url.pathname === "/presence") {
      const id = env.RDESK_HUB.idFromName("global");
      return env.RDESK_HUB.get(id).fetch(request);
    }

    if (url.pathname === "/ws") {
      if (request.method !== "GET") {
        return json({ error: "method_not_allowed" }, 405);
      }
      if (
        request.headers.get("Upgrade")?.toLowerCase() !== "websocket"
      ) {
        return json(
          { error: "websocket_upgrade_required" },
          426
        );
      }

      const id = env.RDESK_HUB.idFromName("global");
      return env.RDESK_HUB.get(id).fetch(request);
    }

    return json({
      service: "rdesk-signaling",
      endpoints: ["/health", "/app-config", "/presence/ping", "/presence", "/ws"],
    });
  },
};

export class RDeskHub {
  constructor(state, env) {
    this.state = state;
    this.env = env;
  }

  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === "/presence/ping") {
      if (request.method !== "POST") {
        return json({ error: "method_not_allowed" }, 405);
      }
      try {
        const body = await request.json();
        const deviceId = cleanId(body && body.deviceId);
        if (!/^\d{9}$/.test(deviceId)) {
          return json({ error: "bad_device_id" }, 400);
        }
        const source = typeof body.source === "string" ? body.source.slice(0, 40) : "native";
        const now = Date.now();
        const prev = await this.state.storage.get(`presence:${deviceId}`);
        let lastLocation = prev && prev.lastLocation ? prev.lastLocation : null;
        if (
          body &&
          body.lastLocation &&
          typeof body.lastLocation === "object" &&
          Number.isFinite(Number(body.lastLocation.lat)) &&
          Number.isFinite(Number(body.lastLocation.lon))
        ) {
          lastLocation = {
            lat: Number(body.lastLocation.lat),
            lon: Number(body.lastLocation.lon),
            accuracy: Number.isFinite(Number(body.lastLocation.accuracy))
              ? Number(body.lastLocation.accuracy)
              : 0,
            timestamp: Number.isFinite(Number(body.lastLocation.timestamp))
              ? Number(body.lastLocation.timestamp)
              : now,
          };
        }
        await this.state.storage.put(`presence:${deviceId}`, {
          deviceId,
          reachable: true,
          source,
          lastSeenAt: now,
          lastLocation,
        });
        console.log("[RDesk] presence ping:", { deviceId, source, hasLoc: Boolean(lastLocation) });
        return json({ ok: true, deviceId, state: "reachable", lastSeenAt: now, lastLocation });
      } catch {
        return json({ error: "bad_json" }, 400);
      }
    }

    if (url.pathname === "/presence") {
      const deviceId = cleanId(url.searchParams.get("deviceId"));
      if (!/^\d{9}$/.test(deviceId)) {
        return json({ error: "bad_device_id" }, 400);
      }
      const live = Boolean(this.findSocket(deviceId));
      const rec = await this.state.storage.get(`presence:${deviceId}`);
      return json({
        ok: true,
        deviceId,
        online: live,
        lastSeenAt: rec ? rec.lastSeenAt : 0,
        source: live ? "ws" : (rec ? rec.source : null),
        lastLocation: rec && rec.lastLocation ? rec.lastLocation : null,
      });
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    const nonce = randomToken(32);

    server.serializeAttachment({
      deviceId: null,
      pub: null,
      authenticated: false,
      nonce,
      createdAt: Date.now(),
    });

    this.state.acceptWebSocket(server);

    try {
      server.send(
        JSON.stringify({
          t: "challenge",
          nonce,
        })
      );
    } catch {
      try {
        server.close(1011, "challenge delivery failed");
      } catch {}

      return new Response(
        "WebSocket initialization failed",
        { status: 500 }
      );
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
    });
  }

  async webSocketMessage(ws, raw) {
    try {
      if (ws.readyState !== WebSocket.OPEN) return;

      let m;

      try {
        const text =
          typeof raw === "string"
            ? raw
            : raw instanceof ArrayBuffer
              ? new TextDecoder().decode(raw)
              : ArrayBuffer.isView(raw)
                ? new TextDecoder().decode(raw)
                : null;

        if (text === null || new TextEncoder().encode(text).byteLength > MAX_MESSAGE_BYTES) {
          sendError(ws, "message_too_large");
          safeClose(ws, 1009, "message too large");
          return;
        }

        m = JSON.parse(text);

        if (
          !m ||
          typeof m !== "object" ||
          Array.isArray(m)
        ) {
          throw new Error("Invalid message shape");
        }
      } catch {
        sendError(ws, "bad_json");
        safeClose(ws, 1007, "invalid message");
        return;
      }

      const a = ws.deserializeAttachment() || {};

      // Authentication timeout.
      if (!a.authenticated) {
        if (
          !a.createdAt ||
          Date.now() - a.createdAt > 15000
        ) {
          sendError(ws, "auth_timeout");
          safeClose(ws, 1008, "authentication timeout");
          return;
        }

        if (
          m.t !== "hello" ||
          !isValidPub(m.pub) ||
          typeof m.sig !== "string"
        ) {
          sendError(ws, "auth_required");
          safeClose(ws, 1008, "authentication required");
          return;
        }

        const nonce = a.nonce;

        if (
          typeof nonce !== "string" ||
          nonce.length === 0
        ) {
          sendError(ws, "bad_challenge");
          safeClose(ws, 1008, "invalid challenge");
          return;
        }

        if (!isValidSignature(m.sig)) {
          sendError(ws, "bad_signature");
          safeClose(ws, 1008, "invalid signature");
          return;
        }

        const valid = await verifyEd25519(
          m.pub,
          `rd-auth-v1|${nonce}`,
          m.sig
        );

        if (ws.readyState !== WebSocket.OPEN) return;

        if (!valid) {
          sendError(ws, "bad_signature");
          safeClose(ws, 1008, "authentication failed");
          return;
        }

        const deviceId = await deviceIdFromPub(m.pub);

        if (ws.readyState !== WebSocket.OPEN) return;

        // Replace older connection for this identity.
        const existing = this.findSocket(deviceId);

        if (existing && existing !== ws) {
          safeClose(
            existing,
            4001,
            "replaced by newer connection"
          );
        }

        ws.serializeAttachment({
          deviceId,
          pub: m.pub,
          authenticated: true,
          nonce: null,
          createdAt: null,
        });

        safeSend(ws, {
          t: "ready",
          deviceId,
          turn: await this.getTurnConfig(),
        });

        return;
      }

      if (!a.deviceId || !a.pub) {
        sendError(ws, "auth_required");
        safeClose(ws, 1008, "invalid authenticated state");
        return;
      }

      const from = {
        deviceId: a.deviceId,
        pub: a.pub,
      };

      if (!(await this.allowRate(`msg:${a.deviceId}`, 180, 10_000))) {
        sendError(ws, "too_many_requests");
        safeClose(ws, 1008, "message rate limit");
        return;
      }

      switch (m.t) {
        case "presence.ping": {
          const to = cleanId(m.to);
          if (!/^\d{9}$/.test(to) || to === a.deviceId) {
            return sendError(ws, "bad_device_id");
          }
          const liveHost = this.findSocket(to);
          const rec = await this.state.storage.get(`presence:${to}`);
          const lastLocation = rec && rec.lastLocation ? rec.lastLocation : null;
          if (liveHost) {
            safeSend(ws, { t: "presence.status", to, state: "online", lastSeenAt: Date.now(), lastLocation });
            break;
          }
          const pushRec = await this.state.storage.get(`push:${to}`);
          if (pushRec && pushRec.token && hasFcmConfig(this.env)) {
            const pushed = await sendFcmWakeup(this.env, pushRec.token, {
              type: "rdesk_presence_ping",
              deviceId: to,
              ts: String(Date.now()),
            });
            console.log("[RDesk] silent presence ping FCM:", { to, pushed });
            if (pushed.unregistered) {
              await this.state.storage.delete(`push:${to}`);
            } else if (pushed.ok) {
              safeSend(ws, {
                t: "presence.status",
                to,
                state: "waking",
                lastSeenAt: rec ? rec.lastSeenAt : 0,
                lastLocation,
              });
              break;
            }
          }
          safeSend(ws, {
            t: "presence.status",
            to,
            state: "offline",
            lastSeenAt: rec ? rec.lastSeenAt : 0,
            lastLocation,
          });
          break;
        }

        case "push.register": {
          const token = typeof m.token === "string" ? m.token.trim() : "";
          if (token.length < 20 || token.length > 4096) {
            return sendError(ws, "bad_push_token");
          }
          await this.state.storage.put(`push:${a.deviceId}`, {
            token,
            pub: a.pub,
            updatedAt: Date.now(),
          });
          console.log("[RDesk] push.register saved:", { deviceId: a.deviceId, tokenLen: token.length });
          safeSend(ws, { t: "push.registered" });
          break;
        }

        case "pair.offer": {
          if (!(await this.allowRate(`pair-offer:${a.deviceId}`, 3, 60_000))) {
            return sendError(ws, "too_many_requests");
          }
          const code = String(cryptoRandomInt(100000, 999999));
          const expires = Date.now() + PAIR_CODE_TTL_MS;

          await this.state.storage.put(
            `pair:${a.deviceId}`,
            { code, attempts: 0, expires }
          );
          await this.scheduleCleanup(expires);

          safeSend(ws, {
            t: "pair.code",
            code,
          });

          break;
        }

        case "pair.claim": {
          const to = cleanId(m.to);

          if (
            !to ||
            !/^\d{9}$/.test(to) ||
            to === a.deviceId ||
            typeof m.code !== "string" ||
            m.code.length > 16
          ) {
            return sendError(ws, "bad_pair");
          }
          if (!(await this.allowRate(`pair-claim:${a.deviceId}`, 5, 5 * 60_000))) {
            return sendError(ws, "too_many_requests");
          }

          const host = this.findSocket(to);

          if (!host) {
            return sendError(ws, "unavailable");
          }

          const hostPub = (host.deserializeAttachment() || {}).pub;
          const pendingKey = `pairpending:${to}:${a.deviceId}`;
          const claimResult = await this.state.storage.transaction(async (tx) => {
            const offer = await tx.get(`pair:${to}`);
            if (!offer || offer.expires < Date.now()) {
              if (offer) await tx.delete(`pair:${to}`);
              return "expired";
            }
            if (offer.code !== m.code.trim()) {
              offer.attempts = (offer.attempts || 0) + 1;
              if (offer.attempts >= MAX_PAIR_ATTEMPTS) {
                await tx.delete(`pair:${to}`);
              } else {
                await tx.put(`pair:${to}`, offer);
              }
              return "wrong";
            }
            await tx.delete(`pair:${to}`);
            await tx.put(pendingKey, {
              claimant: from,
              host: { deviceId: to, pub: hostPub },
              confirmations: { host: false, claimant: false },
              expires: Date.now() + PAIR_PENDING_TTL_MS,
            });
            return "ok";
          });
          if (claimResult !== "ok") return sendError(ws, "pair_failed");
          await this.scheduleCleanup(Date.now() + PAIR_PENDING_TTL_MS);

          safeSend(host, {
            t: "pair.done",
            peer: from,
          });

          safeSend(ws, {
            t: "pair.done",
            peer: {
              deviceId: to,
              pub: (
                host.deserializeAttachment() || {}
              ).pub,
            },
          });

          break;
        }

        case "pair.confirm": {
          const peerId = cleanId(m.peer);
          if (!/^\d{9}$/.test(peerId) || peerId === a.deviceId || typeof m.ok !== "boolean") {
            return sendError(ws, "bad_pair");
          }

          const pendingKeyA = `pairpending:${peerId}:${a.deviceId}`;
          const pendingKeyB = `pairpending:${a.deviceId}:${peerId}`;
          const pending =
            await this.state.storage.get(pendingKeyA) ||
            await this.state.storage.get(pendingKeyB);

          if (!pending || pending.expires < Date.now()) {
            return sendError(ws, "pair_failed");
          }
          const callerIsClaimant = pending.claimant.deviceId === a.deviceId && pending.claimant.pub === a.pub;
          const callerIsHost = pending.host.deviceId === a.deviceId && pending.host.pub === a.pub;
          if (!callerIsClaimant && !callerIsHost) {
            return sendError(ws, "not_authorized");
          }

          const otherId = callerIsClaimant
            ? pending.host.deviceId
            : pending.claimant.deviceId;
          const other = this.findSocket(otherId);
          const canonicalKey = `pairpending:${pending.host.deviceId}:${pending.claimant.deviceId}`;

          if (!m.ok) {
            await this.state.storage.delete(canonicalKey);
            if (other) safeSend(other, { t: "pair.rejected", peer: a.deviceId });
            safeSend(ws, { t: "pair.rejected", peer: otherId });
            break;
          }

          const result = await this.state.storage.transaction(async (tx) => {
            const current = await tx.get(canonicalKey);
            if (!current || current.expires < Date.now()) return "expired";
            const isClaimant = current.claimant.deviceId === a.deviceId && current.claimant.pub === a.pub;
            const isHost = current.host.deviceId === a.deviceId && current.host.pub === a.pub;
            if (!isClaimant && !isHost) return "unauthorized";
            current.confirmations ||= { host: false, claimant: false };
            if (isHost) current.confirmations.host = true;
            if (isClaimant) current.confirmations.claimant = true;
            if (current.confirmations.host && current.confirmations.claimant) {
              await tx.delete(canonicalKey);
              return "confirmed";
            }
            await tx.put(canonicalKey, current);
            return "waiting";
          });

          if (result === "unauthorized") return sendError(ws, "not_authorized");
          if (result === "expired") return sendError(ws, "pair_failed");
          if (result === "confirmed") {
            const currentOther = this.findSocket(otherId);
            safeSend(ws, { t: "pair.confirmed", peer: otherId });
            if (currentOther) safeSend(currentOther, { t: "pair.confirmed", peer: a.deviceId });
          }
          break;
        }

        case "pair.remove": {
          const peer = cleanId(m.peer);
          if (!/^\d{9}$/.test(peer) || peer === a.deviceId) {
            return sendError(ws, "bad_pair");
          }

          // Pair removal is an authenticated, owner-initiated revocation.
          // Delete unattended grants in both directions and terminate sessions.
          await this.state.storage.delete(trustKey(a.deviceId, peer));
          await this.state.storage.delete(trustKey(peer, a.deviceId));
          await this.endSessionsBetween(a.deviceId, peer, "trust_revoked");

          const other = this.findSocket(peer);
          if (other) {
            safeSend(other, { t: "pair.removed", peer: a.deviceId });
          }
          safeSend(ws, { t: "pair.removed", peer });
          break;
        }

        case "trust.status": {
          const peerId = cleanId(m.peerId);
          const peerPub = m.peerPub;

          if (
            !/^\d{9}$/.test(peerId) ||
            peerId === a.deviceId ||
            !isValidPub(peerPub) ||
            await deviceIdFromPub(peerPub) !== peerId
          ) {
            return sendError(ws, "bad_trust");
          }

          // The peer may have granted this caller unattended access.
          const remoteRecord = await this.state.storage.get(
            trustKey(peerId, a.deviceId)
          );
          const remoteGranted = !!remoteRecord &&
            remoteRecord.host.deviceId === peerId &&
            remoteRecord.host.pub === peerPub &&
            remoteRecord.peer.deviceId === a.deviceId &&
            remoteRecord.peer.pub === a.pub;
          safeSend(ws, trustStatusResult(
            "remote", peerId, peerPub, remoteRecord, remoteGranted
          ));

          // Also report the grant this caller issued to the peer. This lets
          // the host reconcile its local trusted-device list after reinstall,
          // storage recovery, or a missed acknowledgement.
          const localRecord = await this.state.storage.get(
            trustKey(a.deviceId, peerId)
          );
          const localGranted = !!localRecord &&
            localRecord.host.deviceId === a.deviceId &&
            localRecord.host.pub === a.pub &&
            localRecord.peer.deviceId === peerId &&
            localRecord.peer.pub === peerPub;
          safeSend(ws, trustStatusResult(
            "local", peerId, peerPub, localRecord, localGranted
          ));

          break;
        }

        case "trust.grant": {
          const peerId = cleanId(m.peerId);
          const peerPub = m.peerPub;
          const caps = validCaps(m.caps);
          const requestedCaps = Array.isArray(m.caps) ? m.caps : [];

          let invalidReason = null;
          if (!/^\d{9}$/.test(peerId)) {
            invalidReason = "invalid_peer_id";
          } else if (peerId === a.deviceId) {
            invalidReason = "self_grant";
          } else if (!isValidPub(peerPub)) {
            invalidReason = "invalid_peer_pub";
          } else if (await deviceIdFromPub(peerPub) !== peerId) {
            invalidReason = "peer_id_mismatch";
          } else if (!isValidGrantCapabilities(requestedCaps)) {
            invalidReason = "invalid_capabilities";
          } else if (
            !isValidGrantCapabilities(caps) ||
            caps.length !== requestedCaps.length
          ) {
            invalidReason = "invalid_grant_capabilities";
          } else if (!isValidSignature(m.sig)) {
            invalidReason = "invalid_signature_format";
          }

          if (invalidReason) {
            safeSend(ws, trustGrantFailure(
              peerId,
              peerPub,
              "bad_trust",
              invalidReason
            ));
            break;
          }

          const valid = await verifyEd25519(
            a.pub,
            trustGrantMessage(
              a.deviceId,
              a.pub,
              peerId,
              peerPub,
              caps
            ),
            m.sig
          );

          if (!valid) {
            safeSend(ws, trustGrantFailure(
              peerId,
              peerPub,
              "bad_signature",
              "signature_verification_failed"
            ));
            break;
          }

          const record = {
            host: { deviceId: a.deviceId, pub: a.pub },
            peer: { deviceId: peerId, pub: peerPub },
            caps: [...caps].sort(),
            createdAt: Date.now(),
            lastConnectedAt: 0,
          };

          const previous = await this.state.storage.get(
            trustKey(a.deviceId, peerId)
          );
          if (previous && previous.peer?.pub === peerPub) {
            record.createdAt = previous.createdAt;
            record.lastConnectedAt = previous.lastConnectedAt;
          }

          await this.state.storage.put(
            trustKey(a.deviceId, peerId),
            record
          );

          // Removing a permission must also stop sessions that rely on it.
          await this.endDisallowedSessions(a.deviceId, peerId, record.caps);

          safeSend(ws, {
            t: "trust.granted",
            peerId,
            peerPub,
            caps: record.caps,
            createdAt: record.createdAt,
            lastConnectedAt: record.lastConnectedAt,
          });

          const peer = this.findSocket(peerId);
          if (peer) {
            safeSend(peer, {
              t: "trust.status.changed",
              peerId: a.deviceId,
              peerPub: a.pub,
            });
          }

          break;
        }

        case "trust.revoke": {
          const peerId = cleanId(m.peerId);
          const peerPub = m.peerPub;

          if (
            !/^\d{9}$/.test(peerId) ||
            peerId === a.deviceId ||
            !isValidPub(peerPub) ||
            await deviceIdFromPub(peerPub) !== peerId ||
            !isValidSignature(m.sig)
          ) {
            return sendError(ws, "bad_trust");
          }

          const valid = await verifyEd25519(
            a.pub,
            trustRevokeMessage(
              a.deviceId,
              a.pub,
              peerId,
              peerPub
            ),
            m.sig
          );

          if (!valid) return sendError(ws, "bad_signature");

          const record = await this.state.storage.get(
            trustKey(a.deviceId, peerId)
          );

          if (record && record.peer.pub !== peerPub) {
            return sendError(ws, "not_authorized");
          }

          await this.state.storage.delete(
            trustKey(a.deviceId, peerId)
          );

          await this.endSessionsBetween(
            a.deviceId,
            peerId,
            "trust_revoked"
          );

          safeSend(ws, {
            t: "trust.revoked",
            peerId,
            peerPub,
          });

          const peer = this.findSocket(peerId);

          if (peer) {
            safeSend(peer, {
              t: "trust.status.changed",
              peerId: a.deviceId,
              peerPub: a.pub,
            });
          }

          break;
        }

        case "session.request": {
          const to = cleanId(m.to);
          const requestedCaps = Array.isArray(m.caps) ? m.caps : [];
          const caps = validCaps(requestedCaps);

          if (
            !to ||
            !/^\d{9}$/.test(to) ||
            to === a.deviceId ||
            !isValidSessionCaps(requestedCaps)
          ) {
            return sendError(ws, "bad_caps");
          }

          if (!(await this.allowRate(`session-request:${a.deviceId}`, 8, 60_000))) {
            return sendError(ws, "too_many_requests");
          }
          const host = this.findSocket(to);

          if (!host) {
            const pushRec = await this.state.storage.get(`push:${to}`);
            const fcmReady = hasFcmConfig(this.env);
            const onlineIds = [];
            for (const s of this.state.getWebSockets()) {
              try {
                const sa = s.deserializeAttachment() || {};
                if (s.readyState === WebSocket.OPEN && sa.authenticated && sa.deviceId) {
                  onlineIds.push(sa.deviceId);
                }
              } catch {}
            }
            console.log("[RDesk] host offline:", {
              from: a.deviceId,
              to,
              onlineIds,
              hasToken: Boolean(pushRec && pushRec.token),
              fcmReady,
            });
            if (pushRec && pushRec.token && fcmReady) {
              const pushed = await sendFcmWakeup(this.env, pushRec.token, {
                type: "rdesk_incoming",
                fromId: a.deviceId,
                caps: JSON.stringify(caps),
                ts: String(Date.now()),
              });
              console.log("[RDesk] fcm result:", pushed);
              if (pushed.unregistered) {
                await this.state.storage.delete(`push:${to}`);
                return sendError(ws, "unavailable");
              }
              if (pushed.ok) {
                safeSend(ws, { t: "push.waking", to });
                break;
              }
            }
            return sendError(ws, "unavailable");
          }

          const hostAttachment = host.deserializeAttachment() || {};
          const hostIdentity = {
            deviceId: to,
            pub: hostAttachment.pub,
          };

          const grant = await this.state.storage.get(
            trustKey(to, a.deviceId)
          );

          const unattended = isAuthorizedUnattendedSession(
            grant,
            hostIdentity.pub,
            a.pub,
            caps
          );

          const sid = randomToken(18);
          const sessionRecord = {
            viewer: from,
            host: hostIdentity,
            caps,
            unattended,
            status: "pending",
            expires: Date.now() + PENDING_SESSION_TTL_MS,
          };
          const created = await this.state.storage.transaction(async (tx) => {
            const now = Date.now();
            const viewerLockKey = `busy:${a.deviceId}`;
            const hostLockKey = `busy:${to}`;
            const viewerLock = await tx.get(viewerLockKey);
            const hostLock = await tx.get(hostLockKey);
            if ((viewerLock && viewerLock.expires > now) ||
                (hostLock && hostLock.expires > now)) return false;
            if (viewerLock) await tx.delete(viewerLockKey);
            if (hostLock) await tx.delete(hostLockKey);
            await tx.put(viewerLockKey, { sessionId: sid, expires: sessionRecord.expires });
            await tx.put(hostLockKey, { sessionId: sid, expires: sessionRecord.expires });
            await tx.put(`session:${sid}`, sessionRecord);
            return true;
          });
          if (!created) return sendError(ws, "busy");
          await this.scheduleCleanup(sessionRecord.expires);

          safeSend(host, {
            t: "session.incoming",
            sessionId: sid,
            from,
            caps,
            unattended,
          });

          break;
        }

        case "session.accept":
        case "session.reject":
        case "session.end": {
          const sid = typeof m.sessionId === "string" ? m.sessionId : "";
          if (!/^[A-Za-z0-9_-]{16,64}$/.test(sid)) {
            return sendError(ws, "bad_session");
          }

          const s = await this.state.storage.get(
            `session:${sid}`
          );

          if (
            !s ||
            s.expires < Date.now()
          ) {
            return sendError(ws, "unavailable");
          }

          const isHost =
            s.host.deviceId === a.deviceId && s.host.pub === a.pub;

          const isViewer =
            s.viewer.deviceId === a.deviceId && s.viewer.pub === a.pub;

          if (!isHost && !isViewer) {
            return sendError(ws, "not_authorized");
          }

          const peerId = isHost
            ? s.viewer.deviceId
            : s.host.deviceId;

          const peer = this.findSocket(peerId);

          if (m.t === "session.reject") {
            if (!isHost || s.status !== "pending") {
              return sendError(ws, "not_authorized");
            }
            if (peer) {
              safeSend(peer, {
                t: "session.rejected",
                sessionId: sid,
              });
            }

            safeSend(ws, {
              t: "session.ended",
              sessionId: sid,
            });

            await this.state.storage.delete(`session:${sid}`);
            await this.releaseSessionLocks(sid, s);
          } else if (m.t === "session.end") {
            if (peer) {
              safeSend(peer, {
                t: "session.ended",
                sessionId: sid,
              });
            }

            safeSend(ws, {
              t: "session.ended",
              sessionId: sid,
            });

            await this.state.storage.delete(`session:${sid}`);
            await this.releaseSessionLocks(sid, s);
          } else {
            if (
              !isHost ||
              s.status !== "pending" ||
              !peer
            ) {
              return sendError(ws, "not_authorized");
            }

            const requestedGrant = Array.isArray(m.caps) ? m.caps : [];
            const granted = validCaps(requestedGrant).filter(
              (c) => s.caps.includes(c)
            );

            if (
              !isValidSessionCaps(requestedGrant) ||
              !granted.length ||
              granted.length !== requestedGrant.length
            ) {
              return sendError(ws, "bad_caps");
            }

            if (s.unattended) {
              const currentGrant = await this.state.storage.get(
                trustKey(s.host.deviceId, s.viewer.deviceId)
              );

              if (
                !currentGrant ||
                currentGrant.host.pub !== s.host.pub ||
                currentGrant.peer.pub !== s.viewer.pub ||
                !isAllowedByGrant(granted, currentGrant.caps)
              ) {
                await this.state.storage.delete(`session:${sid}`);
                await this.releaseSessionLocks(sid, s);

                safeSend(peer, {
                  t: "session.rejected",
                  sessionId: sid,
                  reason: "trust_revoked",
                });

                safeSend(ws, {
                  t: "session.ended",
                  sessionId: sid,
                  reason: "trust_revoked",
                });

                return sendError(ws, "trust_revoked");
              }

              currentGrant.lastConnectedAt = Date.now();

              await this.state.storage.put(
                trustKey(s.host.deviceId, s.viewer.deviceId),
                currentGrant
              );
            }

            s.status = "active";
            s.caps = granted;
            s.expires = Date.now() + ACTIVE_SESSION_TTL_MS;

            await this.state.storage.transaction(async (tx) => {
              await tx.put(`session:${sid}`, s);
              await tx.put(`busy:${s.host.deviceId}`, { sessionId: sid, expires: s.expires });
              await tx.put(`busy:${s.viewer.deviceId}`, { sessionId: sid, expires: s.expires });
            });
            await this.scheduleCleanup(s.expires);

            safeSend(ws, {
              t: "session.started",
              sessionId: sid,
              turn: await this.getTurnConfig(),
              caps: granted,
              unattended: !!s.unattended,
            });

            safeSend(peer, {
              t: "session.accepted",
              sessionId: sid,
              host: s.host,
              turn: await this.getTurnConfig(),
              caps: granted,
              unattended: !!s.unattended,
            });
          }

          break;
        }

        case "sig": {
          const sid = typeof m.sessionId === "string" ? m.sessionId : "";
          if (!/^[A-Za-z0-9_-]{16,64}$/.test(sid)) {
            return sendError(ws, "bad_signal");
          }

          const s = await this.state.storage.get(
            `session:${sid}`
          );

          if (
            !s ||
            s.status !== "active" ||
            s.expires < Date.now()
          ) {
            return sendError(ws, "unavailable");
          }

          const isViewer =
            s.viewer.deviceId === a.deviceId && s.viewer.pub === a.pub;

          const isHost =
            s.host.deviceId === a.deviceId && s.host.pub === a.pub;

          if (!isViewer && !isHost) {
            return sendError(ws, "not_authorized");
          }

          const peer = this.findSocket(
            isViewer
              ? s.host.deviceId
              : s.viewer.deviceId
          );

          if (!peer) {
            return sendError(ws, "unavailable");
          }

          // Re-check the grant on every signaling relay. Revocation therefore
          // invalidates an active unattended session, not only new requests.
          if (s.unattended) {
            const currentGrant = await this.state.storage.get(
              trustKey(s.host.deviceId, s.viewer.deviceId)
            );

            if (
              !currentGrant ||
              currentGrant.host.pub !== s.host.pub ||
              currentGrant.peer.pub !== s.viewer.pub ||
              !isAllowedByGrant(s.caps, currentGrant.caps)
            ) {
              await this.state.storage.delete(`session:${sid}`);
              await this.releaseSessionLocks(sid, s);

              safeSend(ws, {
                t: "session.ended",
                sessionId: sid,
                reason: "trust_revoked",
              });

              safeSend(peer, {
                t: "session.ended",
                sessionId: sid,
                reason: "trust_revoked",
              });

              return sendError(ws, "trust_revoked");
            }
          }

          if (m.kind === "offer" || m.kind === "answer") {
            if (
              typeof m.sdp !== "string" ||
              m.sdp.length === 0 ||
              m.sdp.length > MAX_SDP_CHARS ||
              !isValidFingerprint(m.fp) ||
              !isValidSignature(m.sig)
            ) {
              return sendError(ws, "bad_signal");
            }
          } else if (m.kind === "ice") {
            if (
              typeof m.candidate !== "string" ||
              m.candidate.length === 0 ||
              m.candidate.length > 4096 ||
              (m.sdpMid != null && (typeof m.sdpMid !== "string" || m.sdpMid.length > 128)) ||
              (m.sdpMLineIndex != null && (!Number.isInteger(m.sdpMLineIndex) || m.sdpMLineIndex < 0 || m.sdpMLineIndex > 64))
            ) {
              return sendError(ws, "bad_signal");
            }
          } else {
            return sendError(ws, "bad_signal");
          }

          if (!(await this.allowRate(`sig:${a.deviceId}`, 180, 60_000))) {
            return sendError(ws, "too_many_requests");
          }

          const relay = { t: "sig", sessionId: sid, from, kind: m.kind };
          if (m.kind === "ice") {
            relay.candidate = m.candidate;
            relay.sdpMid = m.sdpMid ?? null;
            relay.sdpMLineIndex = m.sdpMLineIndex ?? null;
          } else {
            relay.sdp = m.sdp;
            relay.fp = m.fp;
            relay.sig = m.sig;
          }
          safeSend(peer, relay);

          break;
        }

        default:
          sendError(ws, "unknown_message");
      }
    } catch (error) {
      sendError(ws, "internal_error");
      safeClose(ws, 1011, "internal server error");
    }
  }

  async getTurnConfig() {
    const urlsRaw = this.env.TURN_URLS;
    const sharedSecret = this.env.TURN_SHARED_SECRET;
    if (!urlsRaw || !sharedSecret) return null;

    let urls;
    try {
      urls = JSON.parse(urlsRaw);
    } catch {
      urls = String(urlsRaw).split(",").map((v) => v.trim()).filter(Boolean);
    }
    if (typeof urls === "string") urls = [urls];
    if (!Array.isArray(urls) || urls.length === 0 || urls.length > 8 ||
        urls.some((u) => typeof u !== "string" ||
          !(u.startsWith("turn:") || u.startsWith("turns:")) || u.length > 512)) {
      return null;
    }

    // Coturn REST API credentials: short-lived username + HMAC-SHA1 password.
    // Never expose the long-lived TURN shared secret to clients.
    const configuredTtl = Number(this.env.TURN_CREDENTIAL_TTL_SECONDS || 3600);
    const ttlSeconds = Number.isFinite(configuredTtl)
      ? Math.max(300, Math.min(86400, Math.floor(configuredTtl)))
      : 3600;
    const expiry = Math.floor(Date.now() / 1000) + ttlSeconds;
    const prefix = String(this.env.TURN_USERNAME_PREFIX || "rdesk").replace(/[^A-Za-z0-9._-]/g, "").slice(0, 64) || "rdesk";
    const username = `${expiry}:${prefix}`;
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(String(sharedSecret)),
      { name: "HMAC", hash: "SHA-1" },
      false,
      ["sign"]
    );
    const signature = await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(username)
    );
    return {
      urls,
      username,
      credential: bytesToBase64(new Uint8Array(signature)),
    };
  }

  async allowRate(key, limit, windowMs) {
    const now = Date.now();
    const allowed = await this.state.storage.transaction(async (tx) => {
      const storageKey = `rate:${key}`;
      const record = await tx.get(storageKey);
      if (!record || record.resetAt <= now) {
        await tx.put(storageKey, { count: 1, resetAt: now + windowMs });
        return true;
      }
      if (record.count >= limit) return false;
      record.count += 1;
      await tx.put(storageKey, record);
      return true;
    });
    if (allowed) await this.scheduleCleanup(now + windowMs);
    return allowed;
  }

  async scheduleCleanup(expiresAt) {
    try {
      const current = await this.state.storage.getAlarm();
      const next = Math.max(Date.now() + 1000, expiresAt);
      if (current == null || current > next) await this.state.storage.setAlarm(next);
    } catch {}
  }

  async alarm() {
    const now = Date.now();
    for (const prefix of ["pair:", "pairpending:", "session:", "rate:", "busy:"]) {
      const entries = await this.state.storage.list({ prefix });
      for (const [key, value] of entries) {
        const expiry = prefix === "rate:" ? value.resetAt : value.expires;
        if (typeof expiry !== "number" || expiry <= now) {
          await this.state.storage.delete(key);
        }
      }
    }
    const prefixes = ["pair:", "pairpending:", "session:", "rate:", "busy:"];
    let nextExpiry = Infinity;
    for (const prefix of prefixes) {
      const remaining = await this.state.storage.list({ prefix });
      for (const value of remaining.values()) {
        const expiry = prefix === "rate:" ? value.resetAt : value.expires;
        if (typeof expiry === "number" && expiry > now) nextExpiry = Math.min(nextExpiry, expiry);
      }
    }
    if (Number.isFinite(nextExpiry)) {
      await this.state.storage.setAlarm(Math.max(now + 1000, nextExpiry));
    }
  }

  async releaseSessionLocks(sessionId, session) {
    await this.state.storage.transaction(async (tx) => {
      for (const deviceId of [session.host.deviceId, session.viewer.deviceId]) {
        const key = `busy:${deviceId}`;
        const lock = await tx.get(key);
        if (lock && lock.sessionId === sessionId) await tx.delete(key);
      }
    });
  }

  // Ends this host's unattended sessions that the new grant no longer covers.
  async endDisallowedSessions(hostId, viewerId, caps) {
    const sessions = await this.state.storage.list({ prefix: "session:" });
    for (const [key, session] of sessions) {
      if (
        !session.unattended ||
        session.host.deviceId !== hostId ||
        session.viewer.deviceId !== viewerId ||
        isAllowedByGrant(session.caps, caps)
      ) continue;
      const sessionId = key.slice("session:".length);
      for (const id of [hostId, viewerId]) {
        safeSend(this.findSocket(id), {
          t: "session.ended",
          sessionId,
          reason: "trust_revoked",
        });
      }
      await this.state.storage.delete(key);
      await this.releaseSessionLocks(sessionId, session);
    }
  }

  async endSessionsBetween(deviceA, deviceB, reason) {
    const sessions = await this.state.storage.list({
      prefix: "session:",
    });

    for (const [key, session] of sessions) {
      const matches =
        (session.host.deviceId === deviceA &&
          session.viewer.deviceId === deviceB) ||
        (session.host.deviceId === deviceB &&
          session.viewer.deviceId === deviceA);

      if (!matches) continue;

      const host = this.findSocket(session.host.deviceId);
      const viewer = this.findSocket(session.viewer.deviceId);

      safeSend(host, {
        t: "session.ended",
        sessionId: key.slice("session:".length),
        reason,
      });

      safeSend(viewer, {
        t: "session.ended",
        sessionId: key.slice("session:".length),
        reason,
      });

      await this.state.storage.delete(key);
      await this.releaseSessionLocks(key.slice("session:".length), session);
    }
  }

  async webSocketClose(ws) {
    // A WebRTC peer may keep media flowing after signaling disconnects.
    // End all server-tracked sessions and notify the still-connected peer.
    try {
      const a = ws.deserializeAttachment() || {};
      if (!a.authenticated || !a.deviceId) return;

      const sessions = await this.state.storage.list({ prefix: "session:" });
      for (const [key, session] of sessions) {
        const isHost = session.host.deviceId === a.deviceId && session.host.pub === a.pub;
        const isViewer = session.viewer.deviceId === a.deviceId && session.viewer.pub === a.pub;
        if (!isHost && !isViewer) continue;

        const peerId = isHost ? session.viewer.deviceId : session.host.deviceId;
        const peer = this.findSocket(peerId);
        if (peer) {
          safeSend(peer, {
            t: "session.ended",
            sessionId: key.slice("session:".length),
            reason: "signaling_disconnected",
          });
        }
        await this.state.storage.delete(key);
        await this.releaseSessionLocks(key.slice("session:".length), session);
      }

      // Pairing offers and pending SAS confirmations are short-lived and tied
      // to both live sockets; discard them when either participant disconnects.
      await this.state.storage.delete(`pair:${a.deviceId}`);
      const pendingPairs = await this.state.storage.list({ prefix: "pairpending:" });
      for (const [key, pending] of pendingPairs) {
        if (pending.host.deviceId === a.deviceId || pending.claimant.deviceId === a.deviceId) {
          await this.state.storage.delete(key);
        }
      }
    } catch {
      // Socket cleanup must not throw into the Durable Object lifecycle.
    }
  }

  webSocketError(ws) {
    safeClose(ws, 1011, "socket error");
  }

  findSocket(deviceId) {
    if (!deviceId) return null;

    for (const ws of this.state.getWebSockets()) {
      try {
        const a = ws.deserializeAttachment() || {};

        if (
          ws.readyState === WebSocket.OPEN &&
          a.authenticated &&
          a.deviceId === deviceId
        ) {
          return ws;
        }
      } catch {}
    }

    return null;
  }
}

function safeSend(ws, message) {
  try {
    if (
      ws &&
      ws.readyState === WebSocket.OPEN
    ) {
      ws.send(JSON.stringify(message));
      return true;
    }
  } catch {}

  return false;
}

function sendError(ws, code) {
  safeSend(ws, {
    t: "error",
    code,
  });
}

function safeClose(ws, code, reason) {
  try {
    if (
      ws &&
      ws.readyState === WebSocket.OPEN
    ) {
      ws.close(code, reason);
    }
  } catch {}
}

function cleanId(x) {
  return typeof x === "string"
    ? x.replace(/\D/g, "")
    : "";
}

function validCaps(x) {
  const allowed = new Set([
    "view",
    "control",
    "files",
    "camera",
    "location",
    "audio",
  ]);
  return Array.isArray(x)
    ? [...new Set(x.filter((v) => typeof v === "string" && allowed.has(v)))]
    : [];
}

function trustGrantFailure(peerId, peerPub, code, reason) {
  return {
    t: "trust.grant.failed",
    peerId,
    peerPub: typeof peerPub === "string" ? peerPub : "",
    code,
    reason,
  };
}

function isAuthorizedUnattendedSession(grant, hostPub, viewerPub, caps) {
  return !!grant &&
    isValidSessionCaps(caps) &&
    isValidGrantCapabilities(grant.caps) &&
    grant.host?.pub === hostPub &&
    grant.peer?.pub === viewerPub &&
    isAllowedByGrant(caps, grant.caps);
}

function trustStatusResult(direction, peerId, peerPub, record, granted) {
  return {
    t: "trust.status.result",
    direction,
    peerId,
    peerPub,
    granted,
    caps: granted ? record.caps : [],
    createdAt: granted ? record.createdAt : 0,
    lastConnectedAt: granted ? record.lastConnectedAt : 0,
  };
}

function trustKey(hostId, peerId) {
  return `trust:${hostId}:${peerId}`;
}

function isValidSessionCaps(value) {
  if (!Array.isArray(value) || value.length === 0) return false;
  const caps = validCaps(value);
  return caps.length === value.length &&
    new Set(value).size === value.length &&
    (caps.includes("view") || caps.includes("camera") ||
      caps.includes("location") || caps.includes("audio") || caps.includes("files")) &&
    (!caps.includes("control") || caps.includes("view"));
}

// Saved permissions: "control" does not imply "view", so that Screen Watch and
// Screen Control stay independent. Mirrors lib/protocol.dart in the app.
function isValidGrantCapabilities(value) {
  return Array.isArray(value) && value.length > 0 &&
    validCaps(value).length === value.length;
}

// A control session is view+control and needs only the control permission.
function isAllowedByGrant(requested, granted) {
  return Array.isArray(requested) && requested.length > 0 &&
    Array.isArray(granted) &&
    requested.every((cap) =>
      granted.includes(cap) ||
      (cap === "view" &&
        requested.includes("control") &&
        granted.includes("control")));
}

function trustGrantMessage(
  hostId,
  hostPub,
  peerId,
  peerPub,
  caps
) {
  return `rd-trust-v1|grant|${hostId}|${hostPub}|${peerId}|${peerPub}|${[...caps].sort().join(",")}`;
}

function trustRevokeMessage(
  hostId,
  hostPub,
  peerId,
  peerPub
) {
  return `rd-trust-v1|revoke|${hostId}|${hostPub}|${peerId}|${peerPub}`;
}

function isValidSignature(x) {
  if (typeof x !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(x)) return false;
  try { return b64uToBytes(x).length === 64; } catch { return false; }
}

function isValidFingerprint(x) {
  return typeof x === "string" && /^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/.test(x);
}

function isValidPub(x) {
  if (typeof x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(x)) return false;
  try { return b64uToBytes(x).length === 32; } catch { return false; }
}

function b64uToBytes(s) {
  const padded =
    s.replace(/-/g, "+").replace(/_/g, "/") +
    "===".slice((s.length + 3) % 4);

  return Uint8Array.from(
    atob(padded),
    (c) => c.charCodeAt(0)
  );
}

function bytesToB64u(b) {
  let s = "";

  for (const v of new Uint8Array(b)) {
    s += String.fromCharCode(v);
  }

  return btoa(s)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function bytesToBase64(b) {
  let s = "";
  for (const v of new Uint8Array(b)) s += String.fromCharCode(v);
  return btoa(s);
}

async function verifyEd25519(pub, message, sig) {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      b64uToBytes(pub),
      {
        name: "Ed25519",
      },
      false,
      ["verify"]
    );

    return await crypto.subtle.verify(
      {
        name: "Ed25519",
      },
      key,
      b64uToBytes(sig),
      new TextEncoder().encode(message)
    );
  } catch {
    return false;
  }
}

async function deviceIdFromPub(pub) {
  const digest = new Uint8Array(
    await crypto.subtle.digest(
      "SHA-256",
      b64uToBytes(pub)
    )
  );

  let n = 0n;

  for (const b of digest.slice(0, 8)) {
    n = (n << 8n) | BigInt(b);
  }

  return (n % 1000000000n)
    .toString()
    .padStart(9, "0");
}

function randomToken(bytes) {
  const a = new Uint8Array(bytes);

  crypto.getRandomValues(a);

  return bytesToB64u(a);
}

function cryptoRandomInt(min, max) {
  const a = new Uint32Array(1);

  crypto.getRandomValues(a);

  return min + (a[0] % (max - min + 1));
}


// --- FCM HTTP v1 Wake-Up Helper (Web Crypto, zero npm dependencies) ---
let _fcmTokenCache = { accessToken: "", expiresAt: 0 };

function hasFcmConfig(env) {
  return !!(
    env &&
    typeof env.FCM_PROJECT_ID === "string" &&
    env.FCM_PROJECT_ID.trim() &&
    typeof env.FCM_CLIENT_EMAIL === "string" &&
    env.FCM_CLIENT_EMAIL.trim() &&
    typeof env.FCM_PRIVATE_KEY === "string" &&
    env.FCM_PRIVATE_KEY.includes("PRIVATE KEY")
  );
}

function strToB64u(str) {
  return bytesToB64u(new TextEncoder().encode(str));
}

function pemToArrayBuffer(pem) {
  const normalized = pem
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

async function getFcmAccessToken(env) {
  const nowSec = Math.floor(Date.now() / 1000);
  if (_fcmTokenCache.accessToken && _fcmTokenCache.expiresAt - 60 > nowSec) {
    return _fcmTokenCache.accessToken;
  }
  const header = strToB64u(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = strToB64u(
    JSON.stringify({
      iss: env.FCM_CLIENT_EMAIL.trim(),
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      aud: "https://oauth2.googleapis.com/token",
      iat: nowSec,
      exp: nowSec + 3600,
    })
  );
  const signingInput = `${header}.${claim}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(env.FCM_PRIVATE_KEY),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(signingInput)
  );
  const assertion = `${signingInput}.${bytesToB64u(new Uint8Array(signature))}`;

  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
  });
  if (!res.ok) {
    console.error("[RDesk] OAuth token failed:", res.status, await res.text());
    return null;
  }
  const data = await res.json();
  if (!data.access_token) return null;
  _fcmTokenCache = {
    accessToken: data.access_token,
    expiresAt: nowSec + (Number(data.expires_in) || 3600),
  };
  return data.access_token;
}

async function sendFcmWakeup(env, token, data) {
  try {
    const accessToken = await getFcmAccessToken(env);
    if (!accessToken) return { ok: false, unregistered: false };
    const projectId = env.FCM_PROJECT_ID.trim();
    const res = await fetch(
      `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/messages:send`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          message: {
            token,
            android: {
              priority: "HIGH",
              ttl: "60s",
            },
            data,
          },
        }),
      }
    );
    if (res.ok) return { ok: true, unregistered: false };
    const errText = await res.text();
    console.error("[RDesk] FCM send failed:", res.status, errText);
    const unregistered =
      res.status === 404 || errText.includes("UNREGISTERED");
    return { ok: false, unregistered };
  } catch (e) {
    console.error("[RDesk] FCM exception:", String(e));
    return { ok: false, unregistered: false };
  }
}

function getAppConfig(env) {
  const minRaw = Number(env && env.MIN_APP_VERSION_CODE);
  const minVersionCode =
    Number.isFinite(minRaw) && minRaw >= 1 ? Math.floor(minRaw) : 1;
  const latestRaw = Number(env && env.LATEST_APP_VERSION_CODE);
  const latestVersionCode =
    Number.isFinite(latestRaw) && latestRaw >= minVersionCode
      ? Math.floor(latestRaw)
      : minVersionCode;
  const latestVersionName =
    env && typeof env.LATEST_APP_VERSION_NAME === "string" && env.LATEST_APP_VERSION_NAME.trim()
      ? env.LATEST_APP_VERSION_NAME.trim()
      : "0.1.0";
  const title =
    env && typeof env.UPDATE_TITLE === "string" && env.UPDATE_TITLE.trim()
      ? env.UPDATE_TITLE.trim()
      : "Update Required";
  const notice =
    env && typeof env.UPDATE_NOTICE === "string"
      ? env.UPDATE_NOTICE.trim()
      : "";
  const updateUrl =
    env && typeof env.UPDATE_URL === "string"
      ? env.UPDATE_URL.trim()
      : "";
  return {
    minVersionCode,
    latestVersionCode,
    latestVersionName,
    title,
    notice,
    updateUrl,
  };
}

export { isValidSessionCaps, isValidGrantCapabilities, isAllowedByGrant, isValidPub, isValidSignature, isValidFingerprint, trustGrantFailure, trustStatusResult, isAuthorizedUnattendedSession };
