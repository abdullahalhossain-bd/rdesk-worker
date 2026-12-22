import test from "node:test";
import assert from "node:assert/strict";
import {
  isValidSessionCaps,
  isValidUnattendedCapabilities,
  isValidPub,
  isValidSignature,
  isValidFingerprint,
  trustGrantFailure,
  trustStatusResult,
  isAuthorizedUnattendedSession,
} from "../src/index.js";

test("screen control requires view capability", () => {
  assert.equal(isValidSessionCaps(["view", "control"]), true);
  assert.equal(isValidSessionCaps(["control"]), false);
  assert.equal(isValidSessionCaps(["view"]), true);
});

test("camera, location, audio and files can be independent session capabilities", () => {
  for (const cap of ["camera", "location", "audio", "files"]) {
    assert.equal(isValidSessionCaps([cap]), true, cap);
  }
});

test("session capabilities reject empty, duplicate and unknown values", () => {
  assert.equal(isValidSessionCaps([]), false);
  assert.equal(isValidSessionCaps(["camera", "camera"]), false);
  assert.equal(isValidSessionCaps(["clipboard"]), false);
  assert.equal(isValidSessionCaps(["view", "control", "camera"]), true);
  assert.equal(isValidSessionCaps(["control", "camera"]), false);
});

test("unattended grants allow only supported non-screen capabilities", () => {
  for (const cap of ["camera", "location", "audio", "files"]) {
    assert.equal(isValidUnattendedCapabilities([cap]), true, cap);
  }
  assert.equal(isValidUnattendedCapabilities([]), false);
  assert.equal(isValidUnattendedCapabilities(["view"]), false);
  assert.equal(isValidUnattendedCapabilities(["control"]), false);
  assert.equal(isValidUnattendedCapabilities(["view", "control"]), false);
  assert.equal(isValidUnattendedCapabilities(["clipboard"]), false);
});

test("unattended grants reject duplicates and mixed invalid capabilities", () => {
  assert.equal(isValidUnattendedCapabilities(["camera", "camera"]), false);
  assert.equal(isValidUnattendedCapabilities(["camera", "control"]), false);
});

test("public keys and signatures enforce base64url lengths and alphabet", () => {
  assert.equal(isValidPub("A".repeat(43)), true);
  assert.equal(isValidPub("A".repeat(42)), false);
  assert.equal(isValidPub("!".repeat(43)), false);
  assert.equal(isValidSignature("A".repeat(86)), true);
  assert.equal(isValidSignature("A".repeat(85)), false);
});

test("DTLS fingerprints require exactly 32 hexadecimal octets", () => {
  const valid = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, "0")).join(":");
  assert.equal(isValidFingerprint(valid), true);
  assert.equal(isValidFingerprint("AA:BB"), false);
  assert.equal(isValidFingerprint(valid.replace(":", "-")), false);
});

test("trust grant failures are correlated and include actionable reasons", () => {
  assert.deepEqual(
    trustGrantFailure("123456789", "A".repeat(43), "bad_trust", "invalid_capabilities"),
    {
      t: "trust.grant.failed",
      peerId: "123456789",
      peerPub: "A".repeat(43),
      code: "bad_trust",
      reason: "invalid_capabilities",
    },
  );
  assert.deepEqual(
    trustGrantFailure("123456789", null, "bad_signature", "signature_verification_failed"),
    {
      t: "trust.grant.failed",
      peerId: "123456789",
      peerPub: "",
      code: "bad_signature",
      reason: "signature_verification_failed",
    },
  );
});

test("trust status returns both local and remote grant directions", () => {
  const record = {
    caps: ["camera", "location"],
    createdAt: 100,
    lastConnectedAt: 200,
  };
  assert.deepEqual(
    trustStatusResult("local", "123456789", "peer-pub", record, true),
    {
      t: "trust.status.result",
      direction: "local",
      peerId: "123456789",
      peerPub: "peer-pub",
      granted: true,
      caps: ["camera", "location"],
      createdAt: 100,
      lastConnectedAt: 200,
    },
  );
  assert.deepEqual(
    trustStatusResult("remote", "123456789", "peer-pub", null, false),
    {
      t: "trust.status.result",
      direction: "remote",
      peerId: "123456789",
      peerPub: "peer-pub",
      granted: false,
      caps: [],
      createdAt: 0,
      lastConnectedAt: 0,
    },
  );
});

test("legacy screen/control grants never auto-authorize unattended sessions", () => {
  const cameraGrant = {
    host: { pub: "host-key" },
    peer: { pub: "viewer-key" },
    caps: ["camera", "location"],
  };
  assert.equal(
    isAuthorizedUnattendedSession(cameraGrant, "host-key", "viewer-key", ["camera"]),
    true,
  );
  assert.equal(
    isAuthorizedUnattendedSession(cameraGrant, "host-key", "viewer-key", ["camera", "files"]),
    false,
  );
  const legacyGrant = {
    host: { pub: "host-key" },
    peer: { pub: "viewer-key" },
    caps: ["view", "control"],
  };
  assert.equal(
    isAuthorizedUnattendedSession(legacyGrant, "host-key", "viewer-key", ["view", "control"]),
    false,
  );
  const mixedLegacyGrant = {
    host: { pub: "host-key" },
    peer: { pub: "viewer-key" },
    caps: ["camera", "view", "control"],
  };
  assert.equal(
    isAuthorizedUnattendedSession(mixedLegacyGrant, "host-key", "viewer-key", ["camera"]),
    false,
  );
});
