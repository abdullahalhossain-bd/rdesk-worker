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

test("trust grant failures use a scoped response instead of a generic signaling error", () => {
  assert.deepEqual(
    trustGrantFailure("123456789", "A".repeat(43), "bad_trust"),
    {
      t: "trust.grant.failed",
      peerId: "123456789",
      peerPub: "A".repeat(43),
      code: "bad_trust",
    },
  );
  assert.equal(trustGrantFailure("123456789", null, "bad_trust").peerPub, "");
});

test("trustGrantFailure includes optional reason and omits empty reason", () => {
  assert.deepEqual(
    trustGrantFailure("826679672", "pub_key_value", "bad_trust", "peer_id_pub_mismatch"),
    {
      t: "trust.grant.failed",
      peerId: "826679672",
      peerPub: "pub_key_value",
      code: "bad_trust",
      reason: "peer_id_pub_mismatch",
    }
  );

  assert.deepEqual(
    trustGrantFailure("826679672", null, "bad_trust", ""),
    {
      t: "trust.grant.failed",
      peerId: "826679672",
      peerPub: "",
      code: "bad_trust",
    }
  );
});


test("trust status results identify local and remote grant directions", () => {
  const record = {
    caps: ["camera", "location"],
    createdAt: 123,
    lastConnectedAt: 456,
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
      createdAt: 123,
      lastConnectedAt: 456,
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
