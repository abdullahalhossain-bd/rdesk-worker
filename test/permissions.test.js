import test from "node:test";
import assert from "node:assert/strict";
import {
  isAllowedByGrant,
  isValidGrantCapabilities,
  isAuthorizedUnattendedSession,
} from "../src/index.js";

test("watch and control are independent", () => {
  assert.equal(isAllowedByGrant(["view"], ["view"]), true);
  assert.equal(isAllowedByGrant(["view", "control"], ["view"]), false);
  assert.equal(isAllowedByGrant(["view", "control"], ["control"]), true);
  assert.equal(isAllowedByGrant(["view"], ["control"]), false);
});

test("grant validation", () => {
  assert.equal(isValidGrantCapabilities(["control"]), true);
  assert.equal(isValidGrantCapabilities(["view", "view"]), false);
  assert.equal(isValidGrantCapabilities(["root"]), false);
  assert.equal(isValidGrantCapabilities([]), false);
});

test("unattended needs matching keys and permissions", () => {
  const grant = { host: { pub: "h" }, peer: { pub: "v" }, caps: ["view", "audio"] };
  assert.equal(isAuthorizedUnattendedSession(grant, "h", "v", ["view", "audio"]), true);
  assert.equal(isAuthorizedUnattendedSession(grant, "h", "x", ["view"]), false);
  assert.equal(isAuthorizedUnattendedSession(grant, "h", "v", ["view", "control"]), false);
  assert.equal(isAuthorizedUnattendedSession(null, "h", "v", ["view"]), false);
});
