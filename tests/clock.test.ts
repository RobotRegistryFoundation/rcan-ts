/**
 * Tests for RCAN Clock Synchronization (GAP-04)
 */

import { jest } from "@jest/globals";
import { checkClockSync, assertClockSynced, ClockDriftError } from "../src/clock";

describe("ClockSyncStatus interface", () => {
  test("checkClockSync returns a ClockSyncStatus object", async () => {
    const status = await checkClockSync("http://localhost:19999/invalid");
    expect(typeof status.synchronized).toBe("boolean");
    expect(typeof status.offsetSeconds).toBe("number");
    expect(typeof status.source).toBe("string");
  });

  test("source is a non-empty string", async () => {
    const status = await checkClockSync("http://localhost:19999/invalid");
    expect(status.source.length).toBeGreaterThan(0);
  });
});

describe("assertClockSynced", () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  test("throws ClockDriftError when clock sync cannot be verified (fail closed)", async () => {
    const spy = jest.spyOn(globalThis, "fetch").mockRejectedValue(new Error("offline"));
    await expect(assertClockSynced(5)).rejects.toThrow(ClockDriftError);
    spy.mockRestore();
  });

  test("resolves when server Date header is within maxDriftSeconds", async () => {
    const spy = jest.spyOn(globalThis, "fetch").mockResolvedValue({
      headers: new Headers({ Date: new Date().toUTCString() }),
    } as unknown as Response);
    await expect(assertClockSynced(5)).resolves.toBeUndefined();
    spy.mockRestore();
  });

  test("ClockDriftError includes offsetSeconds property", () => {
    const err = new ClockDriftError(7.5, 5);
    expect(err.offsetSeconds).toBe(7.5);
    expect(err.message).toContain("7.5");
    expect(err.name).toBe("ClockDriftError");
  });

  test("ClockDriftError is instanceof Error", () => {
    const err = new ClockDriftError(3, 2);
    expect(err).toBeInstanceOf(Error);
  });

  test("ClockDriftError includes max drift in message", () => {
    const err = new ClockDriftError(6, 5);
    expect(err.message).toContain("5");
    expect(err.message).toContain("6");
  });
});

describe("checkClockSync resilience", () => {
  test("fails closed on unreachable server", async () => {
    const status = await checkClockSync("http://localhost:19999/invalid");
    expect(status.synchronized).toBe(false);
    expect(status.offsetSeconds).toBe(Infinity);
    expect(status.source).toContain("unverified");
  });
});
