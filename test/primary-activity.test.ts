import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it, mock } from "node:test";

import { PROFILE_STATUS_KEY } from "../src/profile/runtime.ts";
import { ACTIVITY_STATUS_KEY, registerActivityStatus } from "../src/primary/activity.ts";

describe("activity status key order", () => {
  it("sorts immediately after the profile key and after the adhd keys", () => {
    const keys = ["i-have-adhd", "i-have-adhd-review-gate", PROFILE_STATUS_KEY, ACTIVITY_STATUS_KEY];
    const shuffled = [ACTIVITY_STATUS_KEY, "i-have-adhd-review-gate", PROFILE_STATUS_KEY, "i-have-adhd"];
    assert.deepEqual(shuffled.sort((a, b) => a.localeCompare(b)), keys);
  });
});

type Handler = (event: { type: string }, ctx: unknown) => void;

function harness(hasUI = true) {
  let t = 0;
  const handlers = new Map<string, Handler>();
  const statuses: Array<string | undefined> = [];
  const notifications: string[] = [];
  let command: ((args: string, ctx: unknown) => Promise<void>) | undefined;
  const ctx = {
    hasUI,
    ui: {
      notify(text: string) { notifications.push(text); },
      theme: { fg: (color: string, text: string) => `${color}:${text}` },
      setStatus(key: string, text: string | undefined) {
        assert.equal(key, ACTIVITY_STATUS_KEY);
        statuses.push(text);
      },
    },
  };
  const pi = {
    registerCommand(_name: string, options: { handler: typeof command }) { command = options.handler; },
    on(name: string, handler: Handler) {
      handlers.set(name, handler);
    },
  };
  registerActivityStatus(pi as never, { now: () => t });
  return {
    statuses,
    notifications,
    runCommand: () => command!("", ctx),
    advance(ms: number) {
      t += ms;
    },
    emit(event: { type: string } & Record<string, unknown>) {
      handlers.get(event.type)?.(event, ctx);
    },
    last: () => statuses[statuses.length - 1],
  };
}

const assistantEnd = (extra: Record<string, unknown> = {}) => ({
  type: "message_end",
  message: { role: "assistant", ...extra },
});

describe("registerActivityStatus", () => {
  beforeEach(() => {
    mock.timers.enable({ apis: ["setInterval"] });
  });

  afterEach(() => {
    mock.timers.reset();
  });

  it("shows what the run is waiting on and flags a silent provider", () => {
    const h = harness();
    h.emit({ type: "agent_start" });
    assert.equal(h.last(), "dim:processing 0s");
    h.emit({ type: "turn_start" });
    assert.equal(h.last(), "dim:waiting for provider 0s");
    h.advance(31000);
    mock.timers.tick(1000);
    assert.equal(h.last(), "warning:waiting for provider 31s");
  });

  it("tells a responding provider from a silent one", () => {
    const h = harness();
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    h.emit({ type: "after_provider_response", status: 200, headers: {} });
    assert.equal(h.last(), "dim:waiting for first token 0s");
  });

  it("names the running tool, then summarizes the run once settled", () => {
    const h = harness();
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    h.advance(6000);
    h.emit(assistantEnd({ usage: { output: 50 } }));
    h.emit({ type: "tool_execution_start", toolCallId: "t1", toolName: "subagent" });
    assert.equal(h.last(), "dim:running subagent 0s");
    h.advance(3000);
    h.emit({ type: "tool_execution_end", toolCallId: "t1" });
    h.emit({ type: "agent_end", messages: [] });
    h.emit({ type: "agent_settled", aborted: false });
    assert.equal(h.last(), "dim:⏱ 9s");

    const count = h.statuses.length;
    h.advance(5000);
    mock.timers.tick(5000);
    assert.equal(h.statuses.length, count);
  });

  it("shows the completed output rate without a live metric breakdown", () => {
    const h = harness();
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    h.emit({ type: "message_update", assistantMessageEvent: { type: "text_delta", delta: "hello" } });
    h.advance(2000);
    mock.timers.tick(1000);
    assert.equal(h.last(), "dim:writing 2s");
    h.emit(assistantEnd({ usage: { output: 168 } }));
    h.emit({ type: "agent_settled" });
    assert.equal(h.last(), "dim:⏱ 2s · 84 tok/s");
  });

  it("starts the breakdown over for the next run", () => {
    const h = harness();
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    h.advance(6000);
    h.emit(assistantEnd());
    h.emit({ type: "agent_settled", aborted: false });

    h.advance(60000);
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    assert.equal(h.last(), "dim:waiting for provider 0s");
    h.advance(1000);
    h.emit(assistantEnd());
    h.emit({ type: "agent_settled", aborted: false });
    assert.equal(h.last(), "dim:⏱ 1s");
  });

  it("flags a provider error and keeps counting it across the retry", () => {
    const h = harness();
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    h.advance(2000);
    h.emit(assistantEnd({ stopReason: "error", errorMessage: "503 Service Unavailable" }));
    assert.equal(h.last(), "error:provider error 0s");
    h.emit({ type: "agent_end", messages: [] });
    h.advance(4000);
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    assert.equal(h.last(), "dim:waiting for provider 0s · 1 failed");
    h.advance(1000);
    h.emit(assistantEnd());
    h.emit({ type: "agent_settled", aborted: false });
    assert.equal(h.last(), "dim:⏱ 7s · errors 1 · retry 4s");
  });

  it("shows the last completed breakdown during a new run and clears it on shutdown", async () => {
    const h = harness();
    await h.runCommand();
    assert.equal(h.notifications.at(-1), "No completed run in this session.");
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    h.advance(2000);
    h.emit(assistantEnd());
    h.emit({ type: "agent_settled" });
    h.emit({ type: "agent_start" });
    await h.runCommand();
    assert.equal(h.notifications.at(-1), "model 2s (wait 2s)");
    h.emit({ type: "session_shutdown" });
    await h.runCommand();
    assert.equal(h.notifications.at(-1), "No completed run in this session.");
  });

  it("stays silent without a UI", () => {
    const h = harness(false);
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    assert.deepEqual(h.statuses, []);
  });

  it("clears the status and stops ticking on shutdown", () => {
    const h = harness();
    h.emit({ type: "agent_start" });
    h.emit({ type: "turn_start" });
    h.emit({ type: "session_shutdown", reason: "quit" });
    assert.equal(h.last(), undefined);
    const count = h.statuses.length;
    h.advance(5000);
    mock.timers.tick(5000);
    assert.equal(h.statuses.length, count);
  });
});
