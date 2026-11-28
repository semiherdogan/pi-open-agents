/**
 * Footer status for the primary agent: what the run is blocked on right now
 * (the provider, the first token, a tool, a retry) and where the last run
 * spent its time.
 */

import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

import { PROFILE_STATUS_KEY } from "../profile/runtime.ts";
import {
  createTimingTracker,
  Phase,
  TimingEventType,
  type TimingTracker,
} from "../subagent/timing.ts";
import {
  formatTimingSummary,
  timingSeverity,
} from "../subagent/timing-format.ts";
import { formatCompactActivity, formatCompactLiveActivity } from "./activity-format.ts";

// Pi's footer sorts statuses by key (localeCompare). Prefixing with the profile
// key places this status immediately right of the profile status.
export const ACTIVITY_STATUS_KEY = `${PROFILE_STATUS_KEY}-activity`;

const TICK_MS = 1000;
const SHUTDOWN_EVENT = "session_shutdown";

export interface ActivityStatusOptions {
  now?: () => number;
}

export function registerActivityStatus(
  pi: ExtensionAPI,
  options: ActivityStatusOptions = {},
): void {
  const now = options.now ?? Date.now;
  let tracker: TimingTracker = createTimingTracker(now, Phase.idle);
  let latest: ExtensionContext | undefined;
  let interval: ReturnType<typeof setInterval> | undefined;
  let shown: string | undefined;
  let lastSummary: string | undefined;

  pi.registerCommand("last-run", {
    description: "Show the last completed primary run timing breakdown",
    handler: async (_args, ctx) => {
      if (ctx.hasUI) ctx.ui.notify(lastSummary ?? "No completed run in this session.", "info");
    },
  });

  const show = (ctx: ExtensionContext, text: string | undefined) => {
    if (text === shown) return;
    shown = text;
    ctx.ui.setStatus(ACTIVITY_STATUS_KEY, text);
  };

  const stopTicking = () => {
    if (!interval) return;
    clearInterval(interval);
    interval = undefined;
  };

  const refresh = () => {
    const ctx = latest;
    if (!ctx) return;
    const timing = tracker.snapshot();
    if (timing.phase === Phase.idle) {
      stopTicking();
      show(ctx, lastSummary === undefined ? undefined : ctx.ui.theme.fg("dim", formatCompactActivity(timing)));
      return;
    }
    // The elapsed part of the label only moves with the clock, not with events.
    if (!interval) {
      interval = setInterval(refresh, TICK_MS);
      interval.unref?.();
    }
    show(
      ctx,
      ctx.ui.theme.fg(timingSeverity(timing, timing.at), formatCompactLiveActivity(timing)),
    );
  };

  const feed = (event: { type: string }, ctx: ExtensionContext) => {
    if (!ctx.hasUI) return;
    // Retries restart the agent inside one run, so only an idle tracker starts over.
    if (event.type === TimingEventType.agentStart && tracker.snapshot().phase === Phase.idle) {
      tracker = createTimingTracker(now, Phase.other);
    }
    const changed = tracker.handle(event);
    if (!changed && event.type !== TimingEventType.agentStart) return;
    latest = ctx;
    if (event.type === TimingEventType.agentSettled) {
      lastSummary = formatTimingSummary(tracker.snapshot()) ?? "No timing breakdown available for the last run.";
    }
    refresh();
  };

  pi.on(TimingEventType.agentStart, feed);
  pi.on(TimingEventType.agentEnd, feed);
  pi.on(TimingEventType.agentSettled, feed);
  pi.on(TimingEventType.turnStart, feed);
  pi.on(TimingEventType.messageStart, feed);
  pi.on(TimingEventType.messageUpdate, feed);
  pi.on(TimingEventType.messageEnd, feed);
  pi.on(TimingEventType.toolStart, feed);
  pi.on(TimingEventType.toolEnd, feed);
  pi.on(TimingEventType.providerResponse, feed);

  pi.on(SHUTDOWN_EVENT, (_event, ctx) => {
    stopTicking();
    latest = undefined;
    shown = undefined;
    lastSummary = undefined;
    tracker = createTimingTracker(now, Phase.idle);
    if (ctx.hasUI) ctx.ui.setStatus(ACTIVITY_STATUS_KEY, undefined);
  });
}
