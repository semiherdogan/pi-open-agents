import { formatElapsed } from "../subagent/elapsed.ts";
import { formatLivePhase } from "../subagent/timing-format.ts";
import { Phase, type TimingSnapshot } from "../subagent/timing.ts";

const MIN_RATE_WINDOW_MS = 1000;
const MS_PER_SECOND = 1000;

export function formatCompactActivity(timing: TimingSnapshot): string {
  const elapsed = Object.entries(timing.totals).reduce(
    (sum, [phase, ms]) => phase === Phase.idle ? sum : sum + ms, 0,
  );
  const parts = [`⏱ ${formatElapsed(elapsed)}`];
  if (timing.outputTokens > 0 && timing.totals.streaming >= MIN_RATE_WINDOW_MS) {
    parts.push(`${Math.round(timing.outputTokens / (timing.totals.streaming / MS_PER_SECOND))} tok/s`);
  }
  if (timing.failures > 0) parts.push(`errors ${timing.failures}`);
  if (timing.totals.retry > 0) parts.push(`retry ${formatElapsed(timing.totals.retry)}`);
  return parts.join(" · ");
}

export function formatCompactLiveActivity(timing: TimingSnapshot): string {
  const phase = formatLivePhase(timing, timing.at);
  if (timing.phase === Phase.streaming) return phase.split(" · ")[0]!;
  if (timing.phase === Phase.retry) return phase.split(": ")[0]!;
  return phase;
}
