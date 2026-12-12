export function formatUtcClock(nowMs: number): string {
  return `UTC ${new Date(nowMs).toISOString().slice(11, 19)}`;
}
