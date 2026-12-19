// Date-driven festive decorations for the public status page.
// No backend switch: the season is decided by the visitor's local date.

export type FestiveSeason = "christmas";

const CHRISTMAS_START_DAY = 20; // Dec 20
const CHRISTMAS_END_DAY = 26; // Dec 26 (inclusive)
const STORAGE_KEY = "status-festive-off";

export function detectFestiveSeason(date: Date): FestiveSeason | null {
  // `?festive=christmas` forces the decorations on (handy for previewing),
  // `?festive=off` forces them off.
  try {
    const override = new URLSearchParams(window.location.search).get("festive");
    if (override === "christmas") return "christmas";
    if (override === "off") return null;
  } catch {
    // Ignore malformed URLs.
  }
  const month = date.getMonth(); // 0-based
  const day = date.getDate();
  if (month === 11 && day >= CHRISTMAS_START_DAY && day <= CHRISTMAS_END_DAY) {
    return "christmas";
  }
  return null;
}

// The visitor's "off" choice is remembered per season and year, so it does not
// silently suppress next year's decorations.
function seasonKey(season: FestiveSeason, date: Date): string {
  return `${season}-${date.getFullYear()}`;
}

export function readFestiveDismissed(season: FestiveSeason, date: Date): boolean {
  try {
    return window.localStorage.getItem(STORAGE_KEY) === seasonKey(season, date);
  } catch {
    return false;
  }
}

export function writeFestiveDismissed(season: FestiveSeason, date: Date, dismissed: boolean) {
  try {
    if (dismissed) {
      window.localStorage.setItem(STORAGE_KEY, seasonKey(season, date));
    } else {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  } catch {
    // Ignore storage access errors.
  }
}

export function prefersReducedMotion(): boolean {
  return Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches);
}
