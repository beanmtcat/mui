import { memo, useEffect, useState } from "react";
import { formatUtcClock } from "./headerClockFormat";

export { formatUtcClock };

export const HeaderClock = memo(function HeaderClock() {
  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);
  return <span className="headerClock mono">{formatUtcClock(nowMs)}</span>;
});
HeaderClock.displayName = "HeaderClock";
