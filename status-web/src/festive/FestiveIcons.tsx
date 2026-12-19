export function SnowflakeIcon({ size = 15 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 2v20M3.34 7l17.32 10M3.34 17L20.66 7" />
      <path d="M9.5 3.5L12 6l2.5-2.5M9.5 20.5L12 18l2.5 2.5" />
    </svg>
  );
}

export function ChristmasTreeIcon() {
  return (
    <svg className="festiveTree" width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 1.5l1.1 2.2 2.4.3-1.8 1.6.5 2.4L12 6.8 9.8 8l.5-2.4L8.5 4l2.4-.3z" fill="#f5c542" />
      <path d="M12 6.5l5 6h-2.4l4.4 5.5H5l4.4-5.5H7z" fill="#16a34a" />
      <rect x="10.6" y="18" width="2.8" height="3.5" rx="0.6" fill="#a16207" />
      <circle cx="10" cy="11.6" r="0.9" fill="#ef4444" />
      <circle cx="14.2" cy="15" r="0.9" fill="#f5c542" />
      <circle cx="9.2" cy="16.2" r="0.9" fill="#38bdf8" />
    </svg>
  );
}
