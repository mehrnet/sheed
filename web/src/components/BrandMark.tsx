export function BrandMark(props: { size?: number; class?: string }) {
  return (
    <svg
      class={props.class}
      width={props.size ?? 24}
      height={props.size ?? 24}
      viewBox="0 0 64 64"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="sheed-tile" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#0f172a" />
          <stop offset="1" stop-color="#12142e" />
        </linearGradient>
        <linearGradient id="sheed-wrench" x1="10" y1="54" x2="54" y2="10" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#4f46e5" />
          <stop offset="0.55" stop-color="#8b5cf6" />
          <stop offset="1" stop-color="#e879f9" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="16" fill="url(#sheed-tile)" />
      <g transform="translate(11 11) scale(1.75)">
        <path
          fill="url(#sheed-wrench)"
          d="M22.7 19l-9.1-9.1c.9-2.3.4-5-1.5-6.9-2-2-5-2.4-7.4-1.3L9 6 6 9 1.6 4.7C.4 7.1.9 10.1 2.9 12.1c1.9 1.9 4.6 2.4 6.9 1.5l9.1 9.1c.4.4 1 .4 1.4 0l2.3-2.3c.4-.4.4-1 0-1.4z"
        />
      </g>
    </svg>
  );
}
