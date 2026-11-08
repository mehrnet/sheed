export function BrandMark(props: { size?: number; class?: string }) {
  return (
    <svg
      class={props.class}
      width={props.size ?? 24}
      height={props.size ?? 24}
      viewBox="0 0 45.26 45.26"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="brand-indigo-magenta" x1="0%" y1="100%" x2="100%" y2="0%">
          <stop offset="0%" stop-color="#4f46e5" />
          <stop offset="100%" stop-color="#e879f9" />
        </linearGradient>
        <linearGradient id="brand-indigo-magenta-reverse" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#4f46e5" />
          <stop offset="100%" stop-color="#e879f9" />
        </linearGradient>
        <linearGradient id="brand-mask-dark" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#0f172a" />
          <stop offset="100%" stop-color="#12142e" />
        </linearGradient>
      </defs>
      <g transform="translate(22.63 22.63)">
        <rect
          x="-16"
          y="-16"
          width="32"
          height="32"
          rx="4.1"
          fill="url(#brand-indigo-magenta-reverse)"
          transform="rotate(45)"
        />
        <rect
          x="-16"
          y="-16"
          width="32"
          height="32"
          rx="4.1"
          fill="url(#brand-indigo-magenta)"
          opacity="0.96"
        />
        <circle cx="0" cy="0" r="9" fill="url(#brand-mask-dark)" />
        <circle cx="0" cy="0" r="5" fill="#e879f9" />
      </g>
    </svg>
  );
}
