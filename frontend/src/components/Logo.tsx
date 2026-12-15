export function Logo({ size = 32, className = "" }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" className={`shrink-0 ${className}`} aria-hidden>
      <circle cx="50" cy="50" r="50" fill="#F04E23" />
      <g transform="rotate(40 50 50) translate(10 10.2) scale(.8)">
        <path d="M31 12H69V31C69 47 61 61 50 90C39 61 31 47 31 31Z" fill="#fff" />
        <rect x="28" y="22" width="44" height="4.2" fill="#F04E23" />
        <circle cx="50" cy="45" r="7.8" fill="#F04E23" />
        <path d="M46.9 49H53.1L50.9 90H49.1Z" fill="#F04E23" />
      </g>
    </svg>
  );
}
