import type { NextConfig } from "next";

const API_URL = process.env.API_URL ?? "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  // The Docker image runs the self-contained server (node server.js); `npm run start` keeps working without it.
  output: process.env.NEXT_OUTPUT === "standalone" ? "standalone" : undefined,
  // Dev server blocks /_next/* requests from non-localhost origins, which leaves the page blank.
  // Opening the dev server from another machine? Set DEV_ORIGINS, e.g. DEV_ORIGINS=192.168.1.27,pentest-box
  allowedDevOrigins: ["127.0.0.1", "localhost", ...(process.env.DEV_ORIGINS ?? "").split(",").map((o) => o.trim()).filter(Boolean)],
  // Keep the dev-tools badge away from the sidebar's bottom-left controls.
  devIndicators: { position: "bottom-right" },
  experimental: {
    // Rewrites buffer request bodies (default 10MB). Keep above backend MAX_UPLOAD_MB (15)
    // so oversized uploads get a clean 413 from FastAPI instead of a truncated body.
    proxyClientMaxBodySize: "25mb",
    // AI suggestions can take longer than the 30 s default proxy timeout.
    proxyTimeout: 120_000,
  },
  // The browser talks only to Next.js; /api/* is proxied to FastAPI so the
  // HttpOnly session cookie stays first-party (SameSite=Strict).
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API_URL}/api/:path*` }];
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "same-origin" },
        ],
      },
    ];
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
