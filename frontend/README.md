# PenRep web app

Next.js frontend of PenRep. It proxies `/api/*` to the FastAPI backend.

```bash
npm install
npm run dev      # http://localhost:3000, expects the backend on http://127.0.0.1:8000
npm run lint
npm run build
```

See the [main README](../README.md) for setup, configuration (`API_URL`, `DEV_ORIGINS`) and deployment.
