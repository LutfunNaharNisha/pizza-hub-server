import app from "../src/app.js";

// Catch-all for /api/* (filesystem routing — no rewrite needed).
// NOTE: the ".js" extension is required for NodeNext/ESM resolution
// when Vercel transpiles this entry separately from api/index.ts.
export default app;
