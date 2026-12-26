import app from "../src/app";

// Vercel serverless entrypoint. vercel.json rewrites every path here,
// so /api/* routes (and /) reach the Express app without 404s.
export default app;
