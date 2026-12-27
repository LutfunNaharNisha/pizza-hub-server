// Promote an existing registered user to Admin (no public admin signup).
// Usage:  npm run make-admin -- you@example.com
// Requires MONGODB_URI in .env (same database as the frontend).
import { MongoClient } from "mongodb";
import dotenv from "dotenv";

dotenv.config();

const email = process.argv[2];
if (!email) {
  console.error("Usage: npm run make-admin -- <email>");
  process.exit(1);
}
if (!process.env.MONGODB_URI) {
  console.error("MONGODB_URI is not set (copy .env.example to .env)");
  process.exit(1);
}

const client = new MongoClient(process.env.MONGODB_URI);
await client.connect();
const db = client.db(process.env.DB_NAME || "pizzahub");
const result = await db
  .collection("users")
  .updateOne({ email: email.toLowerCase() }, { $set: { role: "admin", updatedAt: new Date() } });

if (result.matchedCount === 0) {
  console.error(`No user found with email ${email}. Sign up first (as Customer), then rerun.`);
} else {
  const user = await db.collection("users").findOne({ email: email.toLowerCase() });
  console.log(`Done. ${user.email} is now an Admin (role=${user.role}). Sign in again to see the Admin Dashboard.`);
}
await client.close();
