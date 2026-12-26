import cors from "cors";
import dotenv from "dotenv";
import express, { NextFunction, Request, Response } from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { Db, MongoClient, ObjectId } from "mongodb";
import Stripe from "stripe";

dotenv.config();

/* ------------------------------------------------------------------ */
/* Config                                                              */
/* ------------------------------------------------------------------ */
const PORT = Number(process.env.PORT || 5000);
const CLIENT_URL = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/$/, "");
const BETTER_AUTH_URL = (process.env.BETTER_AUTH_URL || "").replace(/\/$/, "");
const JWT_SECRET = process.env.JWT_SECRET || process.env.BETTER_AUTH_SECRET || "";
const PRICE_USD = 999; // $9.99 / month Premium (when no STRIPE_PRICE_ID)
const FREE_ACTIVE_LIMIT = 3;

export const CATEGORIES = [
  "Classic Pizzas",
  "Vegetarian Pizzas",
  "Meat Lovers",
  "Specialty / Gourmet Pizzas",
  "Sides & Appetizers",
  "Beverages & Desserts",
] as const;

/* ------------------------------------------------------------------ */
/* Mongo (cached promise — safe across Vercel serverless invocations)  */
/* ------------------------------------------------------------------ */
let clientPromise: Promise<MongoClient> | null = null;
function getClient(): Promise<MongoClient> {
  if (!clientPromise) {
    const uri = process.env.MONGODB_URI;
    if (!uri) return Promise.reject(new Error("MONGODB_URI is not set"));
    const client = new MongoClient(uri, { maxPoolSize: 10 });
    clientPromise = client.connect();
  }
  return clientPromise;
}
async function db(): Promise<Db> {
  const client = await getClient();
  return client.db(process.env.DB_NAME || undefined);
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */
const escapeRegex = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const isId = (s: string) => ObjectId.isValid(s);
const oid = (s: string) => new ObjectId(s);

type AnyDoc = Record<string, any>;
interface AuthRequest extends Request {
  user?: AnyDoc;
}
const invalid = (res: Response, msg: string, code = 400) =>
  res.status(code).json({ success: false, message: msg });

function effectivePlan(user: AnyDoc): "free" | "premium" {
  if (user.subscriptionPlan !== "premium") return "free";
  const exp = user.subscriptionExpiresAt ? new Date(user.subscriptionExpiresAt) : null;
  if (exp && exp.getTime() < Date.now()) {
    // Lazily downgrade expired Premium subscriptions.
    db().then((d) => d.collection("users").updateOne({ _id: user._id }, { $set: { subscriptionPlan: "free" } })).catch(() => {});
    return "free";
  }
  return "premium";
}

function publicUser(user: AnyDoc): AnyDoc {
  return {
    id: String(user._id),
    name: user.name || "",
    email: user.email || "",
    image: user.image || null,
    role: user.role || "customer",
    isBlocked: Boolean(user.isBlocked),
    businessName: user.businessName || "",
    subscriptionPlan: effectivePlan(user),
    subscriptionExpiresAt: user.subscriptionExpiresAt || null,
    createdAt: user.createdAt || null,
  };
}

async function findUserById(id: string): Promise<AnyDoc | null> {
  const d = await db();
  if (isId(id)) {
    const byOid = await d.collection("users").findOne({ _id: oid(id) });
    if (byOid) return byOid;
  }
  return d.collection("users").findOne({ _id: id as any });
}

/* ------------------------------------------------------------------ */
/* JWT verification — Better Auth JWTs (via JWKS) + HS256 fallback     */
/* ------------------------------------------------------------------ */
let remoteJwks: ReturnType<typeof createRemoteJWKSet> | null = null;
function getRemoteJwks() {
  if (!BETTER_AUTH_URL) return null;
  if (!remoteJwks) remoteJwks = createRemoteJWKSet(new URL(`${BETTER_AUTH_URL}/api/auth/jwks`));
  return remoteJwks;
}

async function verifyToken(token: string): Promise<AnyDoc> {
  const errors: unknown[] = [];
  const jwks = getRemoteJwks();
  if (jwks) {
    try {
      const { payload } = await jwtVerify(token, jwks);
      return payload as AnyDoc;
    } catch (e) { errors.push(e); }
  }
  if (JWT_SECRET) {
    try {
      const { payload } = await jwtVerify(token, new TextEncoder().encode(JWT_SECRET));
      return payload as AnyDoc;
    } catch (e) { errors.push(e); }
  }
  throw new Error("Invalid or expired token");
}

async function authMiddleware(req: AuthRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return invalid(res, "Unauthorized: missing token", 401);
  let payload: AnyDoc;
  try {
    payload = await verifyToken(token);
  } catch {
    return invalid(res, "Unauthorized: invalid or expired token", 401);
  }
  const userId = String(payload.sub || payload.id || "");
  if (!userId) return invalid(res, "Unauthorized: invalid token subject", 401);
  const user = await findUserById(userId);
  if (!user) return invalid(res, "Unauthorized: user not found", 401);
  if (user.isBlocked) return invalid(res, "Your account is blocked. Contact support.", 403);
  req.user = user;
  next();
}

const requireRole =
  (...roles: string[]) =>
  (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.user) return invalid(res, "Unauthorized", 401);
    if (!roles.includes(req.user.role)) return invalid(res, "Forbidden: insufficient permissions", 403);
    next();
  };

/* ------------------------------------------------------------------ */
/* Serializers                                                         */
/* ------------------------------------------------------------------ */
async function vendorMap(ids: string[]): Promise<Map<string, AnyDoc>> {
  const map = new Map<string, AnyDoc>();
  if (!ids.length) return map;
  const d = await db();
  const docs = await d.collection("users").find({ _id: { $in: ids.filter(isId).map(oid) } }).toArray();
  for (const u of docs) map.set(String(u._id), u);
  return map;
}

function serializeItem(doc: AnyDoc, vendors?: Map<string, AnyDoc>): AnyDoc {
  const v = vendors?.get(String(doc.vendorId));
  const images: string[] = Array.isArray(doc.images) && doc.images.length ? doc.images : doc.image ? [doc.image] : [];
  return {
    id: String(doc._id),
    vendorId: String(doc.vendorId),
    itemName: doc.itemName,
    category: doc.category,
    description: doc.description || "",
    price: Number(doc.price) || 0,
    location: doc.location || "",
    images,
    image: images[0] || "",
    status: doc.status || "pending",
    isActive: doc.isActive !== false,
    createdAt: doc.createdAt || null,
    vendor: v
      ? {
          id: String(v._id),
          name: v.name || "Restaurant",
          businessName: v.businessName || v.name || "Restaurant",
          image: v.image || null,
          subscriptionPlan: effectivePlan(v),
        }
      : { id: String(doc.vendorId), name: "Restaurant", businessName: "Restaurant", subscriptionPlan: "free" },
  };
}

async function serializeOrder(doc: AnyDoc): Promise<AnyDoc> {
  const d = await db();
  const [item, customer, vendor] = await Promise.all([
    isId(String(doc.itemId)) ? d.collection("menuItems").findOne({ _id: oid(String(doc.itemId)) }) : null,
    findUserById(String(doc.customerId)),
    findUserById(String(doc.vendorId)),
  ]);
  return {
    id: String(doc._id),
    itemId: String(doc.itemId),
    vendorId: String(doc.vendorId),
    customerId: String(doc.customerId),
    deliveryDate: doc.deliveryDate,
    deliveryAddress: doc.deliveryAddress,
    message: doc.message || "",
    status: doc.status,
    createdAt: doc.createdAt || null,
    item: item ? { id: String(item._id), itemName: item.itemName, image: (item.images || [])[0] || item.image || "", price: item.price, category: item.category } : null,
    customer: customer ? { id: String(customer._id), name: customer.name, email: customer.email, image: customer.image || null } : null,
    vendor: vendor ? { id: String(vendor._id), name: vendor.name, businessName: vendor.businessName || vendor.name, image: vendor.image || null } : null,
  };
}

/* ------------------------------------------------------------------ */
/* App                                                                 */
/* ------------------------------------------------------------------ */
const app = express();
app.set("trust proxy", 1);

const allowedVerce = /\.vercel\.app$/;
app.use(
  cors({
    credentials: true,
    origin(origin, cb) {
      if (!origin) return cb(null, true);
      const ok =
        origin === CLIENT_URL ||
        origin.startsWith("http://localhost:") ||
        origin.startsWith("http://127.0.0.1:") ||
        allowedVerce.test(new URL(origin).hostname);
      cb(ok ? null : new Error("CORS: origin not allowed"), ok);
    },
  })
);

/* Stripe webhook MUST receive the raw body — register before express.json() */
app.post("/api/stripe/webhook", express.raw({ type: "application/json" }), async (req: AuthRequest, res: Response) => {
  const stripe = getStripe();
  const sig = req.headers["stripe-signature"] as string | undefined;
  if (!stripe || !process.env.STRIPE_WEBHOOK_SECRET || !sig) {
    return res.status(400).json({ success: false, message: "Stripe webhook is not configured" });
  }
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch {
    return res.status(400).json({ success: false, message: "Invalid webhook signature" });
  }
  try {
    if (event.type === "checkout.session.completed") {
      const s = event.data.object as Stripe.Checkout.Session;
      const vendorId = s.metadata?.vendorId || s.client_reference_id || "";
      if (vendorId && (s.payment_status === "paid" || s.status === "complete")) {
        await activatePremium(vendorId, s.id, s.subscription ? String(s.subscription) : undefined, Number(s.amount_total || PRICE_USD), String(s.currency || "usd").toUpperCase());
      }
    } else if (event.type === "customer.subscription.deleted") {
      const sub = event.data.object as Stripe.Subscription;
      await downgradeBySubscriptionId(String(sub.id));
    } else if (event.type === "customer.subscription.updated") {
      const sub = event.data.object as Stripe.Subscription;
      if (sub.status === "canceled" || sub.status === "unpaid" || sub.status === "incomplete_expired") {
        await downgradeBySubscriptionId(String(sub.id));
      }
    }
  } catch (e) {
    console.error("[webhook]", e);
  }
  res.json({ received: true });
});

app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true }));

/* ------------------------------------------------------------------ */
/* Stripe helpers                                                      */
/* ------------------------------------------------------------------ */
function getStripe(): Stripe | null {
  return process.env.STRIPE_SECRET_KEY ? new Stripe(process.env.STRIPE_SECRET_KEY) : null;
}

async function activatePremium(vendorId: string, stripeSessionId: string, stripeSubscriptionId?: string, amount = PRICE_USD, currency = "USD") {
  const d = await db();
  const expires = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  const user = await findUserById(vendorId);
  if (!user) return;
  await d.collection("users").updateOne(
    { _id: user._id },
    { $set: { subscriptionPlan: "premium", subscriptionExpiresAt: expires, updatedAt: new Date() } }
  );
  const txAt = new Date();
  const existing = await d.collection("transactions").findOne({ stripeSessionId });
  const tx: AnyDoc = {
    vendorId: String(user._id),
    plan: "premium",
    amount: amount / 100,
    currency,
    stripeSessionId,
    stripeSubscriptionId: stripeSubscriptionId || null,
    status: "completed",
    updatedAt: txAt,
  };
  if (existing) {
    await d.collection("transactions").updateOne({ _id: existing._id }, { $set: tx });
  } else {
    await d.collection("transactions").insertOne({ ...tx, createdAt: txAt });
  }
}

async function downgradeBySubscriptionId(subscriptionId: string) {
  const d = await db();
  const tx = await d.collection("transactions").findOne({ stripeSubscriptionId: subscriptionId });
  const vendorId = tx?.vendorId;
  if (!vendorId) return;
  const user = await findUserById(String(vendorId));
  if (user) {
    await d.collection("users").updateOne({ _id: user._id }, { $set: { subscriptionPlan: "free", subscriptionExpiresAt: null, updatedAt: new Date() } });
  }
}

/* ------------------------------------------------------------------ */
/* Health / root                                                       */
/* ------------------------------------------------------------------ */
app.get("/", (_req, res) => res.json({ success: true, message: "PizzaHub API is running" }));
app.get("/api/health", async (_req, res) => {
  try {
    await db();
    res.json({ success: true, message: "PizzaHub API is healthy", db: "connected" });
  } catch (e: any) {
    res.status(503).json({ success: false, message: `Database unavailable: ${e.message}` });
  }
});

/* ------------------------------------------------------------------ */
/* Fallthroughs                                                        */
/* ------------------------------------------------------------------ */
app.use("/api", (_req, res) => invalid(res, "API route not found", 404));
app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
  console.error("[api error]", err);
  res.status(err.status || 500).json({ success: false, message: err.message || "Internal server error" });
});

export default app;

// Local / `npm run dev` only. On Vercel, api/index.ts exports the app
// as a serverless handler and this block is skipped (VERCEL=1).
if (!process.env.VERCEL && !process.env.SKIP_LISTEN) {
  app.listen(PORT, () => console.log(`PizzaHub API listening on http://localhost:${PORT}`));
}
