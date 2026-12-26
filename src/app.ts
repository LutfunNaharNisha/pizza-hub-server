import cors from "cors";
import dotenv from "dotenv";
import express, { NextFunction, Request, Response } from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { Db, MongoClient, ObjectId } from "mongodb";
import Stripe from "stripe";

dotenv.config();

// Serverless safety net: a stray driver/DNS async error (observed with
// mongodb+srv inside Lambda-style sandboxes) must not kill the whole
// function process mid-request. Log it; per-request timeouts below then
// still produce a JSON response.
process.on("unhandledRejection", (reason) => {
	console.error("[unhandledRejection]", reason);
});
process.on("uncaughtException", (err) => {
	console.error("[uncaughtException]", err);
});

/* ------------------------------------------------------------------ */
/* Config                                                              */
/* ------------------------------------------------------------------ */
const PORT = Number(process.env.PORT || 5000);
const CLIENT_URL = (process.env.CLIENT_URL || "http://localhost:3000").replace(
	/\/$/,
	"",
);
const BETTER_AUTH_URL = (process.env.BETTER_AUTH_URL || "").replace(/\/$/, "");
const JWT_SECRET =
	process.env.JWT_SECRET || process.env.BETTER_AUTH_SECRET || "";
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
		// Fail fast (5s) instead of hanging past Vercel's function timeout,
// which would surface as FUNCTION_INVOCATION_FAILED instead of JSON.
		const client = new MongoClient(uri, { maxPoolSize: 10, serverSelectionTimeoutMS: 5000, connectTimeoutMS: 5000 });
		clientPromise = client.connect().catch((e) => {
			clientPromise = null; // allow retry on the next warm invocation
			throw e;
		});
	}
	return clientPromise;
}
async function db(): Promise<Db> {
	// Hard cap: if connect() stalls (blocked egress, SRV/DNS issues in the
	// sandbox), fail as a normal rejection instead of hanging the request.
	const client = await Promise.race([
		getClient(),
		new Promise<never>((_, reject) =>
			setTimeout(
				() => reject(new Error("Database connection timed out after 5s")),
				5000,
			),
		),
	]);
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
	const exp = user.subscriptionExpiresAt
		? new Date(user.subscriptionExpiresAt)
		: null;
	if (exp && exp.getTime() < Date.now()) {
		// Lazily downgrade expired Premium subscriptions.
		db()
			.then((d) =>
				d
					.collection("users")
					.updateOne(
						{ _id: user._id },
						{ $set: { subscriptionPlan: "free" } },
					),
			)
			.catch(() => {});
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
	if (!remoteJwks)
		remoteJwks = createRemoteJWKSet(
			new URL(`${BETTER_AUTH_URL}/api/auth/jwks`),
		);
	return remoteJwks;
}

async function verifyToken(token: string): Promise<AnyDoc> {
	const errors: unknown[] = [];
	const jwks = getRemoteJwks();
	if (jwks) {
		try {
			const { payload } = await jwtVerify(token, jwks);
			return payload as AnyDoc;
		} catch (e) {
			errors.push(e);
		}
	}
	if (JWT_SECRET) {
		try {
			const { payload } = await jwtVerify(
				token,
				new TextEncoder().encode(JWT_SECRET),
			);
			return payload as AnyDoc;
		} catch (e) {
			errors.push(e);
		}
	}
	throw new Error("Invalid or expired token");
}

async function authMiddleware(
	req: AuthRequest,
	res: Response,
	next: NextFunction,
) {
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
	if (!userId)
		return invalid(res, "Unauthorized: invalid token subject", 401);
	const user = await findUserById(userId);
	if (!user) return invalid(res, "Unauthorized: user not found", 401);
	if (user.isBlocked)
		return invalid(res, "Your account is blocked. Contact support.", 403);
	req.user = user;
	next();
}

const requireRole =
	(...roles: string[]) =>
	(req: AuthRequest, res: Response, next: NextFunction) => {
		if (!req.user) return invalid(res, "Unauthorized", 401);
		if (!roles.includes(req.user.role))
			return invalid(res, "Forbidden: insufficient permissions", 403);
		next();
	};

/* ------------------------------------------------------------------ */
/* Serializers                                                         */
/* ------------------------------------------------------------------ */
async function vendorMap(ids: string[]): Promise<Map<string, AnyDoc>> {
	const map = new Map<string, AnyDoc>();
	if (!ids.length) return map;
	const d = await db();
	const docs = await d
		.collection("users")
		.find({ _id: { $in: ids.filter(isId).map(oid) } })
		.toArray();
	for (const u of docs) map.set(String(u._id), u);
	return map;
}

function serializeItem(doc: AnyDoc, vendors?: Map<string, AnyDoc>): AnyDoc {
	const v = vendors?.get(String(doc.vendorId));
	const images: string[] =
		Array.isArray(doc.images) && doc.images.length
			? doc.images
			: doc.image
				? [doc.image]
				: [];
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
			: {
					id: String(doc.vendorId),
					name: "Restaurant",
					businessName: "Restaurant",
					subscriptionPlan: "free",
				},
	};
}

async function serializeOrder(doc: AnyDoc): Promise<AnyDoc> {
	const d = await db();
	const [item, customer, vendor] = await Promise.all([
		isId(String(doc.itemId))
			? d
					.collection("menuItems")
					.findOne({ _id: oid(String(doc.itemId)) })
			: null,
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
		item: item
			? {
					id: String(item._id),
					itemName: item.itemName,
					image: (item.images || [])[0] || item.image || "",
					price: item.price,
					category: item.category,
				}
			: null,
		customer: customer
			? {
					id: String(customer._id),
					name: customer.name,
					email: customer.email,
					image: customer.image || null,
				}
			: null,
		vendor: vendor
			? {
					id: String(vendor._id),
					name: vendor.name,
					businessName: vendor.businessName || vendor.name,
					image: vendor.image || null,
				}
			: null,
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
	}),
);

app.get("/health", (_req, res) => {
	res.status(200).json({
		success: true,
		message: "PizzaHub API is running",
	});
});

/* Stripe webhook MUST receive the raw body — register before express.json() */
app.post(
	"/api/stripe/webhook",
	express.raw({ type: "application/json" }),
	async (req: AuthRequest, res: Response) => {
		const stripe = getStripe();
		const sig = req.headers["stripe-signature"] as string | undefined;
		if (!stripe || !process.env.STRIPE_WEBHOOK_SECRET || !sig) {
			return res
				.status(400)
				.json({
					success: false,
					message: "Stripe webhook is not configured",
				});
		}
		let event: Stripe.Event;
		try {
			event = stripe.webhooks.constructEvent(
				req.body,
				sig,
				process.env.STRIPE_WEBHOOK_SECRET,
			);
		} catch {
			return res
				.status(400)
				.json({ success: false, message: "Invalid webhook signature" });
		}
		try {
			if (event.type === "checkout.session.completed") {
				const s = event.data.object as Stripe.Checkout.Session;
				const vendorId =
					s.metadata?.vendorId || s.client_reference_id || "";
				if (
					vendorId &&
					(s.payment_status === "paid" || s.status === "complete")
				) {
					await activatePremium(
						vendorId,
						s.id,
						s.subscription ? String(s.subscription) : undefined,
						Number(s.amount_total || PRICE_USD),
						String(s.currency || "usd").toUpperCase(),
					);
				}
			} else if (event.type === "customer.subscription.deleted") {
				const sub = event.data.object as Stripe.Subscription;
				await downgradeBySubscriptionId(String(sub.id));
			} else if (event.type === "customer.subscription.updated") {
				const sub = event.data.object as Stripe.Subscription;
				if (
					sub.status === "canceled" ||
					sub.status === "unpaid" ||
					sub.status === "incomplete_expired"
				) {
					await downgradeBySubscriptionId(String(sub.id));
				}
			}
		} catch (e) {
			console.error("[webhook]", e);
		}
		res.json({ received: true });
	},
);

app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true }));

/* ------------------------------------------------------------------ */
/* Stripe helpers                                                      */
/* ------------------------------------------------------------------ */
function getStripe(): Stripe | null {
	return process.env.STRIPE_SECRET_KEY
		? new Stripe(process.env.STRIPE_SECRET_KEY)
		: null;
}

async function activatePremium(
	vendorId: string,
	stripeSessionId: string,
	stripeSubscriptionId?: string,
	amount = PRICE_USD,
	currency = "USD",
) {
	const d = await db();
	const expires = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
	const user = await findUserById(vendorId);
	if (!user) return;
	await d
		.collection("users")
		.updateOne(
			{ _id: user._id },
			{
				$set: {
					subscriptionPlan: "premium",
					subscriptionExpiresAt: expires,
					updatedAt: new Date(),
				},
			},
		);
	const txAt = new Date();
	const existing = await d
		.collection("transactions")
		.findOne({ stripeSessionId });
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
		await d
			.collection("transactions")
			.updateOne({ _id: existing._id }, { $set: tx });
	} else {
		await d
			.collection("transactions")
			.insertOne({ ...tx, createdAt: txAt });
	}
}

async function downgradeBySubscriptionId(subscriptionId: string) {
	const d = await db();
	const tx = await d
		.collection("transactions")
		.findOne({ stripeSubscriptionId: subscriptionId });
	const vendorId = tx?.vendorId;
	if (!vendorId) return;
	const user = await findUserById(String(vendorId));
	if (user) {
		await d
			.collection("users")
			.updateOne(
				{ _id: user._id },
				{
					$set: {
						subscriptionPlan: "free",
						subscriptionExpiresAt: null,
						updatedAt: new Date(),
					},
				},
			);
	}
}

/* ------------------------------------------------------------------ */
/* Health / root                                                       */
/* ------------------------------------------------------------------ */
const BUILD_VERSION = "2.2.7-diag";
const envPresence = () => ({
	mongoUriSet: Boolean(process.env.MONGODB_URI),
	jwtSecretSet: Boolean(process.env.JWT_SECRET || process.env.BETTER_AUTH_SECRET),
	betterAuthUrlSet: Boolean(process.env.BETTER_AUTH_URL),
	clientUrlSet: Boolean(process.env.CLIENT_URL),
	stripeKeySet: Boolean(process.env.STRIPE_SECRET_KEY),
});
app.get("/", (_req, res) =>
	res.json({
		success: true,
		message: "PizzaHub API is running",
		version: BUILD_VERSION,
		env: envPresence(),
	}),
);
// TEMPORARY diagnostics: each endpoint performs exactly ONE step and
// responds, so the first one that dies pinpoints the crash. Remove after.
const diagOpts = { serverSelectionTimeoutMS: 5000, connectTimeoutMS: 5000 };
app.get("/diag0", (_req, res) => {
	res.json({ ok: true, pure: true });
});
app.get("/diag00", (_req, res) => {
	res.json({ ok: true, envSet: Boolean(process.env.MONGODB_URI) });
});
app.get("/diag1", (_req, res) => {
	res.json({ step: "diag1-no-prefix", url: _req.url, originalUrl: _req.originalUrl });
});
app.get("/api", (_req, res) => {
	res.json({ step: "api-bare", url: _req.url, originalUrl: _req.originalUrl });
});
app.get("/api/diag1", (_req, res) => {
	const uri = process.env.MONGODB_URI || "";
	res.json({
		step: 1,
		scheme: uri.startsWith("mongodb+srv") ? "srv" : uri.startsWith("mongodb") ? "standard" : "other",
		len: uri.length,
		dbName: process.env.DB_NAME || null,
	});
});
app.get("/api/diag2", (_req, res) => {
	try {
		const client = new MongoClient(process.env.MONGODB_URI || "", diagOpts);
		res.json({ step: 2, constructed: true, hasDb: Boolean(client) });
	} catch (e: any) {
		res.status(503).json({ step: 2, constructed: false, error: e.message });
	}
});
app.get("/api/diag3", async (_req, res) => {
	const client = new MongoClient(process.env.MONGODB_URI || "", diagOpts);
	try {
		await Promise.race([
			client.connect(),
			new Promise((_, reject) => setTimeout(() => reject(new Error("connect timed out 6s")), 6000)),
		]);
		res.json({ step: 3, connected: true });
	} catch (e: any) {
		res.status(503).json({ step: 3, connected: false, error: e.message });
	} finally {
		await client.close().catch(() => {});
	}
});
app.get("/api/diag4", async (_req, res) => {
	const client = new MongoClient(process.env.MONGODB_URI || "", diagOpts);
	try {
		await client.connect();
		const n = await client
			.db(process.env.DB_NAME || undefined)
			.collection("menuItems")
			.countDocuments();
		res.json({ step: 4, count: n });
	} catch (e: any) {
		res.status(503).json({ step: 4, error: e.message });
	} finally {
		await client.close().catch(() => {});
	}
});

app.get("/api/health", async (_req, res) => {
	try {
		// Hard 4s cap: always answer JSON well inside the function timeout,
		// even if the Mongo driver stalls on DNS/connect.
		await Promise.race([
			db(),
			new Promise((_, reject) =>
				setTimeout(() => reject(new Error("Database connection timed out after 4s")), 4000),
			),
		]);
		res.json({
			success: true,
			message: "PizzaHub API is healthy",
			db: "connected",
			version: BUILD_VERSION,
			env: envPresence(),
		});
	} catch (e: any) {
		res.status(503).json({
			success: false,
			message: `Database unavailable: ${e.message}`,
			version: BUILD_VERSION,
			env: envPresence(),
		});
	}
});

/* ------------------------------------------------------------------ */
/* Menu items                                                          */
/* ------------------------------------------------------------------ */
const publicItemFilter: AnyDoc = {
	status: "approved",
	isActive: { $ne: false },
};

async function listPublicItems(req: Request): Promise<AnyDoc[]> {
	const d = await db();
	const q = String(req.query.search || req.query.q || "").trim();
	const category = String(req.query.category || "").trim();
	const location = String(req.query.location || "").trim();
	const filter: AnyDoc = { ...publicItemFilter };
	if (q) filter.itemName = { $regex: escapeRegex(q), $options: "i" };
	if (category && category !== "All") filter.category = category;
	if (location)
		filter.location = { $regex: escapeRegex(location), $options: "i" };
	const sort = String(req.query.sort || "");
	const docs = await d
		.collection("menuItems")
		.find(filter)
		.sort({ createdAt: -1 })
		.limit(200)
		.toArray();
	const vendors = await vendorMap([
		...new Set(docs.map((x) => String(x.vendorId))),
	]);
	let items = docs.map((x) => serializeItem(x, vendors));
	// Premium vendors first for featured, then requested price sorting.
	items.sort((a, b) => {
		const pa = a.vendor?.subscriptionPlan === "premium" ? 0 : 1;
		const pb = b.vendor?.subscriptionPlan === "premium" ? 0 : 1;
		if (req.query.featured && pa !== pb) return pa - pb;
		return 0;
	});
	if (sort === "price-asc") items.sort((a, b) => a.price - b.price);
	if (sort === "price-desc") items.sort((a, b) => b.price - a.price);
	const limit = Number(req.query.limit || 0);
	if (limit > 0) items = items.slice(0, limit);
	return items;
}

app.get("/api/menu-items/meta", async (_req, res) => {
	try {
		const d = await db();
		const locations: string[] = await d
			.collection("menuItems")
			.distinct("location", publicItemFilter)
			.then((xs: string[]) => xs.filter(Boolean));
		res.json({ success: true, categories: [...CATEGORIES], locations });
	} catch (e: any) {
		res.status(503).json({ success: false, message: `Database unavailable: ${e.message}` });
	}
});

app.get("/api/menu-items/featured", async (req, res) => {
	try {
		const items = await listPublicItems({
			...req,
			query: { ...req.query, featured: "1" },
		} as any);
		res.json({
			success: true,
			data: items.slice(0, Number(req.query.limit || 6)),
		});
	} catch (e: any) {
		res.status(503).json({ success: false, message: `Database unavailable: ${e.message}` });
	}
});

app.get("/api/menu-items", async (req, res) => {
	try {
		const items = await listPublicItems(req);
		res.json({ success: true, data: items });
	} catch (e: any) {
		res.status(503).json({ success: false, message: `Database unavailable: ${e.message}` });
	}
});

app.get(
	"/api/menu-items/mine",
	authMiddleware,
	requireRole("vendor"),
	async (req: AuthRequest, res) => {
		const d = await db();
		const docs = await d
			.collection("menuItems")
			.find({ vendorId: String(req.user!._id) })
			.sort({ createdAt: -1 })
			.toArray();
		const vendors = await vendorMap([String(req.user!._id)]);
		res.json({
			success: true,
			data: docs.map((x) => serializeItem(x, vendors)),
		});
	},
);

app.get("/api/menu-items/:id", async (req: AuthRequest, res) => {
	if (!isId(String(req.params.id))) return invalid(res, "Invalid menu item id", 404);
	const d = await db();
	const doc = await d
		.collection("menuItems")
		.findOne({ _id: oid(String(req.params.id)) });
	if (!doc) return invalid(res, "Menu item not found", 404);
	const isPublic = doc.status === "approved" && doc.isActive !== false;
	if (!isPublic) {
		// Only the owning vendor / an admin may view non-public items.
		const header = req.headers.authorization || "";
		let allowed = false;
		if (header.startsWith("Bearer ")) {
			try {
				const payload = await verifyToken(header.slice(7));
				const uid = String(payload.sub || payload.id || "");
				const u = uid ? await findUserById(uid) : null;
				if (
					u &&
					!u.isBlocked &&
					(u.role === "admin" ||
						String(u._id) === String(doc.vendorId))
				)
					allowed = true;
			} catch {
				/* not allowed */
			}
		}
		if (!allowed) return invalid(res, "Menu item not found", 404);
	}
	const vendors = await vendorMap([String(doc.vendorId)]);
	res.json({ success: true, data: serializeItem(doc, vendors) });
});

function validateItemBody(body: AnyDoc): string | null {
	if (!body.itemName?.trim()) return "Item name is required";
	if (!body.category || !CATEGORIES.includes(body.category))
		return "Please choose a valid category";
	if (!body.description?.trim()) return "Description is required";
	if (!(Number(body.price) > 0)) return "A valid price is required";
	if (!body.location?.trim()) return "Location is required";
	return null;
}

app.post(
	"/api/menu-items",
	authMiddleware,
	requireRole("vendor"),
	async (req: AuthRequest, res) => {
		const err = validateItemBody(req.body);
		if (err) return invalid(res, err);
		const images: string[] = (
			Array.isArray(req.body.images)
				? req.body.images
				: req.body.image
					? [req.body.image]
					: []
		).filter(Boolean);
		if (!images.length) return invalid(res, "Item image is required");
		const plan = effectivePlan(req.user!);
		const d = await db();
		if (plan === "free") {
			const active = await d.collection("menuItems").countDocuments({
				vendorId: String(req.user!._id),
				status: { $in: ["pending", "approved"] },
				isActive: { $ne: false },
			});
			if (active >= FREE_ACTIVE_LIMIT) {
				return invalid(
					res,
					`Free plan allows at most ${FREE_ACTIVE_LIMIT} active items. Upgrade to Premium for unlimited items.`,
					403,
				);
			}
		}
		const doc: AnyDoc = {
			vendorId: String(req.user!._id),
			itemName: req.body.itemName.trim(),
			category: req.body.category,
			description: req.body.description.trim(),
			price: Number(req.body.price),
			location: req.body.location.trim(),
			images,
			status: "pending",
			isActive: req.body.isActive !== false,
			createdAt: new Date(),
			updatedAt: new Date(),
		};
		const inserted = await d.collection("menuItems").insertOne(doc);
		const vendors = await vendorMap([String(req.user!._id)]);
		res.status(201).json({
			success: true,
			message: "Menu item submitted for review",
			data: serializeItem({ ...doc, _id: inserted.insertedId }, vendors),
		});
	},
);

app.put(
	"/api/menu-items/:id",
	authMiddleware,
	async (req: AuthRequest, res) => {
		if (!isId(String(req.params.id)))
			return invalid(res, "Invalid menu item id", 404);
		const d = await db();
		const doc = await d
			.collection("menuItems")
			.findOne({ _id: oid(String(req.params.id)) });
		if (!doc) return invalid(res, "Menu item not found", 404);
		const isAdmin = req.user!.role === "admin";
		if (!isAdmin && String(doc.vendorId) !== String(req.user!._id))
			return invalid(res, "Forbidden: not your item", 403);
		const err = validateItemBody({ ...doc, ...req.body });
		if (err) return invalid(res, err);
		const images: string[] = (
			Array.isArray(req.body.images)
				? req.body.images
				: req.body.image
					? [req.body.image]
					: doc.images || []
		).filter(Boolean);
		await d.collection("menuItems").updateOne(
			{ _id: doc._id },
			{
				$set: {
					itemName: req.body.itemName?.trim() ?? doc.itemName,
					category: req.body.category ?? doc.category,
					description:
						req.body.description?.trim() ?? doc.description,
					price: Number(req.body.price ?? doc.price),
					location: req.body.location?.trim() ?? doc.location,
					images,
					isActive:
						req.body.isActive !== undefined
							? Boolean(req.body.isActive)
							: doc.isActive !== false,
					updatedAt: new Date(),
				},
			},
		);
		const fresh = await d.collection("menuItems").findOne({ _id: doc._id });
		const vendors = await vendorMap([String(fresh!.vendorId)]);
		res.json({
			success: true,
			message: "Menu item updated",
			data: serializeItem(fresh!, vendors),
		});
	},
);

app.patch(
	"/api/menu-items/:id/status",
	authMiddleware,
	async (req: AuthRequest, res) => {
		// Vendor availability toggle (isActive) or admin moderation (status)
		if (!isId(String(req.params.id)))
			return invalid(res, "Invalid menu item id", 404);
		const d = await db();
		const doc = await d
			.collection("menuItems")
			.findOne({ _id: oid(String(req.params.id)) });
		if (!doc) return invalid(res, "Menu item not found", 404);
		const isAdmin = req.user!.role === "admin";
		if (!isAdmin && String(doc.vendorId) !== String(req.user!._id))
			return invalid(res, "Forbidden: not your item", 403);
		const $set: AnyDoc = { updatedAt: new Date() };
		if (isAdmin && req.body.status) {
			if (
				!["pending", "approved", "rejected", "inactive"].includes(
					req.body.status,
				)
			)
				return invalid(res, "Invalid status");
			$set.status = req.body.status;
			if (req.body.status === "inactive") $set.isActive = false;
			if (req.body.status === "approved") $set.isActive = true;
		}
		if (req.body.isActive !== undefined)
			$set.isActive = Boolean(req.body.isActive);
		if (!isAdmin && req.body.status)
			return invalid(res, "Only admins can change approval status", 403);
		await d.collection("menuItems").updateOne({ _id: doc._id }, { $set });
		res.json({ success: true, message: "Menu item status updated" });
	},
);

app.delete(
	"/api/menu-items/:id",
	authMiddleware,
	async (req: AuthRequest, res) => {
		if (!isId(String(req.params.id)))
			return invalid(res, "Invalid menu item id", 404);
		const d = await db();
		const doc = await d
			.collection("menuItems")
			.findOne({ _id: oid(String(req.params.id)) });
		if (!doc) return invalid(res, "Menu item not found", 404);
		if (
			req.user!.role !== "admin" &&
			String(doc.vendorId) !== String(req.user!._id)
		)
			return invalid(res, "Forbidden: not your item", 403);
		await d.collection("menuItems").deleteOne({ _id: doc._id });
		res.json({ success: true, message: "Menu item deleted" });
	},
);

/* ------------------------------------------------------------------ */
/* Users                                                               */
/* ------------------------------------------------------------------ */
app.get("/api/users/me", authMiddleware, async (req: AuthRequest, res) => {
	res.json({ success: true, data: publicUser(req.user!) });
});

app.put(
	"/api/users/me/profile",
	authMiddleware,
	async (req: AuthRequest, res) => {
		const d = await db();
		const $set: AnyDoc = { updatedAt: new Date() };
		// Role / plan / blocked are NEVER editable through profile updates.
		if (typeof req.body.name === "string" && req.body.name.trim())
			$set.name = req.body.name.trim();
		if (req.body.image !== undefined) $set.image = req.body.image || null;
		if (
			req.user!.role === "vendor" &&
			typeof req.body.businessName === "string"
		)
			$set.businessName = req.body.businessName.trim();
		await d.collection("users").updateOne({ _id: req.user!._id }, { $set });
		const fresh = await findUserById(String(req.user!._id));
		res.json({
			success: true,
			message: "Profile updated",
			data: publicUser(fresh!),
		});
	},
);

app.get(
	"/api/users",
	authMiddleware,
	requireRole("admin"),
	async (req, res) => {
		const d = await db();
		const filter: AnyDoc = {};
		const q = String(req.query.search || "").trim();
		if (q) {
			const rx = { $regex: escapeRegex(q), $options: "i" };
			filter.$or = [{ name: rx }, { email: rx }];
		}
		if (req.query.role) filter.role = String(req.query.role);
		const docs = await d
			.collection("users")
			.find(filter)
			.sort({ createdAt: -1 })
			.limit(500)
			.toArray();
		res.json({ success: true, data: docs.map(publicUser) });
	},
);

app.patch(
	"/api/users/:id/block",
	authMiddleware,
	requireRole("admin"),
	async (req: AuthRequest, res) => {
		const user = await findUserById(String(req.params.id));
		if (!user) return invalid(res, "User not found", 404);
		if (String(user._id) === String(req.user!._id))
			return invalid(res, "You cannot block yourself", 400);
		const d = await db();
		await d
			.collection("users")
			.updateOne(
				{ _id: user._id },
				{
					$set: {
						isBlocked: Boolean(req.body.isBlocked),
						updatedAt: new Date(),
					},
				},
			);
		res.json({
			success: true,
			message: req.body.isBlocked ? "User blocked" : "User unblocked",
		});
	},
);

/* ------------------------------------------------------------------ */
/* Orders                                                              */
/* ------------------------------------------------------------------ */
app.post(
	"/api/orders",
	authMiddleware,
	requireRole("customer", "vendor"),
	async (req: AuthRequest, res) => {
		const { itemId, deliveryDate, deliveryAddress, message } = req.body;
		if (!itemId || !isId(String(itemId)))
			return invalid(res, "Invalid menu item");
		if (!deliveryDate) return invalid(res, "Delivery date is required");
		if (!String(deliveryAddress || "").trim())
			return invalid(res, "Delivery address is required");
		const d = await db();
		const item = await d
			.collection("menuItems")
			.findOne({ _id: oid(String(itemId)) });
		if (!item || item.status !== "approved" || item.isActive === false)
			return invalid(res, "This item is not available to order", 400);
		if (String(item.vendorId) === String(req.user!._id))
			return invalid(res, "You cannot order your own item", 403);
		const dup = await d.collection("orders").findOne({
			customerId: String(req.user!._id),
			itemId: String(item._id),
			deliveryDate: String(deliveryDate),
			status: { $in: ["pending", "accepted"] },
		});
		if (dup)
			return invalid(
				res,
				"You already have an active order for this item on this date",
				409,
			);
		const doc: AnyDoc = {
			itemId: String(item._id),
			vendorId: String(item.vendorId),
			customerId: String(req.user!._id),
			deliveryDate: String(deliveryDate),
			deliveryAddress: String(deliveryAddress).trim(),
			message: String(message || ""),
			status: "pending",
			createdAt: new Date(),
		};
		const inserted = await d.collection("orders").insertOne(doc);
		res.status(201).json({
			success: true,
			message: "Order placed successfully",
			data: await serializeOrder({ ...doc, _id: inserted.insertedId }),
		});
	},
);

app.get("/api/orders/mine", authMiddleware, async (req: AuthRequest, res) => {
	const d = await db();
	const docs = await d
		.collection("orders")
		.find({ customerId: String(req.user!._id) })
		.sort({ createdAt: -1 })
		.toArray();
	res.json({
		success: true,
		data: await Promise.all(docs.map(serializeOrder)),
	});
});

app.get(
	"/api/orders/vendor",
	authMiddleware,
	requireRole("vendor"),
	async (req: AuthRequest, res) => {
		const d = await db();
		const docs = await d
			.collection("orders")
			.find({ vendorId: String(req.user!._id) })
			.sort({ createdAt: -1 })
			.toArray();
		res.json({
			success: true,
			data: await Promise.all(docs.map(serializeOrder)),
		});
	},
);

async function loadOrderFor(
	req: AuthRequest,
	res: Response,
): Promise<AnyDoc | null> {
	if (!isId(String(req.params.id))) {
		invalid(res, "Invalid order id", 404);
		return null;
	}
	const d = await db();
	const doc = await d
		.collection("orders")
		.findOne({ _id: oid(String(req.params.id)) });
	if (!doc) {
		invalid(res, "Order not found", 404);
		return null;
	}
	const uid = String(req.user!._id);
	const involved =
		req.user!.role === "admin" ||
		String(doc.customerId) === uid ||
		String(doc.vendorId) === uid;
	if (!involved) {
		invalid(res, "Forbidden: not your order", 403);
		return null;
	}
	return doc;
}

app.get("/api/orders/:id", authMiddleware, async (req: AuthRequest, res) => {
	const doc = await loadOrderFor(req, res);
	if (!doc) return;
	res.json({ success: true, data: await serializeOrder(doc) });
});

app.patch(
	"/api/orders/:id/cancel",
	authMiddleware,
	async (req: AuthRequest, res) => {
		const doc = await loadOrderFor(req, res);
		if (!doc) return;
		if (String(doc.customerId) !== String(req.user!._id))
			return invalid(res, "Only the customer can cancel this order", 403);
		if (doc.status !== "pending")
			return invalid(
				res,
				`Only pending orders can be cancelled (current: ${doc.status})`,
			);
		const d = await db();
		await d
			.collection("orders")
			.updateOne(
				{ _id: doc._id },
				{ $set: { status: "cancelled", updatedAt: new Date() } },
			);
		res.json({
			success: true,
			message: "Order cancelled",
			data: await serializeOrder({ ...doc, status: "cancelled" }),
		});
	},
);

app.patch(
	"/api/orders/:id/vendor-action",
	authMiddleware,
	requireRole("vendor"),
	async (req: AuthRequest, res) => {
		const doc = await loadOrderFor(req, res);
		if (!doc) return;
		if (String(doc.vendorId) !== String(req.user!._id))
			return invalid(res, "Forbidden: not your order", 403);
		const action = String(req.body.action || "");
		if (!["accept", "reject"].includes(action))
			return invalid(res, "Action must be 'accept' or 'reject'");
		if (doc.status !== "pending")
			return invalid(
				res,
				`This order was already ${doc.status} and cannot be changed`,
			);
		const status = action === "accept" ? "accepted" : "rejected";
		const d = await db();
		await d
			.collection("orders")
			.updateOne(
				{ _id: doc._id },
				{ $set: { status, updatedAt: new Date() } },
			);
		res.json({
			success: true,
			message: `Order ${status}`,
			data: await serializeOrder({ ...doc, status }),
		});
	},
);

/* ------------------------------------------------------------------ */
/* Admin                                                               */
/* ------------------------------------------------------------------ */
app.get(
	"/api/admin/menu-items",
	authMiddleware,
	requireRole("admin"),
	async (req, res) => {
		const d = await db();
		const filter: AnyDoc = {};
		const q = String(req.query.search || "").trim();
		if (q) filter.itemName = { $regex: escapeRegex(q), $options: "i" };
		if (req.query.status) filter.status = String(req.query.status);
		if (req.query.category) filter.category = String(req.query.category);
		const docs = await d
			.collection("menuItems")
			.find(filter)
			.sort({ createdAt: -1 })
			.limit(500)
			.toArray();
		const vendors = await vendorMap([
			...new Set(docs.map((x) => String(x.vendorId))),
		]);
		res.json({
			success: true,
			data: docs.map((x) => serializeItem(x, vendors)),
		});
	},
);

app.get(
	"/api/admin/transactions",
	authMiddleware,
	requireRole("admin"),
	async (_req, res) => {
		const d = await db();
		const docs = await d
			.collection("transactions")
			.find({})
			.sort({ createdAt: -1 })
			.limit(500)
			.toArray();
		const vendors = await vendorMap([
			...new Set(docs.map((x) => String(x.vendorId))),
		]);
		res.json({
			success: true,
			data: docs.map((t) => {
				const v = vendors.get(String(t.vendorId));
				return {
					...t,
					id: String(t._id),
					_id: undefined,
					createdAt: t.createdAt,
					vendor: v
						? {
								id: String(v._id),
								name: v.name,
								businessName: v.businessName || v.name,
								email: v.email,
							}
						: null,
				};
			}),
		});
	},
);

app.get(
	"/api/transactions/mine",
	authMiddleware,
	requireRole("vendor"),
	async (req: AuthRequest, res) => {
		const d = await db();
		const docs = await d
			.collection("transactions")
			.find({ vendorId: String(req.user!._id) })
			.sort({ createdAt: -1 })
			.toArray();
		res.json({
			success: true,
			data: docs.map((t) => ({
				...t,
				id: String(t._id),
				_id: undefined,
			})),
		});
	},
);

/* ------------------------------------------------------------------ */
/* Dashboard stats                                                     */
/* ------------------------------------------------------------------ */
function last7Days(docs: AnyDoc[]): { date: string; count: number }[] {
	const days: { date: string; count: number }[] = [];
	for (let i = 6; i >= 0; i--) {
		const d = new Date();
		d.setHours(0, 0, 0, 0);
		d.setDate(d.getDate() - i);
		const key = d.toISOString().slice(0, 10);
		const t0 = d.getTime();
		const count = docs.filter((x) => {
			const t = new Date(x.createdAt).getTime();
			return t >= t0 && t < t0 + 86400000;
		}).length;
		days.push({ date: key.slice(5), count });
	}
	return days;
}

app.get(
	"/api/stats/vendor",
	authMiddleware,
	requireRole("vendor"),
	async (req: AuthRequest, res) => {
		const d = await db();
		const uid = String(req.user!._id);
		const [items, orders] = await Promise.all([
			d.collection("menuItems").find({ vendorId: uid }).toArray(),
			d.collection("orders").find({ vendorId: uid }).toArray(),
		]);
		const byCategory = CATEGORIES.map((c) => ({
			name: c,
			count: items.filter((i) => i.category === c).length,
		}));
		res.json({
			success: true,
			data: {
				totalItems: items.length,
				activeItems: items.filter(
					(i) => i.status === "approved" && i.isActive !== false,
				).length,
				pendingItems: items.filter((i) => i.status === "pending")
					.length,
				pendingOrders: orders.filter((o) => o.status === "pending")
					.length,
				acceptedOrders: orders.filter((o) => o.status === "accepted")
					.length,
				rejectedOrders: orders.filter((o) => o.status === "rejected")
					.length,
				subscriptionPlan: effectivePlan(req.user!),
				subscriptionExpiresAt: req.user!.subscriptionExpiresAt || null,
				last7Days: last7Days(orders),
				byCategory,
			},
		});
	},
);

app.get(
	"/api/stats/customer",
	authMiddleware,
	async (req: AuthRequest, res) => {
		const d = await db();
		const orders = await d
			.collection("orders")
			.find({ customerId: String(req.user!._id) })
			.toArray();
		res.json({
			success: true,
			data: {
				total: orders.length,
				pending: orders.filter((o) => o.status === "pending").length,
				accepted: orders.filter((o) => o.status === "accepted").length,
				rejected: orders.filter((o) => o.status === "rejected").length,
				cancelled: orders.filter((o) => o.status === "cancelled")
					.length,
				last7Days: last7Days(orders),
			},
		});
	},
);

app.get(
	"/api/stats/admin",
	authMiddleware,
	requireRole("admin"),
	async (_req, res) => {
		const d = await db();
		const [users, items, txs] = await Promise.all([
			d.collection("users").find({}).toArray(),
			d.collection("menuItems").find({}).toArray(),
			d.collection("transactions").find({}).toArray(),
		]);
		res.json({
			success: true,
			data: {
				totalUsers: users.length,
				totalVendors: users.filter((u) => u.role === "vendor").length,
				totalCustomers: users.filter((u) => u.role === "customer")
					.length,
				totalItems: items.length,
				pendingItems: items.filter((i) => i.status === "pending")
					.length,
				approvedItems: items.filter((i) => i.status === "approved")
					.length,
				totalTransactions: txs.length,
				revenue: txs
					.filter((t) => t.status === "completed")
					.reduce((s, t) => s + Number(t.amount || 0), 0),
				last7Days: last7Days(users),
			},
		});
	},
);

/* ------------------------------------------------------------------ */
/* Stripe — Premium subscription checkout                              */
/* ------------------------------------------------------------------ */
app.post(
	"/api/stripe/create-checkout-session",
	authMiddleware,
	requireRole("vendor"),
	async (req: AuthRequest, res) => {
		const stripe = getStripe();
		if (!stripe)
			return invalid(
				res,
				"Stripe is not configured on the server (set STRIPE_SECRET_KEY)",
				503,
			);
		if (effectivePlan(req.user!) === "premium")
			return invalid(
				res,
				"You already have an active Premium subscription",
				400,
			);
		const vendorId = String(req.user!._id); // Always from the verified token, never the body.
		const priceId = process.env.STRIPE_PRICE_ID;
		let session: Stripe.Checkout.Session;
		try {
			session = await stripe.checkout.sessions.create({
				mode: "subscription",
				payment_method_types: ["card"],
				client_reference_id: vendorId,
				metadata: { vendorId, plan: "premium" },
				subscription_data: { metadata: { vendorId } },
				line_items: priceId
					? [{ price: priceId, quantity: 1 }]
					: [
							{
								quantity: 1,
								price_data: {
									currency: "usd",
									unit_amount: PRICE_USD,
									product_data: {
										name: "PizzaHub Premium Vendor Subscription",
									},
									recurring: { interval: "month" },
								},
							},
						],
				success_url: `${CLIENT_URL}/payment-success?session_id={CHECKOUT_SESSION_ID}`,
				cancel_url: `${CLIENT_URL}/payment-cancel`,
			});
		} catch (e: any) {
			return invalid(res, `Stripe checkout failed: ${e.message}`, 502);
		}
		res.json({ success: true, url: session.url, sessionId: session.id });
	},
);

/**
 * Verified on the server with the Stripe API — the /payment-success page
 * calls this, but Premium activates only after Stripe confirms payment.
 * (Independent of webhook timing; webhook remains the primary source.)
 */
app.get(
	"/api/stripe/verify-session",
	authMiddleware,
	requireRole("vendor"),
	async (req: AuthRequest, res) => {
		const sessionId = String(req.query.session_id || "");
		const stripe = getStripe();
		if (!stripe || !sessionId)
			return invalid(res, "Missing Stripe session", 400);
		let session: Stripe.Checkout.Session;
		try {
			session = await stripe.checkout.sessions.retrieve(sessionId);
		} catch (e: any) {
			return invalid(
				res,
				`Stripe verification failed: ${e.message}`,
				502,
			);
		}
		const owner = session.metadata?.vendorId || session.client_reference_id;
		if (owner !== String(req.user!._id))
			return invalid(
				res,
				"Forbidden: session belongs to another vendor",
				403,
			);
		if (
			session.payment_status !== "paid" &&
			session.status !== "complete"
		) {
			return invalid(res, "Payment is not completed yet", 400);
		}
		await activatePremium(
			String(req.user!._id),
			session.id,
			session.subscription ? String(session.subscription) : undefined,
			Number(session.amount_total || PRICE_USD),
			String(session.currency || "usd").toUpperCase(),
		);
		res.json({
			success: true,
			message: "Premium subscription activated",
			data: { plan: "premium" },
		});
	},
);

/* ------------------------------------------------------------------ */
/* Fallthroughs                                                        */
/* ------------------------------------------------------------------ */
app.use("/api", (_req, res) => invalid(res, "API route not found", 404));
app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
	console.error("[api error]", err);
	// Express 5 forwards rejected async handlers here. Missing DB config is a
	// deployment problem, not a crash — surface it as a clear JSON 503.
	const isDbConfigError =
		typeof err?.message === "string" && err.message.includes("MONGODB_URI");
	res.status(isDbConfigError ? 503 : err.status || 500).json({
		success: false,
		message: err.message || "Internal server error",
	});
});

export default app;

// Local / `npm run dev` only. On Vercel, api/index.ts exports the app
// as a serverless handler and this block is skipped (VERCEL=1).
if (!process.env.VERCEL && !process.env.SKIP_LISTEN) {
	app.listen(PORT, () =>
		console.log(`PizzaHub API listening on http://localhost:${PORT}`),
	);
}
