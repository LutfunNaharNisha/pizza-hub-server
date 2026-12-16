import cors from "cors";
import "dotenv/config";
import express from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { MongoClient } from "mongodb";

// const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

const app = express();
app.use(cors());
app.use(express.json());

const port = process.env.PORT || 5000;

const client = new MongoClient(process.env.MONGODB_URI);
let menuItemsCollection;
let ordersCollection;
let transactionsCollection;

// Database connection function
async function connectToMongoDB() {
	try {
		if (!menuItemsCollection) {
			await client.connect();
			console.log("You successfully connected to MongoDB!");
			const db = client.db("pizzahub");

			menuItemsCollection = db.collection("menuItems");
			ordersCollection = db.collection("orders");
			transactionsCollection = db.collection("transactions");
		}
		return menuItemsCollection;
	} catch (err) {
		console.error("MongoDB Connection Error:", err);
		throw err;
	}
}

// DB Connection middleware
app.use(async (req, res, next) => {
	try {
		await connectToMongoDB();
		next();
	} catch (error) {
		res.status(500).json({ error: "Database connection failed" });
	}
});

//jwt middleware
const verifyToken = async (req, res, next) => {
	const authHeader = req.headers.authorization;

	if (!authHeader) {
		return res.status(401).send({ msg: "Unauthorized!" });
	}

	const token = authHeader.split(" ")[1];

	if (!token) {
		return res.status(401).send({ msg: "Unauthorized!" });
	}

	const JWKS = createRemoteJWKSet(
		new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
	);

	try {
		const { payload } = await jwtVerify(token, JWKS);

		next();
	} catch (error) {
		return res.status(500).send({ msg: "Server Error!" });
	}
};

// ---------------- Admin Middleware ----------------

const verifyAdmin = async (req, res, next) => {
	const authHeader = req.headers.authorization;

	if (!authHeader) {
		return res.status(401).send({ msg: "Unauthorized!" });
	}

	const token = authHeader.split(" ")[1];

	if (!token) {
		return res.status(401).send({ msg: "Unauthorized!" });
	}

	const JWKS = createRemoteJWKSet(
		new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
	);

	try {
		const { payload } = await jwtVerify(token, JWKS);

		// Admin role verification
		if (payload.role !== "admin") {
			return res.status(403).send({
				msg: `Forbidden! You don't have permission to access this resource.`,
			});
		}

		req.user = payload;
		next();
	} catch (error) {
		return res.status(500).send({ msg: "Server Error!" });
	}
};

// *** Routes Start Here
// Sample One
app.get("/", (req, res) => {
	res.send("Hello World from PizzaHub..");
});
// *** Routes Start Here

// ---------------- Vercel Export ----------------
// To run in the local machine. Vercel will ignore this block of code
if (process.env.NODE_ENV !== "production") {
	app.listen(port, () => {
		console.log(`Server is running at ${port}`);
	});
}

// Vercel-কে সার্ভার রিকোয়েস্ট হ্যান্ডেল করার জন্য app এক্সপোর্ট করা আবশ্যক
export default app;
