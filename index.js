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

//* Menu Items Routes
// ? GET
app.get("/menu-items", async (req, res) => {
	try {
		const menuItems = await menuItemsCollection.find().toArray();

		res.send(menuItems);
	} catch (err) {
		res.status(500).send({
			message: "Failed to fetch menu items",
			error: err.message,
		});
	}
});

// ? POST
app.post("/menu-items", async (req, res) => {
	try {
		const menuItem = {
			...req.body,
			vendorId: new ObjectId(req.body.vendorId),
			price: Number(req.body.price),
			status: "pending",
			createdAt: new Date(),
		};

		const result = await menuItemsCollection.insertOne(menuItem);

		res.status(201).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to create menu item",
			error: err.message,
		});
	}
});

// ? Update Status of Menu Item
app.patch("/menu-items/:id/status", async (req, res) => {
	try {
		const id = req.params.id;
		const { status } = req.body;

		const result = await menuItemsCollection.updateOne(
			{ _id: new ObjectId(id) },
			{ $set: { status } },
		);

		res.status(200).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to update menu item status",
			error: err.message,
		});
	}
});

// ? PATCH
app.patch("/menu-items/:id", async (req, res) => {
	try {
		const id = req.params.id;

		const updatedMenuItem = { ...req.body };

		delete updatedMenuItem._id;
		delete updatedMenuItem.vendorId;
		delete updatedMenuItem.createdAt;

		if (updatedMenuItem.price !== undefined) {
			updatedMenuItem.price = Number(updatedMenuItem.price);
		}

		const result = await menuItemsCollection.updateOne(
			{ _id: new ObjectId(id) },
			{ $set: updatedMenuItem },
		);

		res.status(200).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to update menu item",
			error: err.message,
		});
	}
});

// ? DELETE
app.delete("/menu-items/:id", async (req, res) => {
	try {
		const id = req.params.id;

		const result = await menuItemsCollection.deleteOne({
			_id: new ObjectId(id),
		});

		res.status(200).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to delete menu item",
			error: err.message,
		});
	}
});

// ? Single Menu Items
app.get("/menu-items/:id", async (req, res) => {
	try {
		const id = req.params.id;

		const menuItem = await menuItemsCollection.findOne({
			_id: new ObjectId(id),
		});

		res.status(200).send(menuItem);
	} catch (err) {
		res.status(500).send({
			message: "Failed to fetch menu item",
			error: err.message,
		});
	}
});

// * Orders Routes
// ? GET
app.get("/orders", async (req, res) => {
	try {
		const orders = await ordersCollection
			.find()
			.sort({ createdAt: -1 })
			.toArray();

		res.status(200).send(orders);
	} catch (err) {
		res.status(500).send({
			message: "Failed to fetch orders",
			error: err.message,
		});
	}
});

// ? POST
app.post("/orders", async (req, res) => {
	try {
		const order = {
			...req.body,
			itemId: new ObjectId(req.body.itemId),
			vendorId: new ObjectId(req.body.vendorId),
			customerId: new ObjectId(req.body.customerId),
			status: "pending",
			createdAt: new Date(),
		};

		const result = await ordersCollection.insertOne(order);

		res.status(201).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to create order",
			error: err.message,
		});
	}
});

// ? Update
app.patch("/orders/:id", async (req, res) => {
	try {
		const id = req.params.id;

		const updatedOrder = { ...req.body };

		delete updatedOrder._id;
		delete updatedOrder.itemId;
		delete updatedOrder.vendorId;
		delete updatedOrder.customerId;
		delete updatedOrder.createdAt;
		delete updatedOrder.status;

		const result = await ordersCollection.updateOne(
			{ _id: new ObjectId(id) },
			{ $set: updatedOrder },
		);

		res.status(200).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to update order",
			error: err.message,
		});
	}
});

// ? DELETE
app.delete("/orders/:id", async (req, res) => {
	try {
		const id = req.params.id;

		const result = await ordersCollection.deleteOne({
			_id: new ObjectId(id),
		});

		res.status(200).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to delete order",
			error: err.message,
		});
	}
});

// ? Single Order
app.get("/orders/:id", async (req, res) => {
	try {
		const id = req.params.id;

		const order = await ordersCollection.findOne({
			_id: new ObjectId(id),
		});

		res.status(200).send(order);
	} catch (err) {
		res.status(500).send({
			message: "Failed to fetch order",
			error: err.message,
		});
	}
});

// ? Status Update
app.patch("/orders/:id/status", async (req, res) => {
	try {
		const id = req.params.id;
		const { status } = req.body;

		const result = await ordersCollection.updateOne(
			{ _id: new ObjectId(id) },
			{ $set: { status } },
		);

		res.status(200).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to update order status",
			error: err.message,
		});
	}
});

// * Transactions Routes
// ? GET
app.get("/transactions", async (req, res) => {
	try {
		const transactions = await transactionsCollection
			.find()
			.sort({ createdAt: -1 })
			.toArray();

		res.status(200).send(transactions);
	} catch (err) {
		res.status(500).send({
			message: "Failed to fetch transactions",
			error: err.message,
		});
	}
});

// ? POST
app.post("/transactions", async (req, res) => {
	try {
		const transaction = {
			...req.body,
			vendorId: new ObjectId(req.body.vendorId),
			amount: Number(req.body.amount),
			createdAt: new Date(),
		};

		const result = await transactionsCollection.insertOne(transaction);

		res.status(201).send(result);
	} catch (err) {
		res.status(500).send({
			message: "Failed to create transaction",
			error: err.message,
		});
	}
});

// ? Single Transaction
app.get("/transactions/:id", async (req, res) => {
	try {
		const id = req.params.id;

		const transaction = await transactionsCollection.findOne({
			_id: new ObjectId(id),
		});

		res.status(200).send(transaction);
	} catch (err) {
		res.status(500).send({
			message: "Failed to fetch transaction",
			error: err.message,
		});
	}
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
