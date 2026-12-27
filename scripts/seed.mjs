// PizzaHub database seed — demo accounts (all roles) + menu items, orders, transaction.
// Idempotent: safe to run repeatedly (upserts by email / seedKey, resets seed passwords).
//
//   npm run seed
//
// Requires MONGODB_URI (+ optional DB_NAME) in .env — same database as the client.
// Passwords are hashed in Better Auth's exact format (scrypt, `saltHex:keyHex`)
// so seeded accounts can sign in immediately through the normal login pages.
import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { MongoClient, ObjectId } from "mongodb";
import dotenv from "dotenv";

dotenv.config();

const PASSWORD = "PizzaHub123"; // meets rules: 6+ chars, upper + lower case
const DAY = 24 * 60 * 60 * 1000;
const now = Date.now();
const daysAgo = (n) => new Date(now - n * DAY);
const daysAhead = (n) => new Date(now + n * DAY).toISOString().slice(0, 10);

// --- Better Auth credential hashing (mirrors @better-auth/utils/password) ---
function scryptKey(password, salt) {
  return new Promise((resolve, reject) => {
    scrypt(password.normalize("NFKC"), salt, 64, { N: 16384, r: 16, p: 1, maxmem: 128 * 16384 * 16 * 2 }, (err, key) =>
      err ? reject(err) : resolve(key)
    );
  });
}
async function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  return `${salt}:${(await scryptKey(password, salt)).toString("hex")}`;
}
async function verifyPassword(hash, password) {
  const [salt, key] = hash.split(":");
  const actual = Buffer.from((await scryptKey(password, salt)).toString("hex"));
  const expected = Buffer.from(key);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

const IMG = {
  margherita: "https://images.unsplash.com/photo-1513104890138-7c749659a591?auto=format&fit=crop&w=900&q=80",
  pepperoni: "https://images.unsplash.com/photo-1565299624946-b28f40a0ae38?auto=format&fit=crop&w=900&q=80",
  truffle: "https://images.unsplash.com/photo-1574071318508-1cdbab80d002?auto=format&fit=crop&w=900&q=80",
  diavola: "https://images.unsplash.com/photo-1593560708920-61dd8c46a4b4?auto=format&fit=crop&w=900&q=80",
  veggie: "https://images.unsplash.com/photo-1511689660979-10d2b1aada49?auto=format&fit=crop&w=900&q=80",
  knots: "https://images.unsplash.com/photo-1541745537411-b8046dc6d66c?auto=format&fit=crop&w=900&q=80",
  tiramisu: "https://images.unsplash.com/photo-1551024506-0bccd828d307?auto=format&fit=crop&w=900&q=80",
  burrata: "https://images.unsplash.com/photo-1571407970349-bc81e7e96d47?auto=format&fit=crop&w=900&q=80",
};

const USERS = [
  { email: "admin@pizzahub.com", name: "Ada Admin", role: "admin", businessName: "", plan: "free", createdDaysAgo: 30 },
  { email: "vendor@pizzahub.com", name: "Tony Moretti", role: "vendor", businessName: "Tony's Slice House", plan: "free", createdDaysAgo: 20 },
  { email: "premium.vendor@pizzahub.com", name: "Bella Romano", role: "vendor", businessName: "Bella Forno", plan: "premium", createdDaysAgo: 12 },
  { email: "customer@pizzahub.com", name: "Carol Customer", role: "customer", businessName: "", plan: "free", createdDaysAgo: 5 },
  { email: "customer2@pizzahub.com", name: "Dan Diner", role: "customer", businessName: "", plan: "free", createdDaysAgo: 2 },
];

const ITEMS = [
  // Premium vendor — Bella Forno (featured on homepage)
  { seedKey: "item-truffle", vendor: "premium.vendor@pizzahub.com", itemName: "Truffle Mushroom Supreme", category: "Specialty / Gourmet Pizzas", description: "Wild mushrooms, truffle oil, taleggio and fontina on a wood-fired crust.", price: 18.99, location: "Downtown", image: IMG.truffle, status: "approved", daysAgo: 11 },
  { seedKey: "item-diavola", vendor: "premium.vendor@pizzahub.com", itemName: "Diavola Spicy Salami", category: "Meat Lovers", description: "Spicy soppressata, Calabrian chili honey and smoked mozzarella.", price: 16.5, location: "Downtown", image: IMG.diavola, status: "approved", daysAgo: 10 },
  { seedKey: "item-burrata", vendor: "premium.vendor@pizzahub.com", itemName: "Burrata & Prosciutto", category: "Specialty / Gourmet Pizzas", description: "Creamy burrata, prosciutto crudo, arugula and aged balsamic.", price: 19.99, location: "Downtown", image: IMG.burrata, status: "approved", daysAgo: 8 },
  { seedKey: "item-veggie", vendor: "premium.vendor@pizzahub.com", itemName: "Garden Veggie Supreme", category: "Vegetarian Pizzas", description: "Grilled zucchini, peppers, red onion, olives and pesto drizzle.", price: 13.99, location: "Downtown", image: IMG.veggie, status: "approved", daysAgo: 6 },
  { seedKey: "item-knots", vendor: "premium.vendor@pizzahub.com", itemName: "Garlic Knots Basket", category: "Sides & Appetizers", description: "Hand-knotted garlic knots with marinara dip. Baked fresh hourly.", price: 6.99, location: "Downtown", image: IMG.knots, status: "approved", daysAgo: 4 },
  { seedKey: "item-tiramisu", vendor: "premium.vendor@pizzahub.com", itemName: "Tiramisu Cup", category: "Beverages & Desserts", description: "Classic espresso-soaked tiramisu with mascarpone cream.", price: 7.49, location: "Downtown", image: IMG.tiramisu, status: "approved", daysAgo: 3 },
  { seedKey: "item-seasonal", vendor: "premium.vendor@pizzahub.com", itemName: "Seasonal Pumpkin Pizza", category: "Specialty / Gourmet Pizzas", description: "Limited autumn special — awaiting admin review.", price: 15.99, location: "Downtown", image: IMG.truffle, status: "pending", daysAgo: 1 },
  // Free vendor — Tony's Slice House (2 approved = within free limit, 1 rejected demo)
  { seedKey: "item-margherita", vendor: "vendor@pizzahub.com", itemName: "Margherita Classic", category: "Classic Pizzas", description: "San Marzano tomatoes, fresh mozzarella and basil on our signature crust.", price: 12.99, location: "Riverside", image: IMG.margherita, status: "approved", daysAgo: 19 },
  { seedKey: "item-pepperoni", vendor: "vendor@pizzahub.com", itemName: "Pepperoni Blast", category: "Meat Lovers", description: "Double pepperoni, mozzarella and oregano. A crowd favourite.", price: 14.99, location: "Riverside", image: IMG.pepperoni, status: "approved", daysAgo: 17 },
  { seedKey: "item-expired", vendor: "vendor@pizzahub.com", itemName: "Expired Promo Pizza", category: "Classic Pizzas", description: "Rejected by admin (demo data) — never visible on the public menu.", price: 9.99, location: "Riverside", image: IMG.margherita, status: "rejected", daysAgo: 15 },
];

const ORDERS = [
  { seedKey: "order-1", customer: "customer@pizzahub.com", item: "item-margherita", status: "pending", deliveryIn: 1, daysAgo: 1, message: "Extra basil please" },
  { seedKey: "order-2", customer: "customer@pizzahub.com", item: "item-pepperoni", status: "accepted", deliveryIn: 2, daysAgo: 2, message: "" },
  { seedKey: "order-3", customer: "customer@pizzahub.com", item: "item-truffle", status: "rejected", deliveryIn: 1, daysAgo: 3, message: "Less truffle oil" },
  { seedKey: "order-4", customer: "customer2@pizzahub.com", item: "item-diavola", status: "cancelled", deliveryIn: 3, daysAgo: 4, message: "Changed my mind" },
  { seedKey: "order-5", customer: "customer2@pizzahub.com", item: "item-veggie", status: "accepted", deliveryIn: 2, daysAgo: 5, message: "No olives" },
  { seedKey: "order-6", customer: "customer@pizzahub.com", item: "item-knots", status: "pending", deliveryIn: 1, daysAgo: 0, message: "Add extra marinara" },
];

async function main() {
  if (!process.env.MONGODB_URI) {
    console.error("MONGODB_URI is not set (copy .env.example to .env in pizza-hub-server)");
    process.exit(1);
  }
  const client = new MongoClient(process.env.MONGODB_URI);
  await client.connect();
  const db = client.db(process.env.DB_NAME || "pizzahub");
  const usersCol = db.collection("users");
  const accountsCol = db.collection("accounts");
  const itemsCol = db.collection("menuItems");
  const ordersCol = db.collection("orders");
  const txCol = db.collection("transactions");

  // Users + credential accounts (Better Auth shapes)
  const passwordHash = await hashPassword(PASSWORD);
  if (!(await verifyPassword(passwordHash, PASSWORD))) throw new Error("Password hash self-check failed");
  const userIdByEmail = {};
  for (const u of USERS) {
    const existing = await usersCol.findOne({ email: u.email });
    const createdAt = existing?.createdAt || daysAgo(u.createdDaysAgo);
    const fields = {
      name: u.name,
      email: u.email,
      emailVerified: true,
      image: null,
      role: u.role,
      businessName: u.businessName,
      subscriptionPlan: u.plan,
      isBlocked: false,
      subscriptionExpiresAt: u.plan === "premium" ? daysAhead(30) : null,
      updatedAt: new Date(),
    };
    let userId;
    if (existing) {
      await usersCol.updateOne({ _id: existing._id }, { $set: fields });
      userId = existing._id;
    } else {
      const res = await usersCol.insertOne({ ...fields, createdAt });
      userId = res.insertedId;
    }
    userIdByEmail[u.email] = userId;
    const accFields = {
      accountId: String(userId),
      providerId: "credential",
      userId,
      password: passwordHash,
      createdAt: existing?.createdAt || createdAt,
      updatedAt: new Date(),
    };
    const acc = await accountsCol.findOne({ userId, providerId: "credential" });
    if (acc) await accountsCol.updateOne({ _id: acc._id }, { $set: accFields });
    else await accountsCol.insertOne(accFields);
    console.log(`user  ${u.role.padEnd(8)} ${u.email}`);
  }

  // Menu items
  const itemIdByKey = {};
  for (const it of ITEMS) {
    const vendorId = userIdByEmail[it.vendor];
    const fields = {
      vendorId: String(vendorId),
      itemName: it.itemName,
      category: it.category,
      description: it.description,
      price: it.price,
      location: it.location,
      images: [it.image],
      status: it.status,
      isActive: it.status !== "inactive",
      updatedAt: new Date(),
    };
    const existing = await itemsCol.findOne({ seedKey: it.seedKey });
    if (existing) {
      await itemsCol.updateOne({ _id: existing._id }, { $set: fields });
      itemIdByKey[it.seedKey] = existing._id;
    } else {
      const res = await itemsCol.insertOne({ ...fields, seedKey: it.seedKey, createdAt: daysAgo(it.daysAgo) });
      itemIdByKey[it.seedKey] = res.insertedId;
    }
  }
  console.log(`items ${ITEMS.length} seeded (${ITEMS.filter((i) => i.status === "approved").length} approved, 1 pending, 1 rejected)`);

  // Orders (vendor derived from the item, like the real API)
  for (const o of ORDERS) {
    const itemId = itemIdByKey[o.item];
    const item = await itemsCol.findOne({ _id: itemId });
    const fields = {
      itemId: String(itemId),
      vendorId: String(item.vendorId),
      customerId: String(userIdByEmail[o.customer]),
      deliveryDate: daysAhead(o.deliveryIn),
      deliveryAddress: o.customer === "customer@pizzahub.com" ? "221B Baker Street, Downtown" : "9 Riverside Avenue, Riverside",
      message: o.message,
      status: o.status,
      updatedAt: new Date(),
    };
    const existing = await ordersCol.findOne({ seedKey: o.seedKey });
    if (existing) await ordersCol.updateOne({ _id: existing._id }, { $set: fields });
    else await ordersCol.insertOne({ ...fields, seedKey: o.seedKey, createdAt: daysAgo(o.daysAgo) });
  }
  console.log(`orders ${ORDERS.length} seeded`);

  // Premium transaction for Bella Forno
  const txFields = {
    vendorId: String(userIdByEmail["premium.vendor@pizzahub.com"]),
    plan: "premium",
    amount: 9.99,
    currency: "USD",
    stripeSessionId: "cs_test_seed_bella_forno",
    stripeSubscriptionId: "sub_test_seed_bella_forno",
    status: "completed",
    updatedAt: daysAgo(12),
  };
  const tx = await txCol.findOne({ stripeSessionId: txFields.stripeSessionId });
  if (tx) await txCol.updateOne({ _id: tx._id }, { $set: txFields });
  else await txCol.insertOne({ ...txFields, createdAt: daysAgo(12) });
  console.log(`transactions 1 seeded`);

  await client.close();
  console.log("\nSeed complete. Demo logins (password for all): " + PASSWORD);
  for (const u of USERS) console.log(`  ${u.role.padEnd(8)} ${u.email}  /  ${PASSWORD}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
