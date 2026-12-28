# PizzaHub — Backend (Express + MongoDB + Stripe)

API server for the PizzaHub pizza ordering & delivery platform. By design,
**all backend logic lives in a single file: [`src/app.ts`](src/app.ts)** —
Express app, Mongo access, JWT verification, every route, Stripe checkout &
webhook. [`api/index.ts`](api/index.ts) is only the thin Vercel serverless
entrypoint, and [`vercel.json`](vercel.json) rewrites all paths to it so the
API never 404s/504s on Vercel.

The frontend (Next.js + Better Auth) lives in
[`../pizza-hub-client`](../pizza-hub-client). Authentication happens there;
this server **verifies** the JWTs Better Auth issues and enforces all
authorization server-side.

[![Live Demo](https://img.shields.io/badge/Live_Demo-PizzaHub-D4FF00?style=for-the-badge&logo=vercel&logoColor=black)](https://pizza-hub-client-ruddy.vercel.app/)
[![Live API](https://img.shields.io/badge/Live_API-PizzaHub-D4FF00?style=for-the-badge&logo=vercel&logoColor=black)](https://pizza-hub-server-beta.vercel.app/)

---

## Tech stack

| Area              | Choice                                                                                                                                            |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| Runtime/API       | Express 4 + TypeScript (single `src/app.ts`)                                                                                                      |
| Database          | MongoDB (native driver, cached connection per serverless invocation)                                                                              |
| Auth verification | Better Auth JWTs verified against the client's JWKS (`jose`), HS256 fallback via `JWT_SECRET`; role + blocked checks from the DB on every request |
| Payments          | Stripe Checkout (subscriptions) + webhook signature verification                                                                                  |
| CORS              | Allowlist: `CLIENT_URL`, localhost dev origins, any `*.vercel.app` preview                                                                        |

## Data model (shared MongoDB database)

Better Auth owns `users` (mapped via `modelName: "users"`), `sessions`,
`accounts`, `verifications`, `jwks`. This server manages:

| Collection     | Key fields                                                                                                                                                              |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `menuItems`    | `vendorId` (ref users), `itemName`, `category`, `description`, `price`, `location`, `images[]`, `status` (`pending/approved/rejected/inactive`), `isActive`, timestamps |
| `orders`       | `itemId`, `vendorId`, `customerId` (refs), `deliveryDate`, `deliveryAddress`, `message`, `status` (`pending/accepted/rejected/cancelled`)                               |
| `transactions` | `vendorId`, `plan`, `amount`, `currency`, `stripeSessionId`, `stripeSubscriptionId`, `status`                                                                           |

Categories (validated server-side): Classic Pizzas, Vegetarian Pizzas,
Meat Lovers, Specialty / Gourmet Pizzas, Sides & Appetizers,
Beverages & Desserts.

## API summary

All private routes require `Authorization: Bearer <Better Auth JWT>` and
return `401` (missing/invalid token) or `403` (wrong role/blocked/not owner)
with `{ success: false, message }`.

| Area          | Endpoints                                                                                                                                                                                                                                                                             |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Health        | `GET /`, `GET /api/health`                                                                                                                                                                                                                                                            |
| Menu (public) | `GET /api/menu-items` (search, category, location, `sort=price-asc\|price-desc`), `GET /api/menu-items/featured`, `GET /api/menu-items/meta`, `GET /api/menu-items/:id`                                                                                                               |
| Menu (vendor) | `POST /api/menu-items` (Free plan capped at 3 active), `GET /api/menu-items/mine`, `PUT/DELETE /api/menu-items/:id`, `PATCH /api/menu-items/:id/status` (availability)                                                                                                                |
| Users         | `GET /api/users/me`, `PUT /api/users/me/profile` (role/plan/blocked are never editable here), `GET /api/users` + `PATCH /api/users/:id/block` (admin)                                                                                                                                 |
| Orders        | `POST /api/orders` (customer/vendor, not own item, no duplicate active order for same item+date), `GET /api/orders/mine`, `GET /api/orders/vendor`, `GET /api/orders/:id`, `PATCH /api/orders/:id/cancel` (pending only), `PATCH /api/orders/:id/vendor-action` (accept/reject, once) |
| Admin         | `GET /api/admin/menu-items` (search/filter), `PATCH /api/menu-items/:id/status` (approve/reject/deactivate), `GET /api/admin/transactions` (read-only)                                                                                                                                |
| Stats         | `GET /api/stats/vendor`, `/api/stats/customer`, `/api/stats/admin` (totals + last-7-days series for charts)                                                                                                                                                                           |
| Stripe        | `POST /api/stripe/create-checkout-session` (vendor, own account only), `POST /api/stripe/webhook` (raw body, signature-verified), `GET /api/stripe/verify-session` (server-side Stripe API check), `GET /api/transactions/mine`                                                       |

Business rules enforced here (never trust the client): ownership checks on
every update/delete, free-plan item cap, approval gating (only
`approved` + active items are public/orderable), Premium expiry (lazy
downgrade), blocked users rejected on all routes, and Premium activation
**only** after Stripe confirms payment (webhook or API verification) —
the browser success redirect alone activates nothing.

## Prerequisites & environment

- Node.js 20+, MongoDB (Atlas recommended; allow `0.0.0.0/0` in Network Access for Vercel)
- The frontend running/deployed (for JWKS + CORS + Stripe redirect URLs)
- Stripe account (sandbox/test keys are fine)

Copy `.env.example` to `.env`:

| Variable                | Required | Description                                                                          |
| ----------------------- | -------- | ------------------------------------------------------------------------------------ |
| `MONGODB_URI`           | ✅       | Same database as the frontend.                                                       |
| `DB_NAME`               | 🔶       | Database name (defaults to the DB in the URI).                                       |
| `BETTER_AUTH_URL`       | ✅       | Public URL of the **frontend**; JWKS fetched from `<BETTER_AUTH_URL>/api/auth/jwks`. |
| `CLIENT_URL`            | ✅       | Frontend origin for CORS + Stripe success/cancel URLs.                               |
| `JWT_SECRET`            | ✅       | HS256 fallback verification secret (can equal the client's `BETTER_AUTH_SECRET`).    |
| `STRIPE_SECRET_KEY`     | 🔶       | `sk_test_…` sandbox key. Without it, checkout returns a graceful `503`.              |
| `STRIPE_WEBHOOK_SECRET` | 🔶       | `whsec_…` from the webhook endpoint config (or `stripe listen` locally).             |
| `STRIPE_PRICE_ID`       | 🔶       | Optional recurring Price ID; otherwise a $9.99/month inline price is used.           |
| `PORT`                  | 🔶       | Local port (default `5000`).                                                         |

## Run locally

```bash
cp .env.example .env       # fill in the values above
npm install
npm run dev                # http://localhost:5000  (tsx watch src/app.ts)
```

### Seed & admin scripts

```bash
npm run seed                              # demo data (idempotent)
npm run make-admin -- you@example.com     # promote a registered user to Admin
```

`npm run seed` creates 5 accounts — `admin@pizzahub.com`,
`vendor@pizzahub.com` (Free), `premium.vendor@pizzahub.com` (Premium),
`customer@pizzahub.com`, `customer2@pizzahub.com` — all with password
`PizzaHub123`, plus 10 menu items (8 approved, 1 pending, 1 rejected),
6 orders across all statuses, and 1 Premium transaction. Admins cannot be
created via public sign-up; seeding or `make-admin` is the intended path.

### Demo Login Credentials

| Role             | Email                         | Password      | Notes                                                  |
| ---------------- | ----------------------------- | ------------- | ------------------------------------------------------ |
| Admin            | `admin@pizzahub.com`          | `PizzaHub123` | Full Admin Dashboard                                   |
| Vendor (Free)    | `vendor@pizzahub.com`         | `PizzaHub123` | Tony's Slice House (Riverside)                         |
| Vendor (Premium) | `premium.vendor@pizzahub.com` | `PizzaHub123` | Bella Forno (Downtown) — Premium badge, featured items |
| Customer         | `customer@pizzahub.com`       | `PizzaHub123` | Carol Customer                                         |
| Customer         | `customer2@pizzahub.com`      | `PizzaHub123` | Dan Diner                                              |

> Demo accounts only — created by `npm run seed` above.

### Stripe webhook locally

```bash
stripe listen --forward-to localhost:5000/api/stripe/webhook
# copy the printed whsec_ into STRIPE_WEBHOOK_SECRET and restart the server
```

### Scripts

| Command                       | Description                             |
| ----------------------------- | --------------------------------------- |
| `npm run dev`                 | Dev server with watch (`tsx`)           |
| `npm run build`               | Compile TypeScript to `dist/`           |
| `npm start`                   | Run compiled server (`dist/src/app.js`) |
| `npm run seed`                | Seed demo data (above)                  |
| `npm run make-admin -- email` | Promote user to Admin                   |

## Deploy on Vercel

1. New project → Root Directory = `pizza-hub-server`.
2. Add all env vars above (production values; `BETTER_AUTH_URL`/`CLIENT_URL` = frontend URL).
3. Deploy → [`api/index.ts`](api/index.ts) becomes the serverless function and `vercel.json` rewrites every path to it.
4. Stripe Dashboard → Webhooks → endpoint `https://<this-deployment>/api/stripe/webhook` with events `checkout.session.completed`, `customer.subscription.updated`, `customer.subscription.deleted`; put its signing secret in `STRIPE_WEBHOOK_SECRET`.
5. Set the frontend's `NEXT_PUBLIC_API_URL` to this deployment's URL and redeploy the frontend.

## Troubleshooting

- **`401` on every API call** — token/JWKS mismatch: check `BETTER_AUTH_URL`
  points at the live frontend and both projects share the same database.
- **CORS errors** — your origin isn't `CLIENT_URL`, localhost, or `*.vercel.app`.
- **Webhook `400 Invalid signature`** — the route must receive the raw body
  (it is registered before `express.json()` — don't reorder), and
  `STRIPE_WEBHOOK_SECRET` must match the endpoint that signed it.
- **Premium not activating** — check the webhook fired (Stripe Dashboard →
  Webhooks → attempts) or open `/payment-success`; activation also happens
  via server-side session verification, never from the redirect alone.
