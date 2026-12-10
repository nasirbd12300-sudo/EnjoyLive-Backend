
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.JWT_SECRET;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

if (!SECRET || SECRET.length < 32) {
  console.error("JWT_SECRET must be at least 32 characters.");
  process.exit(1);
}

app.use(helmet());

const origins = (process.env.CORS_ORIGIN || "")
  .split(",")
  .map(x => x.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || origins.length === 0 || origins.includes(origin)) {
      return cb(null, true);
    }
    return cb(new Error("Origin not allowed"));
  }
}));

app.use(express.json({ limit: "20kb" }));

app.use("/api/auth", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
}));

const COINS_PER_TAKA = 10;
const PLATFORM_PERCENT = 20;

const PAYMENT_NUMBERS = {
  bkash: process.env.BKASH_NUMBER || "01326021926",
  nagad: process.env.NAGAD_NUMBER || "01326021926",
  rocket: process.env.ROCKET_NUMBER || "01798171798"
};

const wrap = fn => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

const valid = (v, max = 100) =>
  typeof v === "string" &&
  v.trim().length > 0 &&
  v.trim().length <= max;

const paisa = v => {
  const n = Number(v);
  return Number.isFinite(n) &&
    n > 0 &&
    Number.isSafeInteger(Math.round(n * 100))
    ? Math.round(n * 100)
    : null;
};

const sign = u => jwt.sign(
  { sub: String(u.id), role: u.role },
  SECRET,
  { expiresIn: "7d" }
);

function auth(req, res, next) {
  try {
    const h = req.headers.authorization || "";

    if (!h.startsWith("Bearer ")) throw new Error("Missing token");

    req.user = jwt.verify(h.slice(7), SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "লগইন করুন।" });
  }
}

function admin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({
      error: "Admin অনুমতি প্রয়োজন।"
    });
  }
  next();
}

// Health
app.get("/api/health", wrap(async (_q, s) => {
  await pool.query("SELECT 1");
  s.json({ ok: true, database: "connected" });
}));

// Payment accounts
app.get("/api/payment-accounts", (_q, s) => {
  s.json({
    accounts: PAYMENT_NUMBERS,
    notice: "ব্যক্তিগত নম্বরে পাঠানো টাকা Admin ম্যানুয়ালি যাচাই করবেন। PIN/OTP দেবেন না।"
  });
});

// Register
app.post("/api/auth/register", wrap(async (q, s) => {
  const { username, email, password } = q.body || {};

  if (
    !valid(username, 40) ||
    !/^[a-zA-Z0-9_.-]+$/.test(username.trim()) ||
    !valid(password, 200) ||
    password.length < 8
  ) {
    return s.status(400).json({
      error: "Username ঠিক দিন; password কমপক্ষে ৮ অক্ষরের হতে হবে।"
    });
  }

  const hash = await bcrypt.hash(password, 12);
  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const r = await c.query(
      `INSERT INTO users(username,email,password_hash)
       VALUES($1,$2,$3)
       RETURNING id,username,role`,
      [
        username.trim(),
        valid(email, 255) ? email.trim() : null,
        hash
      ]
    );

    await c.query(
      "INSERT INTO wallets(user_id) VALUES($1)",
      [r.rows[0].id]
    );

    await c.query("COMMIT");

    s.status(201).json({
      user: r.rows[0],
      token: sign(r.rows[0])
    });
  } catch (e) {
    await c.query("ROLLBACK");

    if (e.code === "23505") {
      return s.status(409).json({
        error: "Username বা email আগে ব্যবহৃত হয়েছে।"
      });
    }

    throw e;
  } finally {
    c.release();
  }
}));

// Login
app.post("/api/auth/login", wrap(async (q, s) => {
  const { username, password } = q.body || {};

  if (!valid(username, 255) || !valid(password, 200)) {
    return s.status(400).json({
      error: "Username ও password দিন।"
    });
  }

  const r = await pool.query(
    `SELECT id,username,password_hash,role
     FROM users
     WHERE username=$1 OR email=$1`,
    [username.trim()]
  );

  const u = r.rows[0];

  if (!u || !(await bcrypt.compare(password, u.password_hash))) {
    return s.status(401).json({
      error: "লগইন তথ্য সঠিক নয়।"
    });
  }

  s.json({
    user: {
      id: u.id,
      username: u.username,
      role: u.role
    },
    token: sign(u)
  });
}));

// My profile
app.get("/api/me", auth, wrap(async (q, s) => {
  const r = await pool.query(
    `SELECT u.id,u.username,u.role,
            w.money_paisa,w.coins,w.earnings_paisa
     FROM users u
     JOIN wallets w ON w.user_id=u.id
     WHERE u.id=$1`,
    [q.user.sub]
  );

  if (!r.rowCount) {
    return s.status(404).json({ error: "User নেই।" });
  }

  s.json({ user: r.rows[0] });
}));

// Search users by numeric ID or username (authenticated; public profile fields only)
app.get("/api/users/search", auth, wrap(async (q, s) => {
  const term = String(q.query.q || "").trim();

  if (!term || term.length > 40) {
    return s.status(400).json({
      error: "User ID অথবা username লিখুন।"
    });
  }

  let r;

  if (/^\d+$/.test(term)) {
    r = await pool.query(
      `SELECT id,username,role
       FROM users
       WHERE id=$1
       LIMIT 1`,
      [term]
    );
  } else {
    r = await pool.query(
      `SELECT id,username,role
       FROM users
       WHERE username ILIKE $1
       ORDER BY username
       LIMIT 20`,
      [`%${term}%`]
    );
  }

  s.json({ users: r.rows });
}));

// Private one-to-one messages. The table is created automatically if absent.
const messagingReady = pool.query(`
  CREATE TABLE IF NOT EXISTS direct_messages (
    id BIGSERIAL PRIMARY KEY,
    sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    receiver_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 2000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    read_at TIMESTAMPTZ
  )
`).then(() => pool.query(
  "CREATE INDEX IF NOT EXISTS direct_messages_pair_idx ON direct_messages (sender_id, receiver_id, id)"
));

// Live private-message events (Server-Sent Events)
const messageEventClients = new Map();
function notifyMessageUsers(message) {
  for (const userId of [String(message.sender_id), String(message.receiver_id)]) {
    const clients = messageEventClients.get(userId);
    if (!clients) continue;
    const payload = `data: ${JSON.stringify({ type: "message", conversationUserId: userId === String(message.sender_id) ? String(message.receiver_id) : String(message.sender_id), messageId: message.id })}\n\n`;
    for (const client of clients) {
      try { client.write(payload); } catch { clients.delete(client); }
    }
  }
}
app.get("/api/messages/events", (q, s) => {
  try {
    const token = String(q.query.token || "");
    const user = jwt.verify(token, SECRET);
    const userId = String(user.sub);
    s.status(200);
    s.set({
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache, no-transform",
      "Connection": "keep-alive",
      "X-Accel-Buffering": "no"
    });
    s.flushHeaders?.();
    s.write("retry: 3000\\n\\n");
    if (!messageEventClients.has(userId)) messageEventClients.set(userId, new Set());
    const clients = messageEventClients.get(userId);
    clients.add(s);
    const keepAlive = setInterval(() => { try { s.write(": keep-alive\\n\\n"); } catch {} }, 25000);
    q.on("close", () => {
      clearInterval(keepAlive);
      clients.delete(s);
      if (!clients.size) messageEventClients.delete(userId);
    });
  } catch {
    s.status(401).end();
  }
});

app.get("/api/messages/inbox", auth, wrap(async (q, s) => {
  await messagingReady;
  const me = Number(q.user.sub);
  const r = await pool.query(
    `WITH ranked AS (
       SELECT
         CASE WHEN sender_id=$1 THEN receiver_id ELSE sender_id END AS other_id,
         sender_id, receiver_id, body, created_at,
         ROW_NUMBER() OVER (
           PARTITION BY LEAST(sender_id,receiver_id), GREATEST(sender_id,receiver_id)
           ORDER BY id DESC
         ) AS rn
       FROM direct_messages
       WHERE sender_id=$1 OR receiver_id=$1
     )
     SELECT ranked.other_id AS user_id, users.username, ranked.body,
            ranked.created_at, ranked.sender_id,
            (SELECT COUNT(*)::int FROM direct_messages unread
             WHERE unread.sender_id=ranked.other_id
               AND unread.receiver_id=$1 AND unread.read_at IS NULL) AS unread_count
     FROM ranked
     JOIN users ON users.id=ranked.other_id
     WHERE ranked.rn=1
     ORDER BY ranked.created_at DESC
     LIMIT 100`,
    [me]
  );
  s.json({ conversations: r.rows });
}));

app.get("/api/messages/:userId", auth, wrap(async (q, s) => {
  await messagingReady;
  const other = Number(q.params.userId);
  const me = Number(q.user.sub);
  if (!Number.isSafeInteger(other) || other < 1 || other === me) {
    return s.status(400).json({ error: "User ID সঠিক নয়।" });
  }
  const exists = await pool.query("SELECT id FROM users WHERE id=$1", [other]);
  if (!exists.rowCount) return s.status(404).json({ error: "ইউজার পাওয়া যায়নি।" });
  const r = await pool.query(
    `SELECT id,sender_id,receiver_id,body,created_at
     FROM direct_messages
     WHERE (sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1)
     ORDER BY id ASC LIMIT 500`,
    [me, other]
  );
  await pool.query(
    "UPDATE direct_messages SET read_at=NOW() WHERE sender_id=$1 AND receiver_id=$2 AND read_at IS NULL",
    [other, me]
  );
  s.json({ messages: r.rows });
}));

app.post("/api/messages", auth, rateLimit({
  windowMs: 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false
}), wrap(async (q, s) => {
  await messagingReady;
  const receiver = Number(q.body?.receiverUserId);
  const body = typeof q.body?.body === "string" ? q.body.body.trim() : "";
  const sender = Number(q.user.sub);
  if (!Number.isSafeInteger(receiver) || receiver < 1 || receiver === sender ||
      !body || body.length > 2000) {
    return s.status(400).json({ error: "মেসেজের তথ্য সঠিক নয়।" });
  }
  const exists = await pool.query("SELECT id FROM users WHERE id=$1", [receiver]);
  if (!exists.rowCount) return s.status(404).json({ error: "প্রাপক ইউজার পাওয়া যায়নি।" });
  const r = await pool.query(
    `INSERT INTO direct_messages(sender_id,receiver_id,body)
     VALUES($1,$2,$3) RETURNING id,sender_id,receiver_id,body,created_at`,
    [sender, receiver, body]
  );
  notifyMessageUsers(r.rows[0]);
  s.status(201).json({ message: r.rows[0] });
}));

// Submit top-up
app.post("/api/topups", auth, wrap(async (q, s) => {
  const { amountTaka, paymentMethod, senderNumber, trxId } = q.body || {};
  const amount = paisa(amountTaka);

  if (!amount || amount < 10000 || amount > 50000000) {
    return s.status(400).json({
      error: "Top-up ৳100–৳500,000 হতে হবে।"
    });
  }

  if (
    !["bkash", "nagad", "rocket"].includes(paymentMethod) ||
    !valid(senderNumber, 30) ||
    !valid(trxId, 100)
  ) {
    return s.status(400).json({
      error: "পেমেন্ট তথ্য সঠিক নয়।"
    });
  }

  try {
    const r = await pool.query(
      `INSERT INTO topups
       (user_id,amount_paisa,payment_method,sender_number,trx_id)
       VALUES($1,$2,$3,$4,$5)
       RETURNING id,status,amount_paisa,created_at`,
      [
        q.user.sub,
        amount,
        paymentMethod,
        senderNumber.trim(),
        trxId.trim()
      ]
    );

    s.status(201).json({
      request: r.rows[0],
      message: "অনুরোধ জমা হয়েছে; Admin যাচাই করবেন।"
    });
  } catch (e) {
    if (e.code === "23505") {
      return s.status(409).json({
        error: "TrxID আগে জমা হয়েছে।"
      });
    }
    throw e;
  }
}));

// My top-ups
app.get("/api/topups/mine", auth, wrap(async (q, s) => {
  const r = await pool.query(
    `SELECT id,amount_paisa,payment_method,trx_id,status,created_at
     FROM topups
     WHERE user_id=$1
     ORDER BY id DESC
     LIMIT 100`,
    [q.user.sub]
  );

  s.json({ requests: r.rows });
}));

// Admin top-ups
app.get("/api/admin/topups", auth, admin, wrap(async (q, s) => {
  const st = ["pending", "approved", "rejected"].includes(q.query.status)
    ? q.query.status
    : "pending";

  const r = await pool.query(
    `SELECT t.*,u.username
     FROM topups t
     JOIN users u ON u.id=t.user_id
     WHERE t.status=$1
     ORDER BY t.id
     LIMIT 200`,
    [st]
  );

  s.json({ requests: r.rows });
}));

// Approve top-up
app.post("/api/admin/topups/:id/approve", auth, admin, wrap(async (q, s) => {
  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const r = await c.query(
      "SELECT * FROM topups WHERE id=$1 FOR UPDATE",
      [q.params.id]
    );

    if (!r.rowCount || r.rows[0].status !== "pending") {
      await c.query("ROLLBACK");
      return s.status(409).json({
        error: "Request নেই বা আগে review হয়েছে।"
      });
    }

    const t = r.rows[0];

    const wallet = await c.query(
      "UPDATE wallets SET money_paisa=money_paisa+$1,updated_at=NOW() WHERE user_id=$2 RETURNING user_id",
      [t.amount_paisa, t.user_id]
    );

    if (!wallet.rowCount) {
      throw new Error("Wallet not found");
    }

    await c.query(
      `UPDATE topups
       SET status='approved',reviewed_by=$1,reviewed_at=NOW()
       WHERE id=$2`,
      [q.user.sub, t.id]
    );

    await c.query(
      `INSERT INTO ledger
       (user_id,entry_type,money_paisa,reference_type,reference_id)
       VALUES($1,'topup_approved',$2,'topup',$3)`,
      [t.user_id, t.amount_paisa, t.id]
    );

    await c.query("COMMIT");

    s.json({
      message: "Top-up verified and wallet money credited. Coins are not added yet."
    });
  } catch (e) {
    await c.query("ROLLBACK");
    throw e;
  } finally {
    c.release();
  }
}));

// Reject top-up
app.post("/api/admin/topups/:id/reject", auth, admin, wrap(async (q, s) => {
  const r = await pool.query(
    `UPDATE topups
     SET status='rejected',reviewed_by=$1,reviewed_at=NOW()
     WHERE id=$2 AND status='pending'
     RETURNING id`,
    [q.user.sub, q.params.id]
  );

  if (!r.rowCount) {
    return s.status(409).json({
      error: "Request নেই বা আগে review হয়েছে।"
    });
  }

  s.json({ message: "Rejected" });
}));

// Buy coins
app.post("/api/wallet/buy-coins", auth, wrap(async (q, s) => {
  const amount = paisa(q.body?.amountTaka);

  if (!amount || amount % 100 !== 0 || amount > 50000000) {
    return s.status(400).json({
      error: "পূর্ণ টাকার পরিমাণ দিন।"
    });
  }

  const coins = (amount / 100) * COINS_PER_TAKA;
  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const w = await c.query(
      "SELECT money_paisa FROM wallets WHERE user_id=$1 FOR UPDATE",
      [q.user.sub]
    );

    if (!w.rowCount || Number(w.rows[0].money_paisa) < amount) {
      await c.query("ROLLBACK");
      return s.status(400).json({
        error: "Wallet-এ পর্যাপ্ত টাকা নেই।"
      });
    }

    await c.query(
      `UPDATE wallets
       SET money_paisa=money_paisa-$1,
           coins=coins+$2,
           updated_at=NOW()
       WHERE user_id=$3`,
      [amount, coins, q.user.sub]
    );

    await c.query(
      `INSERT INTO ledger(user_id,entry_type,money_paisa,coins)
       VALUES($1,'coins_purchased',$2,$3)`,
      [q.user.sub, -amount, coins]
    );

    await c.query("COMMIT");

    s.json({
      coinsAdded: coins,
      message: "Coins কেনা সম্পন্ন।"
    });
  } catch (e) {
    await c.query("ROLLBACK");
    throw e;
  } finally {
    c.release();
  }
}));

// Gifts list
app.get("/api/gifts", wrap(async (_q, s) => {
  const r = await pool.query(
    "SELECT id,name,coin_price FROM gifts WHERE active=true ORDER BY coin_price"
  );

  s.json({ gifts: r.rows });
}));

// Send gift
app.post("/api/gifts/send", auth, wrap(async (q, s) => {
  const receiver = Number(q.body?.receiverUserId);
  const giftId = Number(q.body?.giftId);
  const qty = Number(q.body?.quantity || 1);

  if (
    !Number.isSafeInteger(receiver) || receiver < 1 ||
    !Number.isSafeInteger(giftId) || giftId < 1 ||
    !Number.isInteger(qty) || qty < 1 || qty > 100 ||
    receiver === Number(q.user.sub)
  ) {
    return s.status(400).json({
      error: "Gift details সঠিক নয়।"
    });
  }

  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const g = await c.query(
      "SELECT * FROM gifts WHERE id=$1 AND active=true",
      [giftId]
    );

    if (!g.rowCount) {
      await c.query("ROLLBACK");
      return s.status(404).json({
        error: "Gift পাওয়া যায়নি।"
      });
    }

    const totalCoins = Number(g.rows[0].coin_price) * qty;
    const totalPaisa = totalCoins * 10;

    if (
      !Number.isSafeInteger(totalCoins) ||
      !Number.isSafeInteger(totalPaisa) ||
      totalCoins <= 0
    ) {
      await c.query("ROLLBACK");
      return s.status(400).json({
        error: "Gift amount সঠিক নয়।"
      });
    }

    const ids = [Number(q.user.sub), receiver].sort((a, b) => a - b);

    const w = await c.query(
      `SELECT user_id,coins
       FROM wallets
       WHERE user_id=ANY($1::bigint[])
       ORDER BY user_id
       FOR UPDATE`,
      [ids]
    );

    if (w.rowCount !== 2) {
      await c.query("ROLLBACK");
      return s.status(404).json({
        error: "Sender বা receiver পাওয়া যায়নি।"
      });
    }

    const sender = w.rows.find(
      x => Number(x.user_id) === Number(q.user.sub)
    );

    if (Number(sender.coins) < totalCoins) {
      await c.query("ROLLBACK");
      return s.status(400).json({
        error: "পর্যাপ্ত coins নেই।"
      });
    }

    const platform = Math.floor(
      totalPaisa * PLATFORM_PERCENT / 100
    );

    const receiverEarn = totalPaisa - platform;

    await c.query(
      `UPDATE wallets
       SET coins=coins-$1,updated_at=NOW()
       WHERE user_id=$2`,
      [totalCoins, q.user.sub]
    );

    await c.query(
      `UPDATE wallets
       SET earnings_paisa=earnings_paisa+$1,updated_at=NOW()
       WHERE user_id=$2`,
      [receiverEarn, receiver]
    );

    const tx = await c.query(
      `INSERT INTO gift_transactions
       (sender_user_id,receiver_user_id,gift_id,quantity,
        coins_spent,platform_paisa,receiver_earnings_paisa)
       VALUES($1,$2,$3,$4,$5,$6,$7)
       RETURNING id`,
      [
        q.user.sub,
        receiver,
        giftId,
        qty,
        totalCoins,
        platform,
        receiverEarn
      ]
    );

    await c.query(
      `INSERT INTO ledger
       (user_id,entry_type,coins,reference_type,reference_id)
       VALUES($1,'gift_sent',$2,'gift',$3)`,
      [q.user.sub, -totalCoins, tx.rows[0].id]
    );

    await c.query(
      `INSERT INTO ledger
       (user_id,entry_type,money_paisa,reference_type,reference_id)
       VALUES($1,'gift_received',$2,'gift',$3)`,
      [receiver, receiverEarn, tx.rows[0].id]
    );

    await c.query("COMMIT");

    s.json({
      transactionId: tx.rows[0].id,
      coinsSpent: totalCoins,
      receiverEarnsPaisa: receiverEarn,
      platformPaisa: platform
    });
  } catch (e) {
    await c.query("ROLLBACK");
    throw e;
  } finally {
    c.release();
  }
}));

// Submit withdrawal
app.post("/api/withdrawals", auth, wrap(async (q, s) => {
  const { amountTaka, paymentMethod, accountNumber } = q.body || {};
  const amount = paisa(amountTaka);

  if (
    !amount || amount < 10000 || amount > 50000000 ||
    !["bkash", "nagad", "rocket"].includes(paymentMethod) ||
    !valid(accountNumber, 30)
  ) {
    return s.status(400).json({
      error: "সর্বনিম্ন উত্তোলন ৳100; তথ্য সঠিক দিন।"
    });
  }

  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const w = await c.query(
      "SELECT earnings_paisa FROM wallets WHERE user_id=$1 FOR UPDATE",
      [q.user.sub]
    );

    if (!w.rowCount || Number(w.rows[0].earnings_paisa) < amount) {
      await c.query("ROLLBACK");
      return s.status(400).json({
        error: "পর্যাপ্ত earnings নেই।"
      });
    }

    await c.query(
      "UPDATE wallets SET earnings_paisa=earnings_paisa-$1 WHERE user_id=$2",
      [amount, q.user.sub]
    );

    const r = await c.query(
      `INSERT INTO withdrawals
       (user_id,amount_paisa,payment_method,account_number)
       VALUES($1,$2,$3,$4)
       RETURNING id,status,amount_paisa`,
      [
        q.user.sub,
        amount,
        paymentMethod,
        accountNumber.trim()
      ]
    );

    await c.query(
      `INSERT INTO ledger
       (user_id,entry_type,money_paisa,reference_type,reference_id)
       VALUES($1,'withdrawal_requested',$2,'withdrawal',$3)`,
      [q.user.sub, -amount, r.rows[0].id]
    );

    await c.query("COMMIT");

    s.status(201).json({ request: r.rows[0] });
  } catch (e) {
    await c.query("ROLLBACK");
    throw e;
  } finally {
    c.release();
  }
}));

// Admin withdrawals
app.get("/api/admin/withdrawals", auth, admin, wrap(async (q, s) => {
  const st = ["pending", "approved", "rejected"].includes(q.query.status)
    ? q.query.status
    : "pending";

  const r = await pool.query(
    `SELECT w.*,u.username
     FROM withdrawals w
     JOIN users u ON u.id=w.user_id
     WHERE w.status=$1
     ORDER BY w.id
     LIMIT 200`,
    [st]
  );

  s.json({ requests: r.rows });
}));

// Approve withdrawal
app.post("/api/admin/withdrawals/:id/approve", auth, admin, wrap(async (q, s) => {
  const r = await pool.query(
    `UPDATE withdrawals
     SET status='approved',reviewed_by=$1,reviewed_at=NOW()
     WHERE id=$2 AND status='pending'
     RETURNING id`,
    [q.user.sub, q.params.id]
  );

  if (!r.rowCount) {
    return s.status(409).json({
      error: "Request নেই বা আগে review হয়েছে।"
    });
  }

  s.json({
    message: "Approved. Admin must manually send the money and confirm payment."
  });
}));

// Reject withdrawal
app.post("/api/admin/withdrawals/:id/reject", auth, admin, wrap(async (q, s) => {
  const c = await pool.connect();

  try {
    await c.query("BEGIN");

    const r = await c.query(
      "SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE",
      [q.params.id]
    );

    if (!r.rowCount || r.rows[0].status !== "pending") {
      await c.query("ROLLBACK");
      return s.status(409).json({
        error: "Request নেই বা আগে review হয়েছে।"
      });
    }

    const w = r.rows[0];

    await c.query(
      `UPDATE withdrawals
       SET status='rejected',reviewed_by=$1,reviewed_at=NOW()
       WHERE id=$2`,
      [q.user.sub, w.id]
    );

    await c.query(
      "UPDATE wallets SET earnings_paisa=earnings_paisa+$1 WHERE user_id=$2",
      [w.amount_paisa, w.user_id]
    );

    await c.query(
      `INSERT INTO ledger
       (user_id,entry_type,money_paisa,reference_type,reference_id)
       VALUES($1,'withdrawal_refund',$2,'withdrawal',$3)`,
      [w.user_id, w.amount_paisa, w.id]
    );

    await c.query("COMMIT");

    s.json({ message: "Rejected; earnings refunded." });
  } catch (e) {
    await c.query("ROLLBACK");
    throw e;
  } finally {
    c.release();
  }
}));

// Admin users
app.get("/api/admin/users", auth, admin, wrap(async (_q, s) => {
  const r = await pool.query(
    `SELECT u.id,u.username,u.role,u.created_at,
            w.money_paisa,w.coins,w.earnings_paisa
     FROM users u
     JOIN wallets w ON w.user_id=u.id
     ORDER BY u.id DESC
     LIMIT 200`
  );

  s.json({ users: r.rows });
}));

// TEMPORARY Admin password reset
// Remove this route after successful password reset.
app.post(
  "/api/admin/reset-password",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 3,
    standardHeaders: true,
    legacyHeaders: false
  }),
  wrap(async (q, s) => {
    const resetKey = process.env.PASSWORD_RESET_KEY || "";
    const provided = q.get("x-password-reset-key") || "";

    const expectedBuffer = Buffer.from(resetKey);
    const providedBuffer = Buffer.from(provided);

    if (
      !resetKey ||
      expectedBuffer.length !== providedBuffer.length ||
      !crypto.timingSafeEqual(expectedBuffer, providedBuffer)
    ) {
      return s.status(403).json({
        error: "Reset অনুমতি নেই।"
      });
    }

    const { username, password } = q.body || {};

    if (
      username !== "enjoytest123" ||
      !valid(password, 200) ||
      password.length < 12
    ) {
      return s.status(400).json({
        error: "Admin username অথবা password সঠিক নয়। Password কমপক্ষে ১২ অক্ষরের হতে হবে।"
      });
    }

    const hash = await bcrypt.hash(password, 12);

    const result = await pool.query(
      `UPDATE users
       SET password_hash=$1
       WHERE username=$2 AND role='admin'
       RETURNING id,username`,
      [hash, username]
    );

    if (!result.rowCount) {
      return s.status(404).json({
        error: "Admin account পাওয়া যায়নি।"
      });
    }

    s.json({
      ok: true,
      message: "Admin password reset successful."
    });
  })
);

// Error handler
app.use((e, _q, s, _n) => {
  console.error(e);
  s.status(500).json({
    error: "সার্ভারে সমস্যা হয়েছে।"
  });
});

// Start server
const server = app.listen(PORT, () => {
  console.log(`EnjoyLive API listening on ${PORT}`);
});

// Graceful shutdown
async function shutdown() {
  console.log("Shutting down EnjoyLive API...");
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
                            
