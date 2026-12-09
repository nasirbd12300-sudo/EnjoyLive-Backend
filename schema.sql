CREATE TABLE IF NOT EXISTS users (
 id BIGSERIAL PRIMARY KEY,
 username VARCHAR(40) NOT NULL UNIQUE,
 email VARCHAR(255) UNIQUE,
 password_hash TEXT NOT NULL,
 role VARCHAR(10) NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS wallets (
 user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 money_paisa BIGINT NOT NULL DEFAULT 0 CHECK(money_paisa >= 0),
 coins BIGINT NOT NULL DEFAULT 0 CHECK(coins >= 0),
 earnings_paisa BIGINT NOT NULL DEFAULT 0 CHECK(earnings_paisa >= 0),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS topups (
 id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
 amount_paisa BIGINT NOT NULL CHECK(amount_paisa > 0),
 payment_method VARCHAR(20) NOT NULL CHECK(payment_method IN ('bkash','nagad','rocket')),
 sender_number VARCHAR(30) NOT NULL, trx_id VARCHAR(100) NOT NULL UNIQUE,
 status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 reviewed_by BIGINT REFERENCES users(id), reviewed_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS withdrawals (
 id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
 amount_paisa BIGINT NOT NULL CHECK(amount_paisa >= 10000),
 payment_method VARCHAR(20) NOT NULL CHECK(payment_method IN ('bkash','nagad','rocket')),
 account_number VARCHAR(30) NOT NULL,
 status VARCHAR(12) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 reviewed_by BIGINT REFERENCES users(id), reviewed_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS gifts (
 id BIGSERIAL PRIMARY KEY, name VARCHAR(60) NOT NULL,
 coin_price BIGINT NOT NULL CHECK(coin_price > 0),
 active BOOLEAN NOT NULL DEFAULT TRUE
);
CREATE TABLE IF NOT EXISTS gift_transactions (
 id BIGSERIAL PRIMARY KEY,
 sender_user_id BIGINT NOT NULL REFERENCES users(id),
 receiver_user_id BIGINT NOT NULL REFERENCES users(id),
 gift_id BIGINT NOT NULL REFERENCES gifts(id),
 quantity INTEGER NOT NULL CHECK(quantity BETWEEN 1 AND 100),
 coins_spent BIGINT NOT NULL CHECK(coins_spent > 0),
 platform_paisa BIGINT NOT NULL CHECK(platform_paisa >= 0),
 receiver_earnings_paisa BIGINT NOT NULL CHECK(receiver_earnings_paisa >= 0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS ledger (
 id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
 entry_type VARCHAR(40) NOT NULL, money_paisa BIGINT NOT NULL DEFAULT 0,
 coins BIGINT NOT NULL DEFAULT 0, reference_type VARCHAR(30), reference_id BIGINT,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_topups_status_created ON topups(status,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_withdrawals_status_created ON withdrawals(status,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_user_created ON ledger(user_id,created_at DESC);
INSERT INTO gifts(name,coin_price) VALUES ('Rose',10),('Heart',50),('Star',100),('Diamond',500)
ON CONFLICT DO NOTHING;
