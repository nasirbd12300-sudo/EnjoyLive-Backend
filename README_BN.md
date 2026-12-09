# EnjoyLive Backend — সংশোধিত Starter

## গুরুত্বপূর্ণ সংশোধন
- Admin Top-up approve করলে প্রথমে শুধু Wallet Money যোগ হয়; Coins অটোমেটিক যোগ হয় না।
- User Wallet Money থেকে আলাদা করে Coins কিনতে পারে: ১ টাকা = ১০ Coins।
- Gift পাঠালে Sender-এর Coins কমে; Receiver ৮০% Earnings পায়; Platform share ২০% হিসাব হয়।
- Gift/Top-up/Withdrawal balance updates database transaction-এ হয়।
- Admin role public registration দিয়ে পাওয়া যায় না।
- Personal bKash/Nagad/Rocket payment Admin-কে বাইরে থেকে TrxID যাচাই করতে হবে।

## ফাইল
`server.js`, `schema.sql`, `package.json`, `.env.example`, `.gitignore`

## চালু করার জন্য যা লাগবে
Node.js 20+, PostgreSQL database এবং Node.js hosting/server। Acode একা Node.js backend host করতে পারে না।

1. PostgreSQL-এ `enjoylive` database তৈরি করো।
2. `schema.sql` database-এ একবার চালাও।
3. `.env.example` কপি করে `.env` বানাও; DATABASE_URL এবং কমপক্ষে ৩২ অক্ষরের random JWT_SECRET বসাও।
4. টার্মিনালে `npm install` তারপর `npm start` চালাও।
5. `/api/health` খুলে database connected কি না পরীক্ষা করো।

## প্রথম Admin
সাধারণ register endpoint দিয়ে নিজের account তৈরি করো। এরপর নিজের PostgreSQL admin console-এ এই SQL চালাও:
`UPDATE users SET role='admin' WHERE username='তোমার_username';`
কখনো public API-তে admin registration চালু কোরো না।

## API endpoints
- GET `/api/health`
- GET `/api/payment-accounts`
- POST `/api/auth/register` — `{username,email,password}`
- POST `/api/auth/login` — `{username,password}`
- GET `/api/me` — Bearer token
- POST `/api/topups` — `{amountTaka,paymentMethod,senderNumber,trxId}`
- GET `/api/topups/mine`
- GET `/api/admin/topups?status=pending` — Admin
- POST `/api/admin/topups/:id/approve` — Admin; wallet money only
- POST `/api/admin/topups/:id/reject` — Admin
- POST `/api/wallet/buy-coins` — `{amountTaka}`; wallet money -> coins
- GET `/api/gifts`
- POST `/api/gifts/send` — `{receiverUserId,giftId,quantity}`
- POST `/api/withdrawals` — `{amountTaka,paymentMethod,accountNumber}`
- GET `/api/admin/withdrawals?status=pending` — Admin
- POST `/api/admin/withdrawals/:id/approve` — Admin; payout must be made manually
- POST `/api/admin/withdrawals/:id/reject` — Admin; reserved earnings refunded
- GET `/api/admin/users` — Admin

## হিসাব
- ৳100 Top-up approve হলে Wallet Money ৳100 হবে।
- ৳100 দিয়ে coins কিনলে 1,000 Coins হবে।
- 1,000 Coins gift value-র ক্ষেত্রে ২০% platform / ৮০% receiver earning।
- Withdrawal minimum ৳100।
- Gift catalog schema-তে sample Rose, Heart, Star, Diamond আছে; এগুলো demo price, production-এ নিজের gift list/price ঠিক করতে হবে।

## Production-এ যাওয়ার আগে
HTTPS, database backup, monitoring, audit review, stricter CORS, admin MFA, privacy policy, abuse prevention, payment provider integration এবং app-side API integration সম্পন্ন করতে হবে। এই starter-কে সরাসরি production-ready ধরে নিও না।
