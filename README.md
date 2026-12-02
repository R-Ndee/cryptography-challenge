# CRYPTEX

Secure browser-side group messaging demonstration using AES-256-GCM and RSA-OAEP-3072.

## Requirements
- Node.js 20+
- PostgreSQL 16+
- A secure context (HTTPS) in deployment; localhost is supported for development

## Setup
1. Copy `.env.example` to `.env`.
2. Start PostgreSQL:
   ```bash
   docker compose up -d postgres
   ```
3. Install dependencies:
   ```bash
   npm install
   npx prisma generate
   npx prisma db push
   ```
4. Start API and web:
   ```bash
   npm run dev
   ```
5. Open `http://localhost:5173`.

## Academic demonstration
- Register with a passphrase protected backup.
- Create a group and copy its join code.
- Use the Encryption Inspector to observe real AES-256-GCM output.
- Create private conversations using the recipient UUID shown in account/settings.
- Tamper with ciphertext bytes to verify AES-GCM authentication failure.

## Security boundary
The backend stores ciphertext, public keys, key wraps, and encrypted private-key backups. It has no endpoint for plaintext message bodies or plaintext private keys.
