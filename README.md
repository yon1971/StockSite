# Paper Trader

Virtual (paper) stock trading site: search a stock, see a candle chart and a plain-language research verdict, and buy/sell with virtual money. Every trade records the date and amounts in USD and ILS at that day's exchange rate; sales record profit and profit after tax (25% by default, configurable).

- `server.js` serves the page and proxies Yahoo Finance (no dependencies, Node 20+).
- Set `DATABASE_URL` (a Postgres URL, e.g. Neon) to turn on accounts: people sign up with a username and password (hashed with scrypt) and each account has its own portfolio. Without `DATABASE_URL`, trades are saved in the visitor's browser.

Run locally: `npm start`, then open http://localhost:8777.

Not financial advice. Prices may be delayed.
