# Secret Santa

A small Secret Santa site for Cloudflare Pages.

- People log in with **email + a passcode** they choose the first time.
- Everyone writes a **wishlist** and can see everyone else's.
- The organiser presses **Draw names**. Each person then unwraps a gift tag showing who they're buying for (name, email, live wishlist). Nobody draws themselves, and nobody but the giver can see a pairing through the site.
- When names are drawn, everyone is **emailed their match** (from your Gmail, via a tiny Google Apps Script). Optional: see *Match emails*.
- The organiser's desk (footer → *Organiser*) is unlocked with a secret key. From there you can set the budget and date, add **keep apart** rules (pairs who must never draw each other, e.g. couples), remove people, reset forgotten passcodes, and undo or redo the draw.

## Layout

```
public/index.html              the whole frontend
functions/api/[[route]].js     the API (Pages Function + D1)
```

The database tables are created automatically on the first request, so you don't need to run a migration.

## Deploy on Cloudflare (one-time, about 5 minutes)

1. **Create the database.** In the Cloudflare dashboard, go to **Storage & Databases → D1 → Create database** and name it `secret-santa`.
2. **Create the Pages project.** Go to **Workers & Pages → Create → Pages → Connect to Git** and pick this repo.
   - Framework preset: **None**
   - Build command: *(leave empty)*
   - Build output directory: `public`
   - Then **Save and Deploy**.
3. **Bind the database.** In the project, go to **Settings → Bindings → Add → D1 database**. Set the variable name to `DB` (it must be exactly `DB`) and pick `secret-santa`.
4. **Set the organiser key.** In **Settings → Variables and Secrets → Add**, set the type to **Secret**, the name to `ADMIN_KEY`, and the value to a long password only you know.
5. **Redeploy** (Deployments → latest → *Retry deployment*) so steps 3 and 4 take effect.
6. Open `https://<project>.pages.dev`, join with your own email, then click **Organiser** at the bottom and enter your key.

Every push to `main` redeploys automatically.

## Match emails (optional)

Emails are sent from your Google account through a small Google Apps Script, so you don't need a domain or a paid service. Without this setup, everything still works and people just check the site.

1. Go to [script.google.com](https://script.google.com), click **New project**, and paste in `apps-script/Code.gs`.
2. Open **Project Settings** (the gear) → **Script properties** → **Add script property**. Set the name to `MAIL_SECRET` and the value to a long random string.
3. Go to **Deploy** → **New deployment**. Set the type to **Web app**, Execute as **Me**, and Who has access **Anyone**. Approve the permission prompts, then copy the Web app URL.
4. In Cloudflare, add two secrets: `MAIL_WEBHOOK_URL` (that URL) and `MAIL_WEBHOOK_SECRET` (the same random string). Then redeploy.

Pressing **Draw names** then emails everyone their match, including the wishlist, budget, date and a link. The organiser's desk shows who was emailed, with buttons to retry failed emails or resend. A personal Gmail account can send about 100 emails a day. After you edit the script, deploy it again as a **new version**.

## Run locally

```bash
npm install
npm run dev        # http://localhost:8788, organiser key: dev-key
```

## Notes

- No emails are sent. People see their match when they log in. Share the link yourself.
- Anyone with access to the D1 database in your Cloudflare account could look up the pairs, so keep that access to yourself.
- Passcodes are hashed (PBKDF2-SHA256). Ten wrong tries locks that email for 15 minutes.
