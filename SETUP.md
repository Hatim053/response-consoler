# Response Console: login, admin dashboard and dark mode

## What changed
- People create their own account (email + password) and sign in. No Google sign-in.
- Access token lasts 1 hour. The "stay signed in" cookie lasts 9 hours, even if the tab is closed.
- Signing in on another device signs the first one out.
- Only the admin (hatimrockstar@gmail.com) can edit replies and dispositions, and open the Admin page.
  The old edit password is gone from the page.
- The admin page shows requests per day, who is signed in, approximate locations, and can reset a
  password (shows a temporary one, once) or sign someone out.
- Light and dark mode on every screen.
- The reply list is still cached in the browser, and now also in the server's memory.

## Files
| File | Where it goes |
|---|---|
| `server.js` | Replace the one in your Render project. No new packages are needed. Needs Node 18 or newer. |
| `index.html` | Your Vercel project (replace the old one). |
| `vercel.json` | Your Vercel project, in the same folder as `index.html`. Forwards `/api` to Render. |
| `.env.example` | A list of the Render settings to add (below). |
| `response-console-rca.user.js` | Unchanged. |

## Step by step
1. **Render → your service → Environment.** Add:
   - `JWT_SECRET` (long random text, see `.env.example` for a command that makes one)
   - `ADMIN_EMAIL` = `hatimrockstar@gmail.com`
   - `ADMIN_INITIAL_PASSWORD` = any temporary password you choose (12+ characters)
   - `FRONTEND_ORIGIN` = `https://response-consoler.vercel.app`
   - `NODE_ENV` = `production`
   (`MONGODB_URI` stays as it is.)
2. Deploy the new `server.js`. In the Render logs you should see:
   `Admin account created for hatimrockstar@gmail.com`.
3. Put `index.html` and `vercel.json` together in the Vercel project and deploy.
4. Open the site, sign in as `hatimrockstar@gmail.com` with the starting password. You will be asked
   to choose your own password.
5. On Render, **delete `ADMIN_INITIAL_PASSWORD`.**
6. Send the link to your team. They press **Create account**.

## Day to day
- **Someone forgot their password:** Admin page → People → Reset password. Give them the temporary
  password. They choose their own when they sign in.
- **You are locked out:** set `ADMIN_RESET_PASSWORD` on Render, let it restart, sign in with it,
  choose a new password, delete the setting.
- **Server is slow on the first visit:** the free Render plan sleeps when nobody uses it. The page
  waits and retries by itself. A free uptime checker that opens `https://response-consoler.onrender.com/api/health`
  every few minutes keeps it awake.

## If sign-in does not stick
After signing in, if a reload sends you back to the login page, the cookie is not getting through.
Check that `vercel.json` is deployed (the site must call `/api/...` on the Vercel address, not on onrender.com).

## Good to know
- Everyone who used the old version needs to create an account. Old history was saved under random
  guest names and will not appear.
- If you open the site from any other address (a custom domain, a Vercel preview link), add it to
  `FRONTEND_ORIGIN`, separated by a comma, or sign-in will be refused.
- After 8 wrong passwords for one email from one address, sign-in is paused for 15 minutes.
- A signed-out device notices within about 2 minutes while its tab is open, or straight away on its next action.
- Locations come from the visitor's IP address. They are approximate, and a company network or VPN can
  make everyone look like they are in one place.
- Request counts are saved every 15 seconds. A restart can lose at most the last few seconds.
- Passwords are stored as one-way hashes. Nobody, including you, can read them.