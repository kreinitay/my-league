# Train & Play

Nitay's training + basketball app:
- Plans: Hoops, Hands & Legs, Pull-Ups, Jump High, Push-Ups
- Basketball log, season schedule, tests and coach notes
- Basketball: shot chart, player card, season goals, 4 challenges (free throws, threes, right-hand layups, around the world), opponent notes, game-day mode, 7 tests on test days A and B (6 a year) + mini tests (all 7 twice a year), records wall
- Journal (with Daylio-style activities and Year in Pixels), food log
- School: timetable, exams + study plans, homework, past grades and targets
- Life: water, stretch + warm-up timer, screen time, bedtime, injuries, height & reach, savings goals
- Week & month page: what's coming, totals, pop-ups, countdowns, Wrapped
- Streak board, month in photos, notification options
- Search, quick-add button, weekly auto backup
- Calendar and badges

It's a plain website with no build step, so it works on Cloudflare Pages straight away.

## Files (all in one folder, no subfolders)
- `index.html`: the whole app
- `sw.js`: lets it work offline
- `manifest.webmanifest`, `icon-192.png`, `icon-512.png`, `apple-touch-icon.png`: app name and icon
- `_headers`: Cloudflare settings (always load the newest version)
- `README.md`: this file

## First time on Cloudflare Pages
1. dash.cloudflare.com → **Workers & Pages** → **Create** → **Pages** → **Connect to Git**.
2. Pick your GitHub repository → **Begin setup**.
3. Framework preset: **None** · Build command: `exit 0` · Build output directory: leave empty (or `/`).
4. **Save and Deploy**. Your app is at `your-project.pages.dev`.

## Update on GitHub + Cloudflare
1. Open your repository on GitHub → **Add file → Upload files**.
2. Drag in all the files → **Commit changes**.
3. Cloudflare updates the site by itself in about a minute.
4. On the phone, close the app and open it again (twice if it still shows the old version).

## Put it on your phone like an app
Open your pages.dev link in Chrome → **⋮ → Add to Home screen / Install app**.

## Login on several devices
Settings → **Account & sync** → follow the 5 steps (free Firebase).
After that, log in with the same account on every device.

## Moving your progress without an account
Progress tab → **Copy backup**, then on the other device → **Restore** and paste.

## v100: accounts + cloud (optional)
Upload `worker.js`, `wrangler.jsonc` (and `.assetsignore`) next to the other files. Cloudflare then makes a free D1 database (`traning-db`) and the app shows the account screen. Without these 3 files the app works exactly like before (data only on the device).

## v100 (part 2) — the app for every friend
- 🧾 Recovery code when you make an account ("Forgot your code?" on the login screen). Admin can make a friend 👑 admin too.
- 🧹 With an account: the old "Account & sync" and "Who's using the app" cards are hidden.
- ✨ New friends get a setup screen: birthday, team (practices, games, players), school page, and what they want to get better at → the app makes their plans. Nitay's app does not change.
- 🛠 Plan maker + 🤖 Plan with Claude (copy → Claude → paste → check → add).
- 📷 Photos are saved online too.
- 👥 Friends: leaderboard, compare, 1-on-1 games. Each person picks what friends can see (hidden by default).
- 🔐 My devices (log out other devices). Logins end after 6 months.
- Server: upload the new worker.js (the database updates itself).

## v100 (part 3)
- ✨ New setup for friends, step by step: about you (boy/girl, age, sports, what you want), your tabs + home cards, your own school (bells, subjects, timetable with Claude), team, goals with lots of questions, and plans (⭐ with Claude, or quick).
- 17 kinds of plans (yoga, running, swimming, martial arts, dance and more). Goals go into 🎯 Goals.
- 🔄 Next part of a plan with Claude (it sees what you did).
- 🏆 League tab: table, games, leaders, teams, box scores. Paste a new league file to update.
