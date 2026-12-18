# Nestify — Construction & Site Ledger

**Live Demo:** [nestify-4935.onrender.com](https://nestify-4935.onrender.com)

Full-stack residential construction expense, labor attendance, material inventory, and document tracker built with **FastAPI**, **SQLAlchemy**, **PostgreSQL (Neon)**, and a dark-glass **Architectural Blueprint** UI.

> *Note: Hosted on Render's free tier — the first request after inactivity may take ~30–50 seconds while the server wakes up.*

---

## Features
- **Swayline Pre-Login Hero** — Interactive brass plumb-bob pendulum wipe separating site chaos from the live Nestify ledger.
- **Dark-Glass Command Center** — Frosted glass dashboard with live KPI cards (`Total Project Outlay`, `Materials & Site Expenses`, `Labor & Wages`), privacy toggle, sliding tabs, and quick-fill chips.
- **Multi-User Permissions** — First user creating a project becomes **Admin** and invites collaborators by email with granular access (`Documents`, `Totals`, `Can Edit`).
- **Bulk Import** — WhatsApp chat import (`.zip` / `.txt` with receipt staging & duplicate detection) and CSV import (`date,item,amount,method,paid_to`).
- **JWT Auth & Email OTP** — Stateless JWT authentication plus a 6-digit **Forgot Password** OTP flow powered by **Brevo's HTTPS API**.

---

## Tech Stack
- **Backend:** Python, FastAPI, Uvicorn, SQLAlchemy, Pydantic, PyJWT
- **Database:** PostgreSQL (Neon) with SQLite fallback (`sqlite:///./site.db`)
- **Email:** Brevo Transactional Email HTTPS API
- **Frontend:** Vanilla JS, Tailwind CSS, `Space Grotesk` + `Inter`
- **Hosting:** Render

---

## Environment Variables
| Variable | Required | Description |
| :--- | :---: | :--- |
| `SECRET_KEY` | Yes | Random string for signing JWT tokens |
| `DATABASE_URL` | No | PostgreSQL URI (defaults to `sqlite:///./site.db`) |
| `BREVO_API_KEY` | For OTP | Brevo API key (`xkeysib-...`) |
| `SENDER_EMAIL` | For OTP | Verified sender email in Brevo |

---

## Local Run
```bash
pip install -r requirements.txt
uvicorn main:app --reload --host 0.0.0.0
```

Open http://localhost:8000 (phones on the same Wi-Fi: http://<your-pc-ip>:8000).

## Known Limitations & Roadmap
- **Ephemeral file uploads on Render Free Tier** - Uploaded receipts and documents stored on local disk are cleared when the container restarts. Planned fix: migrate uploads to persistent cloud storage (Cloudinary / Cloudflare R2).

- **Cold-start delay** - The free-tier instance sleeps after inactivity (~30–50s wake time on first load).

- **Planned features** - One-click CSV/PDF ledger export from the History tab and a project budget target with a live progress bar.
