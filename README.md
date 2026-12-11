# Tech Briefing (ADHD-Friendly Cyber & Infra Digest)

A lightweight, self-hosted Docker service that fetches cybersecurity, vulnerability, and infrastructure news from 5 curated sources, deduplicates articles in SQLite, summarizes them using a local **Ollama** model, and emails an ultra-scannable HTML + plain-text digest at **08:00** and **13:00** daily.

## Features
- **Designed for fast scanning (ADHD-friendly):**
  - Subject line tells you urgency before opening (`🔴 Act · 🟠 Watch · 🔵 FYI`).
  - **15-Second Scan (TL;DR)** box at the top with a 1-sentence mood check + 3 short bullets.
  - Strictly **5–7 color-coded story cards** sorted by severity — each with a punchy headline, *What happened*, *Why it matters*, a 3–7 word takeaway, and a direct source link.
- **No repeats:** Tracks sent articles in SQLite (`data/state.sqlite`) so the afternoon edition never repeats morning stories.
- **100% self-hosted & £0 API cost:** Uses local Ollama (`gemma4:latest` with automatic fallback to `llama3.1:8b`, and an offline extractive fallback if Ollama is unreachable).
- **Easy to customize:** Edit `feeds.json` anytime without rebuilding the container.

## Default Sources (`feeds.json`)
1. **BleepingComputer** — breaches, malware, zero-days, patches
2. **The Hacker News** — cybersecurity & newly disclosed vulnerabilities
3. **CISA Advisories & KEV** — official advisories + Known Exploited Vulnerabilities catalog
4. **The Register** — security, systems, and infrastructure news
5. **Ars Technica** — tech & infrastructure deep dives

## Quick Start

1. Clone the repo and create your `.env`:
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
2. Edit `.env` with your `OLLAMA_URL` and Gmail SMTP credentials (use a [Google App Password](https://myaccount.google.com/apppasswords)).
3. Build and start the container:
   ```bash
   docker compose up -d --build
   ```
4. Test it immediately:
   ```bash
   # Preview in terminal (no email sent, no state modified)
   docker exec tech-briefing python3 /app/briefing.py --dry-run

   # Send a live test email right now
   docker exec tech-briefing python3 /app/briefing.py --now --no-mark
   ```

## Configuration
- **Schedule:** Set `SCHEDULE_TIMES=08:00,13:00` and `TZ=Europe/London` in `.env`.
- **Sources & keywords:** Edit `feeds.json` (bind-mounted read-only into `/app/feeds.json`).
- **Logs:** `docker logs -f tech-briefing`
