# PortPixel
One account. Infinite portfolios.

## Windows quick start (no Docker needed)
Open CMD in this folder. Python 3.11+ required.
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn main:app --reload
```
Open http://localhost:8000. API docs: http://localhost:8000/docs.
SQLite is created automatically. For PostgreSQL use `docker compose up --build` or set DATABASE_URL to a SQLAlchemy PostgreSQL URL. Docker credentials are local-development only.

## AI
Before starting the server, optionally run `set OPENAI_API_KEY=your_key` in CMD. AI generation sends the entered prompt/resume text to the configured OpenAI API; obtain consent before submitting private information. API charges may apply. AI_MODEL optionally selects the model. Without a key, manual creation works.

## Features
Account registration/login, hashed passwords and expiring sessions, owner-scoped CRUD, unlimited site count, 60 template variants (six layout families and ten palettes), blank canvas, prompt or pasted resume text generation, section editing and ordering, responsive preview, published snapshots, public URLs, page-view counts, duplication, revision history and standalone HTML export. Published sites do not change until republished.

## Scope and limitations
Runnable MVP, not production-ready. Frontend is vanilla JavaScript/CSS served by FastAPI, not React/Tailwind. No drag-and-drop, PDF resume parsing, custom domain provisioning, contact form delivery, media uploads, Redis/Celery, OAuth, billing or advanced analytics. Before public deployment add HTTPS, rate limits, email verification, password reset, secure cookie sessions, migrations, backups, resource quotas and security review. Public URLs use the hosting origin. No external deployment is included. AI provider and PostgreSQL deployment require separate configuration and testing.

## V2
Use My profile to save your details, then New portfolio to select a role and generate personalized previews. Uncheck AI to reuse profile facts without a key. AI requires OPENAI_API_KEY. Deploy independently from the editor using your own Vercel access token and an unused project name; check status until READY. External deployment is separate from local publish/unpublish; remove external deployments in Vercel itself. Tokens are not persisted. Use HTTPS in production. HTML export is standalone. External deployment and AI require live credentials and have not been integration-tested. Existing SQLite database can be copied from V1 after backup. This version retains vanilla JavaScript, six layout families and ten palettes; it does not implement custom domain management, drag/drop, resume file parsing or media storage.

## V3 visual redesign
New public landing page, separate sign-in and registration screens, dark workspace sidebar, overview metrics, actual sample template previews, and consistent studio styling. The sample portfolio is fictional. The AI option defaults to off so profile-based generation works without credentials. External publishing remains separate from local publishing. Existing V2 database can be copied after backup with the server stopped. V3 retains the V2 backend and limitations. Local API smoke tests and JavaScript syntax checks passed; browser visual and live provider tests were not performed.

## V4 profile editor
Add predefined or custom sections, repeatable entries, custom fields and HTTP(S) links. Use arrow buttons to reorder and Show/Hide to control inclusion. Changes auto-save after a short delay; use Save profile before leaving. Older flat profile fields are migrated when opening the profile editor. Structured entries can also be edited per portfolio. Password visibility is available on both authentication screens. AI preserves structured entries and personalizes the summary; automatic ranking of structured entries is not implemented. Existing external deployment requirements remain unchanged.

## V5
Dedicated professional links in master profile and portfolio editor; eye-icon password toggle. Links are rendered in portfolio headers with compact text marks.

## V6 professional identity
Master Profile and website editor support optional headline, tagline, email, phone, location, specialization, career objective, availability, personal website, photo and resume, plus custom fields and per-field visibility. Email and phone are hidden by default. Photo and PDF attachments are embedded as data URLs (2 MB per file in the UI); use public URLs for larger files. Existing legacy Contact text remains separate and public when its section is enabled. Hidden personal fields are omitted from newly personalized portfolios. Browser and live deployment testing remain necessary.

## V7 email verification (Windows CMD)
Set `BREVO_API_KEY`, `BREVO_SENDER_EMAIL` (verified Brevo sender), and `PUBLIC_BASE_URL` (local http://localhost:8000 or deployed HTTPS URL) using `set NAME=value` before starting the server. Do not commit secrets. New and existing accounts must verify email before receiving a session. Verification links expire after 30 minutes; signing in with correct credentials resends after a 60-second cooldown. Passwords for new accounts require 12 characters, uppercase, lowercase, digit and symbol. For local personal test data run `python seed_profile.py` before starting the server, choose a fresh password at the prompt, and verify the email. The seed contains personal information and is ignored by Git; do not publish it. No live Brevo delivery has been tested.
