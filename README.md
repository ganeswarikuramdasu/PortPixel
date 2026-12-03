# 🎨 PortPixel – Create. Customize. Showcase.

**PortPixel** is a portfolio website generator that helps users create multiple professional portfolios with different designs and layouts. Instead of building a portfolio from scratch, users can choose a template, customize their content, and create portfolios that showcase their skills, projects, experience, and achievements.

Build your professional identity, one pixel at a time.

---

## 🚀 Project Overview

PortPixel is designed to make portfolio creation simple, flexible, and accessible.

Whether you are a student, developer, designer, freelancer, or working professional, PortPixel helps you build portfolios that represent your personality and professional journey.

Unlike traditional portfolio builders, PortPixel focuses on allowing users to create multiple portfolios with different templates and visual styles.

## ✨ Key Features

- **Multiple Portfolios:** Create and manage multiple portfolios.
- **Multiple Templates:** Choose from different portfolio designs and layouts.
- **Customization:** Personalize portfolio content, sections, and appearance.
- **Professional Designs:** Create visually appealing portfolios for different career paths.
- **Project Showcase:** Present projects, technical skills, and achievements.
- **Responsive Interface:** Access the portfolio builder through a web interface.
- **Easy Portfolio Creation:** Build a professional online presence without designing everything from scratch.

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| FastAPI | Backend framework |
| HTML5 | Web structure |
| CSS3 | Styling and layouts |
| JavaScript | Frontend interactions |
| Docker | Containerization |

## 📁 Project Structure

```text
PortPixel/
│
├── main.py
├── requirements.txt
├── Dockerfile
├── compose.yaml
├── .dockerignore
├── .gitignore
├── README.md
│
└── static/
    ├── index.html
    └── studio.css
```

## ⚙️ Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/ganeswarikuramdasu/PortPixel.git
```

### 2. Navigate to the Project

```bash
cd PortPixel
```

### 3. Create a Virtual Environment

```bash
python -m venv .venv
```

### 4. Activate the Virtual Environment

**Windows:**

```bash
.venv\Scripts\activate
```

**Linux / macOS:**

```bash
source .venv/bin/activate
```

### 5. Install Dependencies

```bash
pip install -r requirements.txt
```

### 6. Run the Application

```bash
python -m uvicorn main:app --reload
```

### 7. Open in Browser

```text
http://127.0.0.1:8000
```

## 🐳 Run Using Docker

If Docker is installed, you can use:

```bash
docker compose up --build
```

## 🎯 Project Goals

PortPixel aims to:

- Simplify professional portfolio creation.
- Provide multiple creative portfolio templates.
- Allow users to maintain different portfolios for different purposes.
- Help students and professionals showcase their abilities.
- Make portfolio building accessible without requiring extensive coding or design knowledge.

## 🚀 Deployment

### Render
- Includes `render.yaml` and `Procfile` for Render deployment.
- **Build command:** `pip install -r requirements.txt`
- **Start command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
- Set environment variables in Render:
  - `DATABASE_URL` - recommended managed Postgres URL for persistent data
  - `PUBLIC_BASE_URL` - your public HTTPS Render URL (used for email verification links)
  - `BREVO_API_KEY`, `BREVO_SENDER_EMAIL` - for email verification
  - `OPENAI_API_KEY`, `AI_MODEL` - optional AI features
- SQLite without a persistent disk is ephemeral on Render. Use Postgres for production.

### Vercel
- Includes `vercel.json` and `api/index.py` for Vercel Python deployment.
- Set environment variables in Vercel:
  - `DATABASE_URL` - recommended external managed Postgres URL
  - `PUBLIC_BASE_URL` - your public HTTPS Vercel URL
  - `BREVO_API_KEY`, `BREVO_SENDER_EMAIL` - for email verification
  - `OPENAI_API_KEY`, `AI_MODEL` - optional AI features
- Vercel serverless filesystem is ephemeral/read-only. Do not rely on default local SQLite for persistent data; configure `DATABASE_URL`.

## 🔮 Future Enhancements

- AI-powered portfolio generation.
- AI-assisted content suggestions.
- More industry-specific portfolio templates.
- Advanced customization options.
- Portfolio preview and publishing.
- Custom portfolio URLs.
- Export portfolios as PDF.
- Portfolio analytics and visitor insights.

## 👩‍💻 Developer

**Ganeswari Kuramdasu**

B.Tech – Artificial Intelligence and Machine Learning

Interested in Java Backend Development, Artificial Intelligence, Machine Learning, and building practical software products.

## 📌 Repository

GitHub: https://github.com/ganeswarikuramdasu/PortPixel

---

<p align="center">
  <b>PortPixel – Every Pixel Builds Your Professional Identity.</b>
</p>

<p align="center">
  Create. Customize. Showcase. 🚀
</p>
