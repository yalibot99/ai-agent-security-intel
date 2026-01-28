# AI Agent Security Intelligence Platform 🛡️

Real-time security intelligence monitoring for AI agents across X, HN, Reddit, blogs, and GitHub.

## 🚀 Quick Deploy to Render

### One-Click Deploy
[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/yalibot99/ai-agent-security-intel)

### Manual Deploy
1. Go to https://dashboard.render.com
2. New → Web Service
3. Connect: https://github.com/yalibot99/ai-agent-security-intel
4. Build: `pip install -r requirements.txt`
5. Start: `gunicorn app:app --bind 0.0.0.0:$PORT`
6. Create Web Service

## 🏃 Local Development

```bash
git clone https://github.com/yalibot99/ai-agent-security-intel.git
cd ai-agent-security-intel
pip install -r requirements.txt
python database.py  # Init DB
python app.py       # Start dashboard
# Open http://localhost:5000
```

## 📁 Project Structure

```
ai-agent-security-intel/
├── app.py              # Flask dashboard + API
├── database.py         # DB initialization
├── models.py           # SQLAlchemy models
├── security_intel.py   # Intelligence gathering
├── requirements.txt    # Dependencies
├── render.yaml         # Render config
├── Dockerfile          # Docker
├── templates/
│   └── dashboard.html  # Dashboard UI
└── tests/
    ├── test_models.py # 15 model tests
    └── test_intel.py  # 12 intel tests
```

## 📡 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Main dashboard |
| `/api/health` | GET | Health check |
| `/api/summary` | GET | Dashboard summary |
| `/api/discussions` | GET | List discussions |
| `/api/issues` | GET | Security issues |
| `/api/refresh` | POST | Trigger scan |
| `/api/scan-history` | GET | Scan history |
| `/api/export` | GET | Export data |

## 🧪 Testing

```bash
pytest tests/ -v  # 27 passing tests
```

## 🎓 Use Cases

- Monitor AI agent security discussions
- Track emerging vulnerabilities  
- Portfolio project for job search
- Demonstrate full-stack skills

## 📝 License

MIT License

---

Built for the Israeli cybersecurity community 🦾
