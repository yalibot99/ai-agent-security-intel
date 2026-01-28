# AI Agent Security Intelligence Platform

Real-time monitoring of security discussions for AI agents across X, HN, Reddit, blogs, and GitHub.

## 🚀 Features

- **📊 Severity Scoring** - Automated Critical/High/Medium/Low ratings
- **📰 Multi-Source Aggregation** - X, HN, Reddit, security blogs, GitHub
- **🚨 Top Security Concerns** - Ranked issues with mitigations
- **💡 Actionable Recommendations** - Practical security advice
- **📈 Interactive Dashboard** - Charts, statistics, and filtering
- **🗄️ Database-Backed** - SQLite with full history tracking

## 🛠️ Tech Stack

- **Backend:** Flask, SQLite, SQLAlchemy
- **Frontend:** Chart.js, vanilla JS
- **APIs:** Brave Search, HN Algolia, Pushshift, RSS
- **Testing:** pytest, coverage

## 📁 Project Structure

```
ai-agent-security-intel/
├── app.py                    # Flask dashboard server
├── security_intel.py         # Intelligence gathering engine
├── database.py               # Database models and utilities
├── models.py                 # SQLAlchemy models
├── requirements.txt          # Python dependencies
├── tests/
│   ├── test_models.py        # Database model tests
│   ├── test_intel.py         # Intelligence gathering tests
│   └── test_api.py           # API endpoint tests
├── static/
│   └── data/                 # Static data files
├── templates/
│   └── dashboard.html        # Dashboard UI
└── README.md
```

## 🏃 Quick Start

```bash
# Clone and setup
git clone https://github.com/yourusername/ai-agent-security-intel.git
cd ai-agent-security-intel

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Initialize database
python database.py

# Run intelligence gathering
python security_intel.py

# Start dashboard
python app.py

# Open http://localhost:5000
```

## 📡 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Main dashboard |
| `/api/discussions` | GET | List all discussions |
| `/api/discussions/<id>` | GET | Single discussion |
| `/api/issues` | GET | Top security issues |
| `/api/summary` | GET | Dashboard summary stats |
| `/api/refresh` | POST | Trigger new scan |
| `/api/health` | GET | Health check |

## 🔧 Configuration

Create `.env` file:

```env
# Optional: Brave Search API for X/Twitter search
BRAVE_API_KEY=your_key

# Optional: Custom user agent
USER_AGENT=SecurityIntelBot/1.0
```

## 🧪 Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=. --cov-report=html

# Open coverage report
open htmlcov/index.html
```

## 📊 Severity Scoring

| Severity | Score | Examples |
|----------|-------|----------|
| Critical | 100 | RCE, root, unauthenticated, crypto theft |
| High | 75 | Exposed, vulnerability, exploit, RCE |
| Medium | 50 | Concern, risk, recommend |
| Low | 25 | Tips, guide, setup |

## 🎓 Use Cases

- **Security Awareness** - Monitor AI agent security discussions
- **Threat Intelligence** - Track emerging vulnerabilities
- **Vulnerability Management** - Prioritize remediation
- **Portfolio Project** - Demonstrate full-stack skills

## 📝 License

MIT License - See LICENSE file for details.
