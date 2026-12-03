# 🛡️ Athena AI
### AI-Powered Phishing Detection & Cybersecurity Analysis Platform

Athena AI is an intelligent cybersecurity platform designed to detect, analyze, and explain phishing attempts using Artificial Intelligence, Natural Language Processing, and cybersecurity analysis techniques.

The platform combines traditional security mechanisms with AI-powered analysis to help identify suspicious emails, malicious URLs, and potentially harmful documents.

---

## 🚀 Application Preview

### Landing Page

![Athena AI Landing Page](docs/screenshots/landing-page.png)

### Security Dashboard

![Athena AI Dashboard](docs/screenshots/dashboard.png)

---

## ✨ Key Features

- **Email Analysis:** Detect phishing indicators and suspicious language patterns.
- **URL Analysis:** Analyze URLs and identify potentially malicious characteristics.
- **PDF Analysis:** Extract and analyze text from PDF documents.
- **Image Analysis:** OCR-based text extraction and phishing analysis.
- **AI-Powered Detection:** Leverage locally hosted Large Language Models.
- **Risk Scoring:** Evaluate security indicators and estimate risk levels.
- **RAG Knowledge Base:** Retrieve relevant cybersecurity knowledge to enrich analysis.
- **Threat Intelligence:** Designed to support IOC enrichment and external threat intelligence sources.
- **Security Dashboard:** Visualize analysis results and investigation statistics.
- **Prompt Injection Protection:** Evaluate resistance to malicious instructions embedded in submitted content.

*Feature availability depends on the implemented modules and integrations.*

---

## 🏗️ System Architecture

Athena AI follows a modular architecture separating the frontend, backend, AI processing, and data storage.

```mermaid
flowchart TD
    A[React Frontend] --> B[FastAPI Backend]
    B --> C[Input Validation]
    C --> D[Content Extraction]
    D --> E[LangGraph Workflow]
    E --> F[Security Analysis]
    E --> G[RAG Knowledge Base]
    E --> H[Ollama / Qwen]
    F --> I[Risk Scoring]
    G --> I
    H --> I
    I --> J[Analysis Results]
    J --> K[SQLite Database]
    J --> A
```

---

## 🧰 Technologies

| Component | Technologies |
|---|---|
| Frontend | React, JavaScript, Vite |
| Backend | Python, FastAPI |
| AI Orchestration | LangChain, LangGraph |
| Language Models | Ollama, Qwen |
| Database | SQLite |
| Knowledge Retrieval | RAG, Vector Embeddings |
| Document Processing | PDF Extraction, OCR |
| Security | Phishing Detection, IOC Analysis |

---

## ⚙️ Installation

### Prerequisites

- Python 3.10+
- Node.js and npm
- Ollama
- Git

### 1. Clone the repository

```bash
git clone https://github.com/IhebIbnelouafi/athena_ai.git
cd athena_ai
```

### 2. Backend setup

```bash
cd backend

python3 -m venv venv
source venv/bin/activate

pip install -r requirements.txt
```

### 3. Start Ollama

Install Ollama if it is not already installed.

Pull the model configured in your project:

```bash
ollama pull qwen2.5:3b
```

Start Ollama:

```bash
ollama serve
```

### 4. Start FastAPI

From the backend directory:

```bash
uvicorn app.main:app --reload
```

Backend API:

```text
http://127.0.0.1:8000
```

### 5. Frontend setup

Open another terminal:

```bash
cd frontend

npm install
npm run dev
```

Frontend:

```text
http://localhost:5173
```

---

## 📂 Project Structure

```text
athena_ai/
│
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── store.py
│   │   ├── extractors.py
│   │   ├── llm.py
│   │   ├── schemas.py
│   │   └── graph.py
│   │
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   ├── public/
│   └── package.json
│
├── docs/
│   └── screenshots/
│       ├── landing-page.png
│       └── dashboard.png
│
├── .gitignore
└── README.md
```

*Adapt the structure to match the actual repository.*

---

## 🔐 Security Considerations

- Validate uploaded files and enforce size limits.
- Treat submitted content as untrusted input.
- Protect the LLM workflow against prompt injection.
- Avoid exposing API keys and sensitive configuration.
- Use isolated environments when analyzing potentially malicious content.

---

## 👨‍💻 Author

**Iheb Ibnelouafi**

Cybersecurity & IT Systems

- GitHub: [@IhebIbnelouafi](https://github.com/IhebIbnelouafi)
- Portfolio: [Personal Portfolio](https://iheb-ibnelouafi-portofolio.vercel.app/)

---

## 📌 Project

Athena AI — AI-assisted cybersecurity and phishing detection.

**Built with Python, React, FastAPI and Artificial Intelligence.**# athena_ai
Phishing dectection using ai
