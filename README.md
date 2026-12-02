# Threat Intelligence LLM Flow

An automated threat intelligence pipeline for developing red team threat profiles from either local intelligence reports or web-based research. It identifies threat actors, consolidates vendor-specific aliases, analyzes their operational history and capabilities, extracts adversary TTPs, and maps observed activity to MITRE ATT&CK. The resulting reports provide actionable intelligence to support adversary emulation planning.

Both workflows are built with CrewAI and support configurable LLM providers. Model selection, API credentials, input sources, and output paths are controlled through environment variables rather than hardcoded values. Reports are generated and saved automatically.

## `threat_intel_flow.py`

Processes supplied threat intelligence reports to develop a consolidated threat profile for red team planning. The threat actor is identified directly from the reports, including the reconciliation of aliases used by different security vendors. Each report is independently summarized before the findings are consolidated into an analysis covering the actor's background, technical capabilities, tools and malware, and observed TTPs. The extracted behaviors are mapped to MITRE ATT&CK and compiled into a six-section report covering the executive summary, background, capabilities, tools and malware, ATT&CK mapping, and adversary emulation guidance. The report is printed to the terminal and saved as `<actor>_threat_profile.md`.

### Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install crewai pypdf

# The model to use, as a CrewAI model string
export LLM_MODEL="anthropic/claude-sonnet-4-5"
export LLM_API_KEY="sk-..."

# Only for an OpenAI-compatible endpoint (LiteLLM proxy, OpenRouter, vLLM, Ollama).
# With this set, write the model name exactly as the endpoint lists it.
export LLM_BASE_URL="https://your-proxy.example.com"
```

### Usage

```bash
# One variable per report. Continue the numbering as far as needed (FILE100_PATH and beyond).
export FILE_PATH="/path/to/report1.pdf"
export FILE2_PATH="/path/to/report2.pdf"
export FILE3_PATH="/path/to/report3.pdf"

# A variable can also point to a folder. Every PDF, TXT, and MD file inside it is used.
export FILE4_PATH="/path/to/folder-of-reports"

# Optional
export OUTPUT_PATH="profile.md"    # default: <actor>_threat_profile.md
export CONCURRENCY=4               # reports summarized at the same time
export MAX_CHARS=400000            # character cap per report before truncation

python threat_intel_flow.py
```

### How it works

| Phase | Method | What happens |
| --- | --- | --- |
| 1 | `discover_reports` | The script collects every `FILEn_PATH` variable, expands folders, drops duplicates, and keeps the PDF, TXT, and MD files. No LLM is involved in this phase. |
| 2 | `summarize_reports` | One crew per report runs in parallel, up to the `CONCURRENCY` limit. Each has a Threat Intelligence Researcher agent that reads the file with the custom `ReportReaderTool` and summarizes the adversary and its TTPs. Memory is off, so every report gets a fresh context. |
| 3 | `analyze_and_report` | A crew of four agents runs in sequence on the combined summaries: the Attribution Analyst identifies the actor and builds its background, the Extractor lists technical observations, the Mapper maps them to MITRE ATT&CK, and the Writer compiles the report. |

---

## `threat_intel_flow_web.py`

Conducts threat intelligence research using Tavily, requiring only the name of the threat actor being investigated. Four parallel research tasks cover actor background, security vendor reporting, MITRE ATT&CK, and associated tools and malware. Relevant sources are extracted and their findings consolidated into the same analysis pipeline used for local intelligence processing. The resulting threat profile includes the six core sections, along with a list of source URLs for further investigation and validation. The report is printed to the terminal and saved as `<actor>_threat_profile_web.md`.

### Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install crewai crewai-tools tavily-python

# The model to use, as a CrewAI model string
export LLM_MODEL="anthropic/claude-sonnet-4-5"
export LLM_API_KEY="sk-..."

# Only for an OpenAI-compatible endpoint (LiteLLM proxy, OpenRouter, vLLM, Ollama).
# With this set, write the model name exactly as the endpoint lists it.
export LLM_BASE_URL="https://your-proxy.example.com"

# Web search and page extraction, from https://tavily.com
export TAVILY_API_KEY="tvly-..."
```

### Usage

```bash
export THREAT_ACTOR="Scattered Spider"

# Optional
export OUTPUT_PATH="profile.md"    # default: <actor>_threat_profile_web.md
export CONCURRENCY=4               # search crews running at the same time

python threat_intel_flow_web.py
```

### How it works

| Phase | Method | What happens |
| --- | --- | --- |
| 1 | `search_web_parallel` | One crew per topic in `SEARCH_TOPICS` runs in parallel, with the actor's name filled into each query. Each has a Threat Intelligence Researcher agent with `TavilySearchTool` and `TavilyExtractorTool`. It runs the search, extracts the full content of the 2 to 3 most relevant URLs, summarizes the findings, and records the URLs it used. Memory is off, so every topic gets a fresh context. |
| 2 | `analyze_and_report` | A crew of four agents runs in sequence on the combined research: the Attribution Analyst builds the actor's background, the Extractor lists technical observations, the Mapper maps them to MITRE ATT&CK, and the Writer compiles the report.
