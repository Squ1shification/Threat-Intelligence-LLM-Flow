# Threat Intelligence LLM Flow

An automated threat intelligence pipeline for developing detailed red team threat profiles from local intelligence reports or web-based research. It identifies threat actors, reconciles vendor-specific aliases, analyzes their operational history and capabilities, extracts adversary tactics, techniques, and procedures (TTPs), and maps observed activity to MITRE ATT&CK.

The resulting reports provide a structured intelligence foundation for red team operations, threat-informed assessments, and adversary emulation exercises.

Built with CrewAI, the workflows support configurable LLM providers and are designed to operate without hardcoded assumptions about threat actors, models, input sources, or output locations. Configuration is handled entirely through environment variables, and reports are generated and saved automatically.

## Workflows

The project includes two complementary workflows, each designed for a different intelligence collection approach.

### 1. `threat_intel_flow.py`

Processes threat intelligence reports supplied as PDF, TXT, or Markdown files and develops a consolidated threat profile from their contents.

The workflow does not require a predefined threat actor. It analyzes the supplied reports, identifies the adversary, and reconciles aliases used by different security vendors to establish a consolidated profile.

Each report is independently summarized before the findings are passed to a multi-agent analysis pipeline. The resulting intelligence is organized into six sections:

1. **Executive Summary:** Overview of the threat actor, its objectives, and operational significance.
2. **Background:** Attribution, aliases, history, motivations, and known targeting patterns.
3. **Capabilities:** Operational sophistication, access methods, infrastructure, and demonstrated capabilities.
4. **Tools and Malware:** Custom tooling, publicly available utilities, malware families, and supporting infrastructure.
5. **MITRE ATT&CK Mapping:** Identified adversary techniques and their corresponding ATT&CK classifications.
6. **Adversary Emulation Guidance:** Actionable recommendations for reproducing observed adversary behavior in authorized red team environments.

The report is printed to the terminal and saved as `<actor>_threat_profile.md` by default.

#### Installation

```bash
python3 -m venv venv
source venv/bin/activate

pip install crewai pypdf
```

#### Configuration

Configure the LLM provider and credentials through environment variables.

```bash
# CrewAI model identifier
export LLM_MODEL="anthropic/claude-sonnet-4-5"
export LLM_API_KEY="sk-..."
```

For OpenAI-compatible endpoints such as LiteLLM proxies, OpenRouter, vLLM, or Ollama:

```bash
export LLM_BASE_URL="https://your-proxy.example.com"
```

When using a custom endpoint, specify the model identifier exactly as it is exposed by that endpoint.

#### Input Sources

Supply intelligence reports using numbered environment variables. Each variable can reference an individual report or a directory containing multiple reports.

```bash
# Individual reports
export FILE_PATH="/path/to/report1.pdf"
export FILE2_PATH="/path/to/report2.pdf"
export FILE3_PATH="/path/to/report3.pdf"

# Directory containing intelligence reports
export FILE4_PATH="/path/to/reports"
```

Directories are recursively expanded, and supported files are collected automatically. Accepted formats are PDF, TXT, and Markdown.

Additional reports can be supplied using `FILE5_PATH`, `FILE6_PATH`, and so on, without a predefined upper limit.

#### Optional Configuration

```bash
# Custom report destination
export OUTPUT_PATH="profile.md"

# Maximum number of reports processed concurrently
export CONCURRENCY=4

# Maximum characters processed per report before truncation
export MAX_CHARS=400000
```

#### Execution

```bash
python threat_intel_flow.py
```

No command-line arguments are required. The workflow discovers its inputs, processes the reports, and generates the resulting threat profile automatically.

#### Processing Pipeline

| Phase | Method               | Description                                                                                                                                                                                                                                                  |
| ----- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 1     | `discover_reports`   | Collects all configured `FILEn_PATH` variables, recursively expands directories, removes duplicate files, and filters supported formats. No LLM processing occurs during discovery.                                                                          |
| 2     | `summarize_reports`  | Creates an independent research crew for each report. A Threat Intelligence Researcher uses the custom `ReportReaderTool` to extract and summarize the adversary's background and TTPs. Reports are processed concurrently, subject to the configured limit. |
| 3     | `analyze_and_report` | Passes the combined intelligence to four specialized agents operating sequentially: Attribution Analyst, Technical Extractor, ATT&CK Mapper, and Report Writer.                                                                                              |

Each report is processed with a fresh agent context, with CrewAI memory disabled to prevent information from one report carrying over into another report's analysis.

---

### 2. `threat_intel_flow_web.py`

Conducts threat intelligence research directly from the web using Tavily. Instead of supplying local reports, you provide a threat actor's name, and the workflow handles intelligence collection, extraction, analysis, and report generation.

Research is divided into four parallel collection areas:

- **Actor Overview:** Background, attribution, motivations, and operational history.
- **Security Vendor Reporting:** Intelligence published by security vendors and research organizations.
- **MITRE ATT&CK:** Documented techniques, procedures, and adversary behavior.
- **Tools and Malware:** Associated malware families, offensive tooling, and operational infrastructure.

Each research crew uses Tavily to search for relevant sources, extract the full content of the most relevant pages, summarize its findings, and record the URLs used.

The collected intelligence is then passed through the same four-agent analysis pipeline used by the local workflow. The resulting report follows the same six-section structure, with an additional section documenting the source URLs.

The report is printed to the terminal and saved as `<actor>_threat_profile_web.md` by default.

#### Installation

```bash
python3 -m venv venv
source venv/bin/activate

pip install crewai crewai-tools tavily-python
```

#### Configuration

Configure the LLM provider and credentials:

```bash
export LLM_MODEL="anthropic/claude-sonnet-4-5"
export LLM_API_KEY="sk-..."
```

For OpenAI-compatible endpoints:

```bash
export LLM_BASE_URL="https://your-proxy.example.com"
```

Configure Tavily for web search and content extraction. API credentials are available at [https://tavily.com](https://tavily.com).

```bash
export TAVILY_API_KEY="tvly-..."
```

#### Research Target

Specify the threat actor to investigate:

```bash
export THREAT_ACTOR="Scattered Spider"
```

#### Optional Configuration

```bash
# Custom report destination
export OUTPUT_PATH="profile.md"

# Maximum number of research crews running concurrently
export CONCURRENCY=4
```

#### Execution

```bash
python threat_intel_flow_web.py
```

The workflow automatically performs the research and generates the threat profile. No command-line arguments are required.

#### Processing Pipeline

| Phase | Method                | Description                                                                                                                                                                                                                                                                         |
| ----- | --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1     | `search_web_parallel` | Creates four independent research crews based on the configured search topics. Each crew uses `TavilySearchTool` and `TavilyExtractorTool` to locate relevant intelligence, extract the content of the two to three most relevant URLs, summarize findings, and record source URLs. |
| 2     | `analyze_and_report`  | Consolidates the collected research and passes it through four specialized agents: Attribution Analyst, Technical Extractor, ATT&CK Mapper, and Report Writer.                                                                                                                      |

Research crews operate independently with CrewAI memory disabled, preventing unrelated search topics from sharing agent context.



### Agent Responsibilities

| Agent               | Responsibility                                                                                                             |
| ------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Attribution Analyst | Identifies the threat actor, reconciles aliases, and establishes its background and operational history.                   |
| Technical Extractor | Extracts technical observations, tooling, malware, infrastructure, and adversary behavior from the collected intelligence. |
| ATT&CK Mapper       | Maps documented adversary behavior to the corresponding MITRE ATT&CK techniques and identifiers.                           |
| Report Writer       | Consolidates the analysis into a structured threat profile with actionable adversary emulation guidance.                   |

## Configuration Reference

All configuration is supplied through exported environment variables. Neither workflow requires command-line arguments or hardcoded configuration values.

| Variable         | Workflow | Required | Description                                          |
| ---------------- | -------- | -------- | ---------------------------------------------------- |
| `LLM_MODEL`      | Both     | Yes      | CrewAI model identifier.                             |
| `LLM_API_KEY`    | Both     | Yes      | API key for the selected LLM provider.               |
| `LLM_BASE_URL`   | Both     | No       | Custom OpenAI-compatible API endpoint.               |
| `OUTPUT_PATH`    | Both     | No       | Custom destination for the generated report.         |
| `CONCURRENCY`    | Both     | No       | Maximum number of parallel report or research tasks. |
| `FILE_PATH`      | Local    | Yes      | First intelligence report or directory.              |
| `FILEn_PATH`     | Local    | No       | Additional intelligence reports or directories.      |
| `MAX_CHARS`      | Local    | No       | Maximum number of characters processed per report.   |
| `THREAT_ACTOR`   | Web      | Yes      | Threat actor selected for web-based research.        |
| `TAVILY_API_KEY` | Web      | Yes      | Tavily API key for intelligence collection.          |

## Limitations and Considerations

**Local Intelligence Analysis**

- Supply reports covering one primary threat actor per execution. If reports cover multiple actors, the actor receiving the most coverage becomes the subject of the profile.
- Scanned PDFs without an extractable text layer are not supported directly. Apply OCR before processing.
- Reports exceeding `MAX_CHARS` are truncated before analysis. Models with smaller context windows may encounter limitations even when reports are below this threshold.
- Previously exported `FILEn_PATH` variables remain available in the current shell session and will be included in subsequent executions. Use `unset` or a fresh terminal session when switching threat actors.
- ATT&CK technique identifiers are generated by the LLM. Uncertain mappings are marked `(verify)`, but all identifiers should be validated against the official [MITRE ATT&CK knowledge base](https://attack.mitre.org).

**Web-Based Intelligence Collection**

- Research quality depends on the availability and relevance of indexed sources. Results may differ between executions.
- Obscure, newly identified, or inconsistently named threat actors may have limited available intelligence.
- Threat actors with similar names or overlapping aliases can introduce attribution errors. Verify that collected sources refer to the intended adversary.
- Source URLs are recorded by the model and should be checked against the original publications before relying on individual claims.
- ATT&CK technique identifiers are generated by the LLM. Uncertain mappings are marked `(verify)` and should be validated against [MITRE ATT&CK](https://attack.mitre.org).

**General**

- Output quality depends on the selected model's reasoning and tool-calling capabilities.
- Generated profiles are intelligence-analysis outputs, not independently verified attribution assessments. Validate important findings against primary sources before using them to develop or execute an emulation plan.

## Intended Use

These workflows are designed to support authorized security assessments, threat-informed red team operations, and adversary emulation.

The generated intelligence can be used to inform engagement planning, identify relevant adversary behaviors, select appropriate TTPs for controlled testing, and develop emulation scenarios based on publicly documented threat activity.
