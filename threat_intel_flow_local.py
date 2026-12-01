#!/usr/bin/env python3
"""
Threat Intelligence Flow (CrewAI)

Turns a set of threat intelligence reports into a red team threat profile
for whichever threat actor those reports describe. Nothing about the actor
is hardcoded: the actor is identified from the reports themselves.

Usage (no arguments, everything is exported):
    export LLM_MODEL="anthropic/claude-sonnet-4-5"     # any CrewAI model string
    export LLM_API_KEY="..."                           # or the provider's own key variable
    export LLM_BASE_URL="https://my-proxy.example"     # optional, OpenAI-compatible endpoints only

    export FILE_PATH="/path/to/report1.pdf"
    export FILE2_PATH="/path/to/report2.pdf"
    export FILE3_PATH="/path/to/folder-of-reports"     # folders work too
    ...                                                # FILE100_PATH and beyond

    python threat_intel_flow.py

    The profile is saved automatically as <actor>_threat_profile.md in the
    current directory.

Optional settings:
    OUTPUT_PATH   where to save the profile instead of the default name
    CONCURRENCY   reports summarized at once (default 4)
    MAX_CHARS     character cap per report before truncation (default 400000)

Requirements:
    pip install crewai pypdf
"""

import asyncio
import os
import re
import sys
from datetime import date
from functools import lru_cache
from pathlib import Path
from textwrap import dedent
from typing import List

from pydantic import BaseModel
from crewai import Agent, Crew, LLM, Process, Task
from crewai.flow.flow import Flow, listen, start
from crewai.tools import BaseTool
from pypdf import PdfReader

SUPPORTED_EXTENSIONS = {".pdf", ".txt", ".md"}
NOT_DOCUMENTED = "Not documented in the supplied reports"


# ============================================================
# LLM configuration (environment driven, provider agnostic)
# ============================================================
@lru_cache(maxsize=1)
def get_llm() -> LLM:
    """Build the LLM from exported environment variables.

    LLM_MODEL     required  e.g. "anthropic/claude-sonnet-4-5", "openai/gpt-4o",
                            "ollama/llama3.1"
    LLM_API_KEY   optional  if unset, CrewAI falls back to the provider's own
                            variable (OPENAI_API_KEY, ANTHROPIC_API_KEY, ...)
    LLM_BASE_URL  optional  for OpenAI-compatible endpoints such as a LiteLLM
                            proxy, vLLM, or OpenRouter
    """
    model = os.getenv("LLM_MODEL")
    if not model:
        sys.exit("Error: LLM_MODEL is not set. Example: export LLM_MODEL='openai/gpt-4o'")

    api_key = os.getenv("LLM_API_KEY")
    base_url = os.getenv("LLM_BASE_URL")

    kwargs = {}
    if api_key:
        kwargs["api_key"] = api_key
    if base_url:
        kwargs["base_url"] = base_url.rstrip("/")
        # A custom endpoint speaks the OpenAI API format. Without this prefix
        # CrewAI guesses the provider from the model name and bypasses the endpoint.
        if not model.startswith("openai/"):
            model = f"openai/{model}"

    return LLM(model=model, **kwargs)


# ============================================================
# Report discovery (deterministic, no LLM needed)
# ============================================================
def collect_report_paths(sources: List[str]) -> List[str]:
    """Expand files and directories into a sorted, de-duplicated list of report paths."""
    found = []
    for source in sources:
        path = Path(source).expanduser()
        if path.is_dir():
            found.extend(
                p for p in path.rglob("*")
                if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS
            )
        elif path.is_file():
            if path.suffix.lower() in SUPPORTED_EXTENSIONS:
                found.append(path)
            else:
                print(f"[skip] Unsupported file type: {path}")
        else:
            print(f"[skip] Not found: {path}")
    return sorted({str(p.resolve()) for p in found})


# ============================================================
# Tool: read a report from disk
# ============================================================
class ReportReaderTool(BaseTool):
    name: str = "Read report file"
    description: str = (
        "Reads a threat intelligence report (PDF, TXT, or MD) and returns its text. "
        "Input: the full file path."
    )
    max_chars: int = 400_000

    def _run(self, file_path: str) -> str:
        path = Path(file_path.strip().strip("'\""))
        try:
            if path.suffix.lower() == ".pdf":
                text = self._read_pdf(path)
            else:
                text = path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            return f"Error reading report: {e}"

        if not text.strip():
            return "No text could be extracted from this report."
        if len(text) > self.max_chars:
            text = text[: self.max_chars] + "\n\n[Report truncated at the character limit]"
        return text

    @staticmethod
    def _read_pdf(path: Path) -> str:
        reader = PdfReader(str(path))
        pages = []
        for number, page in enumerate(reader.pages, start=1):
            try:
                pages.append(page.extract_text() or "")
            except Exception:
                pages.append(f"[Page {number} could not be extracted]")
        return "\n".join(pages)


# ============================================================
# Flow state
# ============================================================
class ThreatIntelState(BaseModel):
    """Data passed between the phases of the flow."""
    sources: List[str] = []
    output_path: str = ""
    concurrency: int = 4
    max_chars: int = 400_000

    report_paths: List[str] = []
    report_summaries: List[str] = []
    combined_summaries: str = ""
    threat_actor: str = ""
    final_report: str = ""


def banner(text: str) -> None:
    print("\n" + "=" * 60)
    print(text)
    print("=" * 60)


def parse_actor_name(profile_text: str) -> str:
    """Pull the actor name out of the 'PRIMARY NAME:' line of the actor profile."""
    match = re.search(r"PRIMARY NAME:\s*(.+)", profile_text, flags=re.IGNORECASE)
    name = match.group(1) if match else ""
    name = re.sub(r"[*_`#]", "", name).strip(" .:-")
    return name or "Unidentified Threat Actor"


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "threat_actor"


# ============================================================
# The flow
# ============================================================
class ThreatIntelFlow(Flow[ThreatIntelState]):
    """
    Phase 1: find the report files.
    Phase 2: one fresh crew per report reads and summarizes it, in parallel.
    Phase 3: a four agent crew identifies the actor, extracts technical
             observations, maps them to MITRE ATT&CK, and writes the profile.
    """

    # ---------- Phase 1 ----------
    @start()
    def discover_reports(self):
        banner("PHASE 1: Discovering threat intelligence reports")

        paths = collect_report_paths(self.state.sources)
        if not paths:
            raise SystemExit(
                "Error: no reports found. Supported types: "
                + ", ".join(sorted(SUPPORTED_EXTENSIONS))
            )

        self.state.report_paths = paths
        for path in paths:
            print(f"  - {path}")
        print(f"\nFound {len(paths)} report(s)")

    # ---------- Phase 2 ----------
    @listen(discover_reports)
    async def summarize_reports(self):
        banner("PHASE 2: Summarizing reports in parallel (fresh context per report)")

        reader_tool = ReportReaderTool(max_chars=self.state.max_chars)

        def build_reader_crew() -> Crew:
            researcher = Agent(
                role="Threat Intelligence Researcher",
                goal="Read one threat intelligence report and capture everything it documents about the adversary",
                backstory=dedent("""\
                    You are a threat intelligence researcher who studies intrusion sets of every
                    kind: state-sponsored groups, ransomware crews, and financially motivated
                    actors. You read one report at a time and record what it actually says about
                    who the adversary is and how they operate. You never add outside knowledge
                    and never fill gaps with assumptions."""),
                tools=[reader_tool],
                llm=get_llm(),
                verbose=True,
            )

            read_task = Task(
                description=dedent("""\
                    Read the report at: {report_path}

                    Summarize what this report documents, using only its contents:
                    - Every name the report gives the threat actor or activity cluster, plus any
                      attribution it makes (sponsor, country, motivation) and how confident it is
                    - Targets and objectives (sectors, regions, type of victim)
                    - Campaign timeline and notable dates
                    - Initial access methods, including specific vulnerabilities and CVE IDs
                    - Tools, malware families, and scripts, with what each was used for
                    - Execution, persistence, privilege escalation, and defense evasion techniques
                    - Credential access, discovery, and lateral movement techniques
                    - Collection, command and control, and data exfiltration methods
                    - Impact (encryption, destruction, extortion), if any
                    - Infrastructure and concrete artifacts: file paths, file names, commands,
                      registry keys, domains, IP addresses, hashes

                    Keep specific details exactly as written in the report. If the report does
                    not cover a topic, leave it out rather than guessing."""),
                expected_output="A structured summary of the adversary and their TTPs as documented in this single report",
                agent=researcher,
            )

            return Crew(
                agents=[researcher],
                tasks=[read_task],
                process=Process.sequential,
                verbose=True,
                memory=False,  # nothing carries over between reports
            )

        semaphore = asyncio.Semaphore(max(1, self.state.concurrency))

        async def summarize(path: str) -> str:
            async with semaphore:
                result = await build_reader_crew().kickoff_async(inputs={"report_path": path})
                return str(result)

        results = await asyncio.gather(
            *(summarize(path) for path in self.state.report_paths),
            return_exceptions=True,
        )

        sections = []
        for path, result in zip(self.state.report_paths, results):
            if isinstance(result, Exception):
                print(f"[warn] Failed to summarize {path}: {result}")
                continue
            self.state.report_summaries.append(result)
            sections.append(f"## Source: {Path(path).name}\n{result}")

        if not sections:
            raise SystemExit("Error: every report failed to summarize. Check the LLM settings above.")

        self.state.combined_summaries = "\n\n---\n\n".join(sections)
        banner(f"PHASE 2 COMPLETE: {len(sections)} of {len(self.state.report_paths)} report(s) summarized")

    # ---------- Phase 3 ----------
    @listen(summarize_reports)
    def analyze_and_report(self):
        banner("PHASE 3: Multi-agent analysis (Profiler > Analyst > Mapper > Writer)")
        llm = get_llm()

        # ----- Agents -----
        profiler = Agent(
            role="Threat Actor Attribution Analyst",
            goal="Determine which threat actor the supplied reports describe and build its background profile",
            backstory=dedent("""\
                You are an attribution analyst. Different vendors track the same adversary
                under different names, and you are skilled at recognizing when several reports
                describe one actor. You separate what the reports state from what they merely
                suspect, and you never attribute beyond the evidence in front of you."""),
            llm=llm,
            verbose=True,
        )

        analyst = Agent(
            role="Technical Intelligence Extractor",
            goal="Extract technical indicators and adversary behaviors from threat intelligence summaries",
            backstory=dedent("""\
                You are a technical analyst who pulls actionable detail out of reporting:
                tools, commands, file paths, registry keys, infrastructure, and specific
                behaviors. You leave attribution debates to others and stick to technical
                facts that are present in the source material."""),
            llm=llm,
            verbose=True,
        )

        mapper = Agent(
            role="MITRE ATT&CK Mapping Specialist",
            goal="Map observed adversary behaviors to MITRE ATT&CK Enterprise techniques",
            backstory=dedent("""\
                You are a CTI specialist with deep knowledge of MITRE ATT&CK. Given an
                observation such as 'dumped LSASS memory with a signed admin tool', you map it
                to the most specific technique, for example T1003.001 OS Credential Dumping:
                LSASS Memory. You only map behaviors that were actually observed, and you say
                so when a mapping is uncertain."""),
            llm=llm,
            verbose=True,
        )

        writer = Agent(
            role="Threat Intelligence Report Writer",
            goal="Compile the analysis into a complete threat profile that a red team can plan from",
            backstory=dedent("""\
                You are a senior threat intelligence analyst who writes for red team
                operators. You turn raw analysis into a structured profile they can use to
                plan an adversary emulation engagement. You write only what the analysis
                supports and clearly mark gaps instead of filling them in."""),
            llm=llm,
            verbose=True,
        )

        # ----- Tasks -----
        # {summaries} is filled in from the kickoff inputs below.
        profile_task = Task(
            description=dedent("""\
                These summaries come from threat intelligence reports supplied by the user:

                {summaries}

                Work out which threat actor these reports describe. Use only the summaries.

                Rules:
                - If the reports use different names for the same actor, choose the most
                  widely used name as the primary name and list the rest as aliases.
                - If the reports describe more than one distinct actor, choose the one with
                  the most coverage as primary and list the others under "Other actors".
                - If the reports name no actor, use "Unattributed Activity Cluster".

                The first line of your answer must be exactly:
                PRIMARY NAME: <name>

                Then provide:
                - Aliases (and which report or vendor uses each)
                - Attribution: suspected sponsor or origin, with the confidence the reports express
                - Actor type and motivation (espionage, financial, disruptive, hacktivist)
                - Victimology: sectors, regions, and types of organization targeted
                - Campaign history and timeline
                - Other actors mentioned, if any

                Write "{not_documented}" for anything the summaries do not cover."""),
            expected_output="A 'PRIMARY NAME:' line followed by a concise background profile of the threat actor",
            agent=profiler,
        )

        extraction_task = Task(
            description=dedent("""\
                From these threat intelligence summaries, extract the specific technical details:

                {summaries}

                Extract:
                - Tools and malware (web shells, loaders, RATs, C2 frameworks, living-off-the-land
                  binaries, admin and dual-use utilities, custom scripts)
                - Vulnerabilities exploited, with CVE IDs
                - Techniques observed across the intrusion lifecycle, from reconnaissance and
                  initial access through exfiltration and impact
                - Commands, file paths, file names, registry keys, and other host artifacts
                - Infrastructure details (hosting, domains, IP addresses, C2 channels, staging
                  and exfiltration destinations)

                List each item as a distinct, concise technical observation. Note the source
                report in brackets after each one. Include only what the summaries contain."""),
            expected_output="A bulleted list of technical observations and IOCs, each tagged with its source report",
            agent=analyst,
        )

        mapping_task = Task(
            description=dedent("""\
                Map each technical observation to a MITRE ATT&CK Enterprise technique.

                Format as a markdown table with columns:
                | Observation | Technique ID | Technique Name | Tactic |

                Example row:
                | Dumped LSASS memory with a signed admin tool | T1003.001 | OS Credential Dumping: LSASS Memory | Credential Access |

                Guidelines:
                - Use the most specific sub-technique that fits.
                - Map every observation that describes a behavior. Aim for coverage of every
                  tactic the observations support, but never invent an observation to fill a gap.
                - If you are unsure of a technique ID, add "(verify)" after it."""),
            expected_output="A markdown table mapping observations to ATT&CK techniques",
            agent=mapper,
            context=[extraction_task],
        )

        report_task = Task(
            description=dedent("""\
                Using the actor profile, technical observations, and ATT&CK mappings from your
                colleagues, write a COMPLETE threat profile report for the identified threat
                actor, suitable for red team planning.

                Start directly with section 1. Do not add a document title. The report MUST
                include ALL of the following sections:

                ## 1. Executive Summary (2-3 paragraphs)
                - Who the threat actor is (type of actor, attribution and its confidence)
                - Primary targets and campaign objectives
                - Overall threat level and key capabilities

                ## 2. Threat Actor Background
                - Known aliases and attribution
                - Historical campaigns and timeline
                - Typical victimology (industries, regions targeted)

                ## 3. Key Capabilities Summary
                A brief overview of the actor's most notable capabilities:
                - Initial access methods (vulnerabilities and techniques exploited)
                - Persistence mechanisms
                - Privilege escalation and defense evasion
                - Credential theft techniques
                - Lateral movement
                - Data collection and exfiltration methods
                - C2 infrastructure preferences
                - Impact, if any (encryption, destruction, extortion)

                ## 4. Tools and Malware
                The specific tools observed, each with a brief description of how the actor
                used it, grouped as:
                - Malware and implants
                - Web shells
                - C2 frameworks
                - Post-exploitation and dual-use tools
                - Scripts and living-off-the-land binaries
                Omit any group with nothing observed.

                ## 5. MITRE ATT&CK TTP Mapping Table
                A comprehensive table with columns:
                | Tactic | Technique ID | Technique Name | Observed Usage |

                Order the rows by ATT&CK tactic, from Reconnaissance through Impact. Include
                ALL techniques identified, with specific detail on how this actor uses each.

                ## 6. Guidance for Red Team Emulation
                - Attack chain summary (step by step, in order)
                - Infrastructure requirements to emulate the actor
                - Key behaviors to reproduce and suggested tooling to reproduce them
                - Detection opportunities for the blue team

                Base every statement on your colleagues' analysis. Where it does not cover
                something, write "{not_documented}". Make the report comprehensive but
                concise. Red team operators will use it to plan adversary emulation engagements."""),
            expected_output="A complete markdown threat profile report with all 6 sections",
            agent=writer,
            context=[profile_task, extraction_task, mapping_task],
        )

        analysis_crew = Crew(
            agents=[profiler, analyst, mapper, writer],
            tasks=[profile_task, extraction_task, mapping_task, report_task],
            process=Process.sequential,
            verbose=True,
        )

        result = analysis_crew.kickoff(inputs={
            "summaries": self.state.combined_summaries,
            "not_documented": NOT_DOCUMENTED,
        })

        self.state.final_report = str(result.raw)
        profile_output = profile_task.output.raw if profile_task.output else ""
        self.state.threat_actor = parse_actor_name(profile_output)

        banner(f"FINAL THREAT PROFILE: {self.state.threat_actor}")
        print(self.state.final_report)

        # ----- Save -----
        output_path = self.state.output_path or f"{slugify(self.state.threat_actor)}_threat_profile.md"
        self.state.output_path = output_path
        sources = "\n".join(f"- {Path(p).name}" for p in self.state.report_paths)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(f"# {self.state.threat_actor} Threat Profile\n\n")
            f.write(f"*Generated {date.today().isoformat()} by the CrewAI Threat Intelligence Flow*\n\n")
            f.write(f"**Source reports:**\n{sources}\n\n")
            f.write(self.state.final_report)
            f.write("\n")
        print(f"\n[Report saved to {output_path}]")

        return self.state.final_report


# ============================================================
# Entry point
# ============================================================
FILE_VAR_PATTERN = re.compile(r"^FILE(\d*)_PATH$")


def sources_from_env() -> List[str]:
    """Collect FILE_PATH, FILE2_PATH, FILE3_PATH, ... in numeric order."""
    numbered = []
    for name, value in os.environ.items():
        match = FILE_VAR_PATTERN.match(name)
        if match and value.strip():
            numbered.append((int(match.group(1) or 1), name, value.strip()))
    return [value for _, _, value in sorted(numbered)]


def int_from_env(name: str, default: int) -> int:
    value = os.getenv(name, "").strip()
    if not value:
        return default
    try:
        return int(value)
    except ValueError:
        sys.exit(f"Error: {name} must be a whole number, got '{value}'")


def main() -> None:
    sources = sources_from_env()
    if not sources:
        sys.exit(
            "Error: no reports supplied. Export FILE_PATH (then FILE2_PATH, FILE3_PATH, ...) "
            "with the path to each report or folder of reports."
        )

    get_llm()  # fail fast on missing LLM settings

    flow = ThreatIntelFlow()
    flow.kickoff(inputs={
        "sources": sources,
        "output_path": os.getenv("OUTPUT_PATH", "").strip(),
        "concurrency": int_from_env("CONCURRENCY", 4),
        "max_chars": int_from_env("MAX_CHARS", 400_000),
    })
    banner("FLOW COMPLETE")


if __name__ == "__main__":
    main()
