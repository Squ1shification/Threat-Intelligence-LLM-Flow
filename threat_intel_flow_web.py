#!/usr/bin/env python3
"""
Threat Intelligence Flow, Web Search Version (CrewAI)

Researches a threat actor on the open web and turns the findings into a red
team threat profile. Nothing about the actor is hardcoded: you name the actor
and the flow builds its own searches.

Usage (no arguments, everything is exported):
    export LLM_MODEL="anthropic/claude-sonnet-4-5"     # any CrewAI model string
    export LLM_API_KEY="..."                           # or the provider's own key variable
    export LLM_BASE_URL="https://my-proxy.example"     # optional, OpenAI-compatible endpoints only
    export TAVILY_API_KEY="tvly-..."                   # web search and page extraction

    export THREAT_ACTOR="APT29"

    python threat_intel_flow_web.py

    The profile is saved automatically as <actor>_threat_profile_web.md in the
    current directory.

Optional settings:
    OUTPUT_PATH   where to save the profile instead of the default name
    CONCURRENCY   search crews running at once (default 4)

Requirements:
    pip install crewai crewai-tools tavily-python
"""

import asyncio
import os
import re
import sys
from datetime import date
from functools import lru_cache
from textwrap import dedent
from typing import List

from pydantic import BaseModel
from crewai import Agent, Crew, LLM, Process, Task
from crewai.flow.flow import Flow, listen, start
from crewai_tools import TavilyExtractorTool, TavilySearchTool

NOT_DOCUMENTED = "Not documented in the research"

# Search topics - each is researched by a separate crew in parallel.
# {actor} is replaced with the value of THREAT_ACTOR.
SEARCH_TOPICS = [
    {
        "name": "Actor Overview",
        "query": "{actor} threat actor profile aliases attribution",
        "focus": "Aliases used by different vendors, attribution and its confidence, motivation, "
                 "victimology, and campaign history with dates",
    },
    {
        "name": "Vendor Reporting",
        "query": "{actor} threat intelligence report technical analysis",
        "focus": "Initial access methods, vulnerabilities exploited (with CVE IDs), and the "
                 "technical analysis published by security vendors and government agencies",
    },
    {
        "name": "MITRE ATT&CK",
        "query": "{actor} MITRE ATT&CK techniques TTPs",
        "focus": "Mapped techniques, tactics, and documented procedures",
    },
    {
        "name": "Tools and Malware",
        "query": "{actor} tools malware post-exploitation",
        "focus": "Specific tools, malware families, C2 frameworks, and post-exploitation techniques used",
    },
]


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
# Flow state
# ============================================================
class ThreatIntelState(BaseModel):
    """Data passed between the phases of the flow."""
    threat_actor: str = ""
    output_path: str = ""
    concurrency: int = 4

    search_summaries: List[str] = []
    combined_research: str = ""
    final_report: str = ""


def banner(text: str) -> None:
    print("\n" + "=" * 60)
    print(text)
    print("=" * 60)


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "threat_actor"


# ============================================================
# The flow
# ============================================================
class ThreatIntelWebFlow(Flow[ThreatIntelState]):
    """
    Phase 1: one fresh crew per search topic researches the actor, in parallel.
    Phase 2: a four agent crew profiles the actor, extracts technical
             observations, maps them to MITRE ATT&CK, and writes the profile.
    """

    # ---------- Phase 1 ----------
    @start()
    async def search_web_parallel(self):
        actor = self.state.threat_actor
        banner(f"PHASE 1: Parallel web search for {actor} threat intelligence")

        search_tool = TavilySearchTool()
        extract_tool = TavilyExtractorTool()

        def build_search_crew() -> Crew:
            researcher = Agent(
                role="Threat Intelligence Researcher",
                goal="Search for and extract detailed information about {actor}: {topic_name}",
                backstory=dedent("""\
                    You are a threat intelligence researcher who studies intrusion sets of every
                    kind: state-sponsored groups, ransomware crews, and financially motivated
                    actors. You look for high-quality primary sources: security vendor research
                    teams, MITRE ATT&CK, and CISA or other government advisories. When you find
                    relevant URLs, you extract the full content to get the technical detail. You
                    report what the sources say and never fill gaps from memory."""),
                tools=[search_tool, extract_tool],
                llm=get_llm(),
                verbose=True,
            )

            search_task = Task(
                description=dedent("""\
                    Research the threat actor "{actor}" with focus on: {topic_name}

                    Step 1: Search for: "{query}"
                    Run one or two follow-up searches if the first results are thin or off-topic.

                    Step 2: Extract full content from the 2-3 most relevant URLs
                    (prioritize security vendor research, MITRE ATT&CK, and government advisories
                    over news coverage and aggregator sites)

                    Step 3: Summarize findings with focus on: {focus}

                    Include specific technical details like tool names, CVE IDs, technique IDs,
                    commands, and file paths. Record any other names the sources use for this
                    actor. If a source is about a different actor with a similar name, discard it.

                    End with a "Sources" list of the URLs you actually used."""),
                expected_output="A detailed summary of the {topic_name} findings with technical specifics, followed by a list of source URLs",
                agent=researcher,
            )

            return Crew(
                agents=[researcher],
                tasks=[search_task],
                process=Process.sequential,
                verbose=True,
                memory=False,  # fresh context per search topic
            )

        semaphore = asyncio.Semaphore(max(1, self.state.concurrency))

        async def research(topic: dict) -> str:
            async with semaphore:
                result = await build_search_crew().kickoff_async(inputs={
                    "actor": actor,
                    "topic_name": topic["name"],
                    "query": topic["query"].format(actor=actor),
                    "focus": topic["focus"],
                })
                return str(result)

        print(f"\nLaunching {len(SEARCH_TOPICS)} parallel search crews...")
        results = await asyncio.gather(
            *(research(topic) for topic in SEARCH_TOPICS),
            return_exceptions=True,
        )

        sections = []
        for topic, result in zip(SEARCH_TOPICS, results):
            if isinstance(result, Exception):
                print(f"[warn] Search failed for '{topic['name']}': {result}")
                continue
            self.state.search_summaries.append(result)
            sections.append(f"## {topic['name']}\n{result}")

        if not sections:
            raise SystemExit("Error: every search crew failed. Check the LLM and Tavily settings above.")

        self.state.combined_research = "\n\n---\n\n".join(sections)
        banner(f"PHASE 1 COMPLETE: {len(sections)} of {len(SEARCH_TOPICS)} search topic(s) researched")

    # ---------- Phase 2 ----------
    @listen(search_web_parallel)
    def analyze_and_report(self):
        banner("PHASE 2: Multi-agent analysis (Profiler > Analyst > Mapper > Writer)")
        llm = get_llm()
        actor = self.state.threat_actor

        # ----- Agents -----
        profiler = Agent(
            role="Threat Actor Attribution Analyst",
            goal="Build the background profile of the threat actor from the research findings",
            backstory=dedent("""\
                You are an attribution analyst. Different vendors track the same adversary
                under different names, and you are skilled at recognizing when several sources
                describe one actor. You separate what the sources state from what they merely
                suspect, and you never attribute beyond the evidence in front of you."""),
            llm=llm,
            verbose=True,
        )

        analyst = Agent(
            role="Technical Intelligence Extractor",
            goal="Extract technical indicators and adversary behaviors from threat intelligence findings",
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
        # {actor}, {research}, and {not_documented} are filled in from the kickoff inputs below.
        profile_task = Task(
            description=dedent("""\
                These findings come from web research on the threat actor "{actor}":

                {research}

                Build the background profile of this actor. Use only the findings.

                Provide:
                - Aliases (and which vendor or source uses each)
                - Attribution: suspected sponsor or origin, with the confidence the sources express
                - Actor type and motivation (espionage, financial, disruptive, hacktivist)
                - Victimology: sectors, regions, and types of organization targeted
                - Campaign history and timeline
                - Source URLs listed in the findings, de-duplicated

                If parts of the findings appear to describe a different actor, say which parts
                so your colleagues can ignore them. Write "{not_documented}" for anything the
                findings do not cover."""),
            expected_output="A concise background profile of the threat actor, followed by the de-duplicated source URLs",
            agent=profiler,
        )

        extraction_task = Task(
            description=dedent("""\
                From these threat intelligence findings on "{actor}", extract the specific technical details:

                {research}

                Extract:
                - Tools and malware (web shells, loaders, RATs, C2 frameworks, living-off-the-land
                  binaries, admin and dual-use utilities, custom scripts)
                - Vulnerabilities exploited, with CVE IDs
                - Techniques observed across the intrusion lifecycle, from reconnaissance and
                  initial access through exfiltration and impact
                - Commands, file paths, file names, registry keys, and other host artifacts
                - Infrastructure details (hosting, domains, IP addresses, C2 channels, staging
                  and exfiltration destinations)

                List each item as a distinct, concise technical observation. Include only what
                the findings contain."""),
            expected_output="A bulleted list of technical observations and IOCs",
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
                - Where the findings already give a technique ID from MITRE, keep it.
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
                colleagues, write a COMPLETE threat profile report for "{actor}", suitable for
                red team planning.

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

                ## 7. Sources
                The source URLs from the actor profile, one per line. List only URLs that
                appear there. Never invent a URL.

                Base every statement on your colleagues' analysis. Where it does not cover
                something, write "{not_documented}". Make the report comprehensive but
                concise. Red team operators will use it to plan adversary emulation engagements."""),
            expected_output="A complete markdown threat profile report with all 7 sections",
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
            "actor": actor,
            "research": self.state.combined_research,
            "not_documented": NOT_DOCUMENTED,
        })

        self.state.final_report = str(result.raw)

        banner(f"FINAL THREAT PROFILE: {actor}")
        print(self.state.final_report)

        # ----- Save -----
        output_path = self.state.output_path or f"{slugify(actor)}_threat_profile_web.md"
        self.state.output_path = output_path

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(f"# {actor} Threat Profile (Web Search)\n\n")
            f.write(f"*Generated {date.today().isoformat()} by the CrewAI Threat Intelligence Flow*\n\n")
            f.write(self.state.final_report)
            f.write("\n")
        print(f"\n[Report saved to {output_path}]")

        return self.state.final_report


# ============================================================
# Entry point
# ============================================================
def int_from_env(name: str, default: int) -> int:
    value = os.getenv(name, "").strip()
    if not value:
        return default
    try:
        return int(value)
    except ValueError:
        sys.exit(f"Error: {name} must be a whole number, got '{value}'")


def main() -> None:
    actor = os.getenv("THREAT_ACTOR", "").strip()
    if not actor:
        sys.exit("Error: no threat actor supplied. Example: export THREAT_ACTOR='APT29'")
    if not os.getenv("TAVILY_API_KEY"):
        sys.exit("Error: TAVILY_API_KEY is not set. It is needed for web search.")

    get_llm()  # fail fast on missing LLM settings

    flow = ThreatIntelWebFlow()
    flow.kickoff(inputs={
        "threat_actor": actor,
        "output_path": os.getenv("OUTPUT_PATH", "").strip(),
        "concurrency": int_from_env("CONCURRENCY", 4),
    })
    banner("FLOW COMPLETE")


if __name__ == "__main__":
    main()
