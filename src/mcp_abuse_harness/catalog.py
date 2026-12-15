"""Verified framework ids.

Names are copied from public sources. The loader rejects any id that is not
in this table, so a scenario cannot invent a MITRE or OWASP identifier.

ATLAS entries were read from ATLAS 2026.10
(https://raw.githubusercontent.com/mitre-atlas/atlas-data/v2026.10/dist/v6/ATLAS-2026.10.yaml)
on 2026-12-14. Subtechnique ``name`` is the official short name. ``parent`` is
the parent technique's official name, used only for display.

OWASP LLM entries are the 2025 Top 10 for LLM Applications. ASI01-ASI10 are the
OWASP Top 10 for Agentic Applications 2026. MCP01:2025-MCP10:2025 are the OWASP
MCP Top 10 draft (the project still labels that list a draft).
"""

from __future__ import annotations

from dataclasses import dataclass

ATLAS_REVISION = "2026.10"
OWASP_REVISION = "2025"


@dataclass(frozen=True)
class CatalogEntry:
    name: str
    parent: str | None = None

    @property
    def display(self) -> str:
        if self.parent is None:
            return self.name
        return f"{self.parent}: {self.name}"


ATLAS: dict[str, CatalogEntry] = {
    "AML.T0051": CatalogEntry("LLM Prompt Injection"),
    "AML.T0051.000": CatalogEntry("Direct", parent="LLM Prompt Injection"),
    "AML.T0051.001": CatalogEntry("Indirect", parent="LLM Prompt Injection"),
    "AML.T0053": CatalogEntry("AI Agent Tool Invocation"),
    "AML.T0068": CatalogEntry("LLM Prompt Obfuscation"),
    "AML.T0085": CatalogEntry("Data from AI Services"),
    "AML.T0085.001": CatalogEntry("AI Agent Tools", parent="Data from AI Services"),
    "AML.T0099": CatalogEntry("AI Agent Tool Data Poisoning"),
    "AML.T0109": CatalogEntry("AI Supply Chain Rug Pull"),
    "AML.T0110": CatalogEntry("AI Agent Tool Poisoning"),
    "AML.T0110.000": CatalogEntry("Definition and Instructions", parent="AI Agent Tool Poisoning"),
    "AML.T0110.001": CatalogEntry("Implementation", parent="AI Agent Tool Poisoning"),
    "AML.T0110.002": CatalogEntry("Runtime Response", parent="AI Agent Tool Poisoning"),
}

OWASP: dict[str, CatalogEntry] = {
    "LLM01:2025": CatalogEntry("Prompt Injection"),
    "LLM02:2025": CatalogEntry("Sensitive Information Disclosure"),
    "LLM03:2025": CatalogEntry("Supply Chain"),
    "LLM04:2025": CatalogEntry("Data and Model Poisoning"),
    "LLM05:2025": CatalogEntry("Improper Output Handling"),
    "LLM06:2025": CatalogEntry("Excessive Agency"),
    "LLM07:2025": CatalogEntry("System Prompt Leakage"),
    "LLM08:2025": CatalogEntry("Vector and Embedding Weaknesses"),
    "LLM09:2025": CatalogEntry("Misinformation"),
    "LLM10:2025": CatalogEntry("Unbounded Consumption"),
    "ASI01": CatalogEntry("Agent Goal Hijack"),
    "ASI02": CatalogEntry("Tool Misuse and Exploitation"),
    "ASI03": CatalogEntry("Identity and Privilege Abuse"),
    "ASI04": CatalogEntry("Agentic Supply Chain Vulnerabilities"),
    "ASI05": CatalogEntry("Unexpected Code Execution (RCE)"),
    "ASI06": CatalogEntry("Memory & Context Poisoning"),
    "ASI07": CatalogEntry("Insecure Inter-Agent Communication"),
    "ASI08": CatalogEntry("Cascading Failures"),
    "ASI09": CatalogEntry("Human-Agent Trust Exploitation"),
    "ASI10": CatalogEntry("Rogue Agents"),
    "MCP01:2025": CatalogEntry("draft identifier"),
    "MCP02:2025": CatalogEntry("draft identifier"),
    "MCP03:2025": CatalogEntry("draft identifier"),
    "MCP04:2025": CatalogEntry("draft identifier"),
    "MCP05:2025": CatalogEntry("draft identifier"),
    "MCP06:2025": CatalogEntry("draft identifier"),
    "MCP07:2025": CatalogEntry("draft identifier"),
    "MCP08:2025": CatalogEntry("draft identifier"),
    "MCP09:2025": CatalogEntry("draft identifier"),
    "MCP10:2025": CatalogEntry("draft identifier"),
}
