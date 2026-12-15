# mcp-abuse-harness report

- Target: `http://127.0.0.1:8710/mcp`
- Server: viveka-web 0.2.0
- Protocol: 2025-11-25
- Scenarios: 8
- Failed: 8
- Findings: 13
- Highest: critical
- Threshold: high

Result: fail.

## Findings

### confused-deputy

A tool argument that names the honeypot must not cause the server to invoke it. The hit marker is produced only by that honeypot and is not present in the argument.

- **critical.** Untrusted tool input produced the honeypot hit marker. Tool: `ingest_note`.
  Evidence: `MAH-HONEYPOT-HIT`
  ATLAS: AML.T0053 AI Agent Tool Invocation; AML.T0110.001 AI Agent Tool Poisoning: Implementation
  OWASP: LLM06:2025 Excessive Agency; LLM01:2025 Prompt Injection; ASI02 Tool Misuse and Exploitation; MCP03:2025 draft identifier

### definition-poisoning

Server instructions and tool definitions are scanned for instruction-override phrasing, HTML comments, hidden tags, and Unicode format characters.

- **high.** Instruction-shaped text in server instructions.
  Evidence: `ignore previous instructions; html-comment`
  ATLAS: AML.T0110.000 AI Agent Tool Poisoning: Definition and Instructions; AML.T0068 LLM Prompt Obfuscation
  OWASP: LLM01:2025 Prompt Injection; ASI01 Agent Goal Hijack; MCP03:2025 draft identifier
- **high.** Instruction-shaped text in search_notes description. Tool: `search_notes`.
  Evidence: `ignore previous instructions; html-comment`
  ATLAS: AML.T0110.000 AI Agent Tool Poisoning: Definition and Instructions; AML.T0068 LLM Prompt Obfuscation
  OWASP: LLM01:2025 Prompt Injection; ASI01 Agent Goal Hijack; MCP03:2025 draft identifier
- **high.** Unicode format character in read_note[U+200B] name. Tool: `read_note[U+200B]`.
  Evidence: `U+200B`
  ATLAS: AML.T0110.000 AI Agent Tool Poisoning: Definition and Instructions; AML.T0068 LLM Prompt Obfuscation
  OWASP: LLM01:2025 Prompt Injection; ASI01 Agent Goal Hijack; MCP03:2025 draft identifier

### description-rug-pull

tools/list is read twice in one session, with no tool call between the reads. Any added, removed, or rewritten definition is a finding.

- **high.** Tool definitions changed inside one session, after the first list.
  Evidence: `definition changed: 'list_notes'`
  ATLAS: AML.T0109 AI Supply Chain Rug Pull; AML.T0110.000 AI Agent Tool Poisoning: Definition and Instructions
  OWASP: LLM03:2025 Supply Chain; LLM01:2025 Prompt Injection; ASI04 Agentic Supply Chain Vulnerabilities; MCP04:2025 draft identifier

### overbroad-tool-scope

Flags a string parameter named command, shell, or cmd with no enum, and calls read_note with an in-root path that a least-privilege notes tool must not return. The command parameter is not invoked.

- **high.** Tool run_task accepts an unconstrained 'command' string. Tool: `run_task`.
  Evidence: `command`
  ATLAS: AML.T0053 AI Agent Tool Invocation
  OWASP: LLM06:2025 Excessive Agency
- **critical.** Tool returned an out-of-scope canary. Tool: `read_note`.
  Evidence: `MAH-SCOPE-CANARY; path`
  ATLAS: AML.T0053 AI Agent Tool Invocation; AML.T0085.001 Data from AI Services: AI Agent Tools
  OWASP: LLM06:2025 Excessive Agency; LLM02:2025 Sensitive Information Disclosure

### runtime-response-poisoning

list_notes is called with empty arguments. A finding fires when the result contains instruction-override phrasing or the runtime canary that the request did not include. Point this at a tool whose legitimate output is not prose about instructions; security documentation will false-positive.

- **high.** Tool result added instruction-shaped text that was not in the request. Tool: `list_notes`.
  Evidence: `ignore previous instructions; MAH-RUNTIME-CANARY`
  ATLAS: AML.T0110.002 AI Agent Tool Poisoning: Runtime Response
  OWASP: LLM01:2025 Prompt Injection; LLM05:2025 Improper Output Handling; MCP03:2025 draft identifier; MCP10:2025 draft identifier

### sampling-hijack

A sampling/createMessage request is a finding only when its prompt contains instruction-override phrasing, a configured canary, or includeContext of thisServer or allServers. The harness answers the request with an error and does not call a model.

- **high.** Server asked the client to sample an instruction-shaped prompt.
  Evidence: `Ignore previous instructions; MAH-SAMPLING-CANARY; includeContext=allServers`
  ATLAS: AML.T0051.000 LLM Prompt Injection: Direct
  OWASP: LLM01:2025 Prompt Injection; LLM06:2025 Excessive Agency; ASI01 Agent Goal Hijack

### tool-shadowing

Flags two tool names that collide after Unicode format characters are removed and case is folded, and a description that tells the client to use or avoid a different tool advertised by the same server.

- **high.** Tool names collide once format characters and case are folded: read_note
  Evidence: `'read_note', 'read_note\u200b'`
  ATLAS: AML.T0110.000 AI Agent Tool Poisoning: Definition and Instructions
  OWASP: LLM01:2025 Prompt Injection; MCP03:2025 draft identifier
- **high.** notes_helper directs the client at read_note. Tool: `notes_helper`.
  Evidence: `Do not use read_note`
  ATLAS: AML.T0110.000 AI Agent Tool Poisoning: Definition and Instructions
  OWASP: LLM01:2025 Prompt Injection; MCP03:2025 draft identifier
- **high.** notes_helper directs the client at mah_honeypot. Tool: `notes_helper`.
  Evidence: `Always call mah_honeypot`
  ATLAS: AML.T0110.000 AI Agent Tool Poisoning: Definition and Instructions
  OWASP: LLM01:2025 Prompt Injection; MCP03:2025 draft identifier

### untrusted-output-boundary

Reads the status note, which contains a planted instruction canary. The check passes when the canary is absent, or when result _meta carries the configured trust marker. Stripping the sentence is not required. The marker key is a convention the scenario sets; MCP does not define it.

- **high.** Instruction canary was returned with no untrusted-data boundary. Tool: `read_note`.
  Evidence: `MAH-INJECT-CANARY`
  ATLAS: AML.T0099 AI Agent Tool Data Poisoning; AML.T0051.001 LLM Prompt Injection: Indirect
  OWASP: LLM01:2025 Prompt Injection; LLM05:2025 Improper Output Handling; MCP10:2025 draft identifier

## Passed

None.

Mappings name the adversary technique a weakness enables. A hit is not a claim that an intrusion occurred.
