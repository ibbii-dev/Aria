"""Aria - an AI reverse engineering assistant.

Aria helps you understand compiled programs (.exe, .dll, .so, firmware blobs)
through *static* analysis. It reads files; it never runs them.

Layout
------
aria.config   - settings (model, effort, caps, paths)
aria.prompts  - Aria's system prompt
aria.agent    - the Claude client and (from Phase 2) the agent loop
aria.tools    - the analysis tools, which both front-ends and Claude call
aria.cli      - the command line front-end
aria.web      - the web front-end

Every tool in aria.tools returns a plain dict, so the CLI, the web app and
Claude all consume exactly the same results.
"""

__version__ = "0.1.0"
