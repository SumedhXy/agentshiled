# AgentShield: rules for the coding assistant

## Goal
A gateway that decides ALLOW / BLOCK / REVIEW before any agent tool call runs.
Read docs/BLUEPRINT.md first.

## Rules
1. Only backend/gateway.py may execute tools. agent/ never imports backend/tools.py.
2. The agent never sets trust or sensitivity labels. The backend assigns them.
3. Once a session reads untrusted or confidential data, it stays tainted.
4. BLOCK beats REVIEW, and REVIEW beats ALLOW.
5. Unknown tools, missing policies and errors all BLOCK.
6. Until approval tokens exist, REVIEW does not execute.
7. Every BLOCK test asserts the tool was called zero times.
8. Tools are mocks. No real email or real data.
9. Build one file at a time, with its test. Ask before adding dependencies.