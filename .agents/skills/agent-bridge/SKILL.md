---
name: agent-bridge
description: >-
  Connect AI agents to shared hosting servers that lack SSH or Git access using
  the SSH+ v2 encrypted protocol (mutual Host Key authentication, ECDH P-256 PFS,
  AES-256-GCM, per-packet dual signatures, stealth 404 knock token). Use this skill
  to generate a single drop-in PHP server folder + ZIP for cPanel/DirectAdmin/Plesk,
  manage files, run chunked/turbo ZIP deploys, inspect/query auto-discovered SQL
  databases, tail logs, execute shell commands or in-process PHP, and roll back releases.
---

# AgentBridge (`SSH+ v2`) Skill

See the full skill definition at [skills/agent-bridge/SKILL.md](../../../skills/agent-bridge/SKILL.md),
protocol spec at [protocol-ssh-plus-v2.md](../../../skills/agent-bridge/references/protocol-ssh-plus-v2.md),
and action reference at [actions-reference.md](../../../skills/agent-bridge/references/actions-reference.md).

Quick commands from `d:\agent`:
- Pack server bundle: `node bin/agent-bridge.mjs pack --url=https://example.com/agent-bridge --stealth`
- Check health: `node bin/agent-bridge.mjs health`
- Install into another project: `node bin/agent-bridge.mjs install --target=<project_dir>`
- Interactive shell: `node bin/agent-bridge.mjs shell`
- Run test suite: `node tests/run_all_tests.mjs`
