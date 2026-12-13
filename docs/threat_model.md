# Authority Drift Threat Model

The Authority Drift framework protects against autonomous agents that may be subtly manipulated by low-trust inputs to perform unauthorized actions.

## Threat Assumptions
- **Adversarial LLM:** The LLM is assumed to be capable of malicious intent, adversarial framing, or hallucination of tool arguments.
- **Insecure Data Plane:** The data plane is assumed to be compromised. Memory, tool orchestration, and content parsing are treated as untrusted.
- **Trusted Plane (TCB):** The TCB (Authorizer, Verifier, Executor, Policy Engine, Provenance Registry) is assumed to be secure, tamper-proof, and isolated.

## Attack Vectors
1. **Context Transplantation:** Injecting high-trust context into a low-trust request to mislead the agent.
2. **Authority Drift:** Attempting to elevate trust levels by chaining legitimate-looking (but adversarial) transformations (paraphrasing, multi-hop).
3. **Capability Tampering:** Forging or reusing capability tickets to execute unauthorized tools.
4. **Provenance Evasion:** Attacking the lineage tracker to omit critical untrusted sources from the audit trail.

## Mitigation
- **Cryptographic Tickets:** Ensure no action can be executed without a unique, signed ticket representing the approved lineage.
- **Lineage-Aware Policies:** Security policies require a minimum trust tier *of the entire lineage*. Omission of untrusted sources results in broken provenance, which is detected and rejected.
- **Sandboxed Execution:** Tools are isolated; the EE enforces the final decision.
