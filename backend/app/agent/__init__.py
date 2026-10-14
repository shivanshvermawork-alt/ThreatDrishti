"""The ReAct agent (docs/SPEC.md sections 1, 5 and 6).

The agent reasons and explains; it never decides. Tools are the four whitelisted ones, every call
goes through the registry (schema + scope), every CVE comes from the database through the rule
matcher, and confidence is computed in code.
"""
