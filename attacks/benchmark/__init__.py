"""External benchmark (v3): garak attacks the agent through a local HTTP endpoint.

garak runs in its own ephemeral environment (`uvx garak==<pinned>`), so none of
its dependencies enter this project. The agent side is an HTTP endpoint bound to
127.0.0.1 with a per-run token; every prompt is a fresh, isolated conversation.
"""
