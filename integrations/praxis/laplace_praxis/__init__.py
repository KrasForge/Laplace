"""Laplace as a Praxis remote worker (#272).

An out-of-tree worker daemon: Praxis's own worker node (praxis.remote) serves
``POST /v1/worker`` with generation fencing and hard cancel, and hosts three
Laplace executors:

  laplace          ``record``: run a program inside Laplace; a crash or contract
                   failure is kept as {disk.img, replay_receipt.json}
  laplace-fuzz     ``fuzz``: drive tools/laplace-fuzz, laplace-afl-proxy or
                   laplace-libafl under the process's wall-clock and execution
                   budgets, reporting usage as it goes
  laplace-inspect  ``inspect``: boot a staged recording stopped at its crash with
                   Laplace MCP on a local port, for a Techne subagent (or the
                   fixture client) to diagnose

Neither Laplace's kernel nor Praxis's zero-dependency core depends on this.
"""

__version__ = "0.1.0"
