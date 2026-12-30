"""ARGUS personal intelligence pipeline.

The MVP intentionally uses the Python standard library so it can be deployed on
a small Ubuntu host without a dependency service.  Network-facing adapters and
LLM calls are isolated behind small interfaces for later replacement by a
selected upstream project.
"""

__version__ = "0.1.0"
