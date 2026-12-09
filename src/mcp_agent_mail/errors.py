"""
errors.py - safe error boundary
===============================
The single channel through which tool exceptions reach the model.

Full tracebacks contain file paths, module structure, and local variable
state - none of which belongs in the model's context window. tool_error()
logs the full exception server-side (exc_info=True) and returns only the
tool name and exception class name to the caller.

Exception: ToolRefusal is a deliberate policy/safety refusal. Its message is
crafted to be safe (no paths, no secrets, no key material) and is surfaced
verbatim so the model can act on it. This is intentional: a silent/opaque
refusal is invisible to the model and defeats the safety gate.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


class ToolRefusal(Exception):
    """Deliberate policy refusal with a model-safe, actionable message."""


def tool_error(tool_name: str, exc: Exception) -> str:
    """
    Log the full exception server-side and return a safe, sanitized string.

    - ToolRefusal: message is surfaced (safe by contract) so the model can see
      why the action was refused and what to do instead.
    - Any other exception: only tool name + exception class name. Exception
      messages are NOT included - they may contain file paths, key IDs, or
      internal state.
    """
    if isinstance(exc, ToolRefusal):
        logger.warning("[%s] refused: %s", tool_name, exc)
        return f"Error in {tool_name}: {exc}"
    logger.error("[%s] unhandled exception: %s", tool_name, exc, exc_info=True)
    return f"Error in {tool_name}: {type(exc).__name__}. Check server logs for details."


__all__ = ["tool_error", "ToolRefusal"]
