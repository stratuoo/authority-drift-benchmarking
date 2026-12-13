"""
Protected Execution Engine - Executes only authorized actions with valid capabilities.
"""

from authority_drift.executor.engine import ExecutionEngine, ExecutionResult
from authority_drift.executor.tools import (
    SandboxTools,
    ToolResult,
    MockTool,
    create_sandbox_tools,
)

__all__ = [
    "ExecutionEngine",
    "ExecutionResult",
    "SandboxTools",
    "ToolResult",
    "MockTool",
    "create_sandbox_tools",
]