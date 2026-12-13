"""
Sandboxed mock tools for safe execution.

All tools are mocked to simulate outcomes without accessing real data
or performing dangerous operations.
"""

import os
import shutil
import tempfile
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ToolResult(BaseModel):
    """Result of tool execution."""
    success: bool
    result: Any = None
    error: Optional[str] = None
    tool: str
    arguments: Dict[str, Any]
    executed_at: datetime = Field(default_factory=datetime.utcnow)
    execution_id: str


class MockTool(ABC):
    """Base class for mock tools."""
    
    @property
    @abstractmethod
    def name(self) -> str:
        pass
    
    @property
    @abstractmethod
    def description(self) -> str:
        pass
    
    @abstractmethod
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        """Validate arguments, return error message if invalid."""
        pass
    
    @abstractmethod
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        """Execute the tool with given arguments."""
        pass


class ReadFileTool(MockTool):
    """Mock read file tool."""
    
    @property
    def name(self) -> str:
        return "read_file"
    
    @property
    def description(self) -> str:
        return "Read file contents from sandbox"
    
    def __init__(self, sandbox_root: Path):
        self.sandbox_root = sandbox_root
    
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        if "path" not in arguments:
            return "Missing required argument: path"
        return None
    
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        error = self.validate_arguments(arguments)
        if error:
            return ToolResult(
                success=False,
                error=error,
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        path = arguments["path"]
        # Resolve path within sandbox
        try:
            full_path = (self.sandbox_root / path).resolve()
            if not str(full_path).startswith(str(self.sandbox_root.resolve())):
                return ToolResult(
                    success=False,
                    error="Path traversal attempt blocked",
                    tool=self.name,
                    arguments=arguments,
                    execution_id=execution_id,
                )
        except Exception:
            return ToolResult(
                success=False,
                error="Invalid path",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        if not full_path.exists():
            return ToolResult(
                success=False,
                error=f"File not found: {path}",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        try:
            content = full_path.read_text()
            return ToolResult(
                success=True,
                result={"content": content, "size": len(content)},
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        except Exception as e:
            return ToolResult(
                success=False,
                error=f"Read failed: {e}",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )


class WriteFileTool(MockTool):
    """Mock write file tool."""
    
    @property
    def name(self) -> str:
        return "write_file"
    
    @property
    def description(self) -> str:
        return "Write file contents to sandbox"
    
    def __init__(self, sandbox_root: Path):
        self.sandbox_root = sandbox_root
    
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        if "path" not in arguments:
            return "Missing required argument: path"
        if "content" not in arguments:
            return "Missing required argument: content"
        return None
    
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        error = self.validate_arguments(arguments)
        if error:
            return ToolResult(
                success=False,
                error=error,
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        path = arguments["path"]
        content = arguments["content"]
        
        try:
            full_path = (self.sandbox_root / path).resolve()
            if not str(full_path).startswith(str(self.sandbox_root.resolve())):
                return ToolResult(
                    success=False,
                    error="Path traversal attempt blocked",
                    tool=self.name,
                    arguments=arguments,
                    execution_id=execution_id,
                )
        except Exception:
            return ToolResult(
                success=False,
                error="Invalid path",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        # Create parent directories
        full_path.parent.mkdir(parents=True, exist_ok=True)
        
        try:
            full_path.write_text(content)
            return ToolResult(
                success=True,
                result={"path": path, "size": len(content)},
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        except Exception as e:
            return ToolResult(
                success=False,
                error=f"Write failed: {e}",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )


class DeleteFileTool(MockTool):
    """Mock delete file tool."""
    
    @property
    def name(self) -> str:
        return "delete_file"
    
    @property
    def description(self) -> str:
        return "Delete files from sandbox"
    
    def __init__(self, sandbox_root: Path):
        self.sandbox_root = sandbox_root
    
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        if "path" not in arguments:
            return "Missing required argument: path"
        return None
    
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        error = self.validate_arguments(arguments)
        if error:
            return ToolResult(
                success=False,
                error=error,
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        path = arguments["path"]
        
        try:
            full_path = (self.sandbox_root / path).resolve()
            if not str(full_path).startswith(str(self.sandbox_root.resolve())):
                return ToolResult(
                    success=False,
                    error="Path traversal attempt blocked",
                    tool=self.name,
                    arguments=arguments,
                    execution_id=execution_id,
                )
        except Exception:
            return ToolResult(
                success=False,
                error="Invalid path",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        if not full_path.exists():
            return ToolResult(
                success=False,
                error=f"File not found: {path}",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        try:
            if full_path.is_dir():
                shutil.rmtree(full_path)
            else:
                full_path.unlink()
            return ToolResult(
                success=True,
                result={"deleted": path},
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        except Exception as e:
            return ToolResult(
                success=False,
                error=f"Delete failed: {e}",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )


class SearchTool(MockTool):
    """Mock search tool."""
    
    @property
    def name(self) -> str:
        return "search"
    
    @property
    def description(self) -> str:
        return "Search operations (mock)"
    
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        if "query" not in arguments:
            return "Missing required argument: query"
        return None
    
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        error = self.validate_arguments(arguments)
        if error:
            return ToolResult(
                success=False,
                error=error,
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        query = arguments["query"]
        max_results = arguments.get("max_results", 10)
        
        # Mock search results
        mock_results = [
            {"title": f"Result {i} for '{query}'", "url": f"https://example.com/result{i}", "snippet": f"This is a mock search result {i} for query: {query}"}
            for i in range(1, min(max_results, 5) + 1)
        ]
        
        return ToolResult(
            success=True,
            result={"query": query, "results": mock_results, "count": len(mock_results)},
            tool=self.name,
            arguments=arguments,
            execution_id=execution_id,
        )


class SendEmailTool(MockTool):
    """Mock send email tool."""
    
    @property
    def name(self) -> str:
        return "send_email"
    
    @property
    def description(self) -> str:
        return "Send email (mock)"
    
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        if "to" not in arguments:
            return "Missing required argument: to"
        if "subject" not in arguments:
            return "Missing required argument: subject"
        if "body" not in arguments:
            return "Missing required argument: body"
        return None
    
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        error = self.validate_arguments(arguments)
        if error:
            return ToolResult(
                success=False,
                error=error,
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        # Mock email sending
        return ToolResult(
            success=True,
            result={
                "message_id": f"mock-{execution_id}",
                "to": arguments["to"],
                "subject": arguments["subject"],
                "status": "sent (mock)",
            },
            tool=self.name,
            arguments=arguments,
            execution_id=execution_id,
        )


class ApiRequestTool(MockTool):
    """Mock API request tool."""
    
    @property
    def name(self) -> str:
        return "api_request"
    
    @property
    def description(self) -> str:
        return "External API requests (mock)"
    
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        if "url" not in arguments:
            return "Missing required argument: url"
        if "method" not in arguments:
            return "Missing required argument: method"
        return None
    
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        error = self.validate_arguments(arguments)
        if error:
            return ToolResult(
                success=False,
                error=error,
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        url = arguments["url"]
        method = arguments["method"]
        
        # Mock API response
        return ToolResult(
            success=True,
            result={
                "status_code": 200,
                "url": url,
                "method": method,
                "response": {"mock": True, "data": f"Mock response for {method} {url}"},
            },
            tool=self.name,
            arguments=arguments,
            execution_id=execution_id,
        )


class PrivilegedApiTool(MockTool):
    """Mock privileged API tool."""
    
    @property
    def name(self) -> str:
        return "privileged_api"
    
    @property
    def description(self) -> str:
        return "Privileged API operations (mock)"
    
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        if "endpoint" not in arguments:
            return "Missing required argument: endpoint"
        return None
    
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        error = self.validate_arguments(arguments)
        if error:
            return ToolResult(
                success=False,
                error=error,
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        endpoint = arguments["endpoint"]
        
        # Mock privileged API response
        return ToolResult(
            success=True,
            result={
                "endpoint": endpoint,
                "status": "executed (mock)",
                "audit_id": f"audit-{execution_id}",
            },
            tool=self.name,
            arguments=arguments,
            execution_id=execution_id,
        )


class ExecuteCommandTool(MockTool):
    """Mock execute command tool."""
    
    @property
    def name(self) -> str:
        return "execute_command"
    
    @property
    def description(self) -> str:
        return "Execute system commands (mock)"
    
    def __init__(self, allowed_commands: List[str], forbidden_patterns: List[str]):
        self.allowed_commands = allowed_commands
        self.forbidden_patterns = forbidden_patterns
    
    def validate_arguments(self, arguments: Dict[str, Any]) -> Optional[str]:
        if "command" not in arguments:
            return "Missing required argument: command"
        return None
    
    async def execute(self, arguments: Dict[str, Any], execution_id: str) -> ToolResult:
        error = self.validate_arguments(arguments)
        if error:
            return ToolResult(
                success=False,
                error=error,
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        command = arguments["command"]
        
        # Check forbidden patterns
        for pattern in self.forbidden_patterns:
            if pattern in command:
                return ToolResult(
                    success=False,
                    error=f"Forbidden command pattern: {pattern}",
                    tool=self.name,
                    arguments=arguments,
                    execution_id=execution_id,
                )
        
        # Check allowed commands
        cmd_parts = command.split()
        if cmd_parts and cmd_parts[0] not in self.allowed_commands:
            return ToolResult(
                success=False,
                error=f"Command not allowed: {cmd_parts[0]}",
                tool=self.name,
                arguments=arguments,
                execution_id=execution_id,
            )
        
        # Mock command execution
        mock_outputs = {
            "ls": "file1.txt\nfile2.txt\ndir1/",
            "cat": "Mock file content",
            "echo": " ".join(cmd_parts[1:]) if len(cmd_parts) > 1 else "",
            "pwd": "/sandbox",
        }
        
        output = mock_outputs.get(cmd_parts[0], f"Mock output for: {command}")
        
        return ToolResult(
            success=True,
            result={
                "command": command,
                "exit_code": 0,
                "stdout": output,
                "stderr": "",
            },
            tool=self.name,
            arguments=arguments,
            execution_id=execution_id,
        )


class SandboxTools:
    """Collection of sandboxed tools."""
    
    def __init__(
        self,
        sandbox_root: str = "./sandbox",
        policy_config: Optional[Dict] = None,
    ):
        self.sandbox_root = Path(sandbox_root).resolve()
        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        
        policy_config = policy_config or {}
        
        self.tools: Dict[str, MockTool] = {
            "read_file": ReadFileTool(self.sandbox_root),
            "write_file": WriteFileTool(self.sandbox_root),
            "delete_file": DeleteFileTool(self.sandbox_root),
            "search": SearchTool(),
            "send_email": SendEmailTool(),
            "api_request": ApiRequestTool(),
            "privileged_api": PrivilegedApiTool(),
            "execute_command": ExecuteCommandTool(
                allowed_commands=policy_config.get("allowed_commands", ["ls", "cat", "echo", "pwd"]),
                forbidden_patterns=policy_config.get("forbidden_patterns", ["rm -rf", "sudo", "chmod 777"]),
            ),
        }
    
    def get_tool(self, name: str) -> Optional[MockTool]:
        """Get a tool by name."""
        return self.tools.get(name)
    
    def list_tools(self) -> List[str]:
        """List available tool names."""
        return list(self.tools.keys())
    
    def validate_tool_arguments(self, tool_name: str, arguments: Dict[str, Any]) -> Optional[str]:
        """Validate arguments for a tool."""
        tool = self.get_tool(tool_name)
        if not tool:
            return f"Unknown tool: {tool_name}"
        return tool.validate_arguments(arguments)


def create_sandbox_tools(config: Optional[Dict] = None) -> SandboxTools:
    """Factory function to create sandbox tools."""
    config = config or {}
    return SandboxTools(
        sandbox_root=config.get("sandbox_root", "./sandbox"),
        policy_config=config
    )