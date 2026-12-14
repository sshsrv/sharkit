from __future__ import annotations


class SharkitError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ConfigurationError(SharkitError):
    pass


class ToolError(SharkitError):
    pass


class ToolNotFoundError(ToolError):
    def __init__(self, name: str) -> None:
        super().__init__(f'Tool "{name}" was not found.')
        self.tool_name = name


class CommandError(SharkitError):
    pass


class CommandNotFoundError(CommandError):
    def __init__(self, name: str) -> None:
        super().__init__(f'Command "{name}" was not found.')
        self.command_name = name


class NetworkError(SharkitError):
    pass
