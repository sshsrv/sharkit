__app_name__ = "sharkit"

__all__ = ["__app_name__", "__version__"]

# Resolved on first access by __getattr__: importlib.metadata costs ~90ms
# (importing it alone is ~70ms), and one-shot runs (run / completion / mcp)
# never display the version.
__version__: str


def __getattr__(name: str) -> str:
    if name == "__version__":
        try:
            from importlib.metadata import version

            value = version("sharkit")
        except Exception:
            value = "1.0.1"
        globals()["__version__"] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
