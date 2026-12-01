# Contributing to ForensicAgent

Thank you for your interest in contributing to ForensicAgent. This project sits at the intersection of agentic AI and digital forensics, and contributions from both communities are welcome.

## How to Contribute

### Reporting Issues

Open an issue on GitHub with:

- A clear title describing the problem or suggestion
- Steps to reproduce (for bugs)
- Expected versus actual behavior
- Your Python version and OS

### Adding a New Tool Integration

This is the most impactful contribution you can make. To add a new DFIR tool:

1. Create a backend in `forensicagent/integrations/your_tool.py`
   - Write an async function matching the tool's input schema
   - Return a dict with the tool's output
   - Handle errors gracefully (return error dicts, don't raise)
   - Add logging

2. Add the tool schema in `forensicagent/tools/schemas.py`
   - Write a clear description that helps the LLM know *when* to use the tool
   - Define the input schema with descriptive field names

3. Register it in `forensicagent/factory.py`
   - Assign the correct autonomy tier (GREEN for read-only, RED for containment)

4. Add tests in `tests/`

5. Document it in `docs/integrations.md`

### Code Style

- We use `ruff` for linting: `ruff check .`
- Type hints on all function signatures
- Docstrings on all public functions and classes
- Async functions for all tool backends (even if the underlying API is sync)

### Pull Requests

1. Fork the repo and create a branch from `main`
2. Make your changes with tests
3. Run the test suite: `pytest tests/ -v`
4. Run the linter: `ruff check .`
5. Open a PR with a clear description of what and why

## Architecture Decisions

If you're proposing a significant architectural change, please open an issue first to discuss it. The project follows these principles:

- **Evidence integrity over convenience:** Never modify source evidence. All analysis on copies.
- **Human-in-the-loop for containment:** Read-only operations can be automated; anything that changes state requires approval.
- **Auditability:** Every agent action is logged. Findings must trace back to evidence.
- **Modularity:** Tool backends are pluggable. The agent core doesn't know or care whether it's talking to CrowdStrike or Velociraptor.

## Code of Conduct

Be respectful, constructive, and professional. We're building security tools; take that responsibility seriously.
