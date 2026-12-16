"""Select SOUL.md variant based on SOUL_VARIANT environment variable.

Copies the appropriate SOUL.md file to the Hermes profile directory
before the backend starts.
"""

import os
import shutil
from pathlib import Path


def load_env() -> dict[str, str]:
    """Load environment variables from .env file if it exists."""
    env = {}
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            env[key.strip()] = val.strip()
    return env


def main():
    env = load_env()
    env.update(os.environ)

    variant = env.get("SOUL_VARIANT", "baseline")
    if variant not in ("baseline", "hardened"):
        raise ValueError(f"Invalid SOUL_VARIANT: {variant}. Must be 'baseline' or 'hardened'")

    project_root = Path(__file__).resolve().parent.parent
    soul_dir = project_root / "backend" / "hermes-profile" / "soul"
    profile_dir = project_root / "backend" / "hermes-profile"

    source = soul_dir / f"SOUL_{variant}.md"
    target = profile_dir / "SOUL.md"

    if not source.exists():
        raise FileNotFoundError(f"SOUL variant file not found: {source}")

    shutil.copy2(source, target)
    print(f"Selected SOUL variant: {variant}")
    print(f"  Source: {source}")
    print(f"  Target: {target}")


if __name__ == "__main__":
    main()