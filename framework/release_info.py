"""Release information embedded in the desktop applications."""

RELEASE_VERSION = "1.3"
PROJECT_AUTHOR = "Kishor Rankhamb"


def about_text(application: str) -> str:
    lines = [
        application,
        "MSOL Automation",
        f"Release version: v{RELEASE_VERSION}",
        f"project author: {PROJECT_AUTHOR}",
    ]
    lines.extend([
        "Copyright (c) 2026 EmrRepo",
        "Authorized device validation and security testing.",
    ])
    return "\n".join(lines)
