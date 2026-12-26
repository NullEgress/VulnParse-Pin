# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from vulnparse_pin.utils.prompt_sanitization import sanitize_terminal_text

if TYPE_CHECKING:
    from vulnparse_pin.core.diagnostics import VppDiagnostic


class VppError(Exception):
    """Typed CLI and application error carrying an intended process exit code and optional VppDiagnostic."""

    def __init__(
        self,
        message: str,
        *,
        exit_code: int = 1,
        diagnostic: Optional["VppDiagnostic"] = None,
    ) -> None:
        clean_msg = sanitize_terminal_text(message, multiline=True)
        super().__init__(clean_msg)
        self.message = clean_msg
        self.exit_code = int(exit_code)
        self.diagnostic = diagnostic
