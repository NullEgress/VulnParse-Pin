# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Compatibility shim composing deferral and export dossier MCP handler mixins."""

from __future__ import annotations

from vulnparse_pin.mcp.handlers.defer_handlers import (
    McpDeferHandlersMixin,
    _assert_not_hardlinked_regular_path,
    _reject_hardlinked_regular_stat,
    _safe_mcp_target_basename,
)
from vulnparse_pin.mcp.handlers.export_handlers import McpExportHandlersMixin


class McpDeferExportHandlersMixin(McpDeferHandlersMixin, McpExportHandlersMixin):
    """Combined mixin implementing deferrals, protected-target guards, and dossier exports."""


__all__ = [
    "McpDeferExportHandlersMixin",
    "McpDeferHandlersMixin",
    "McpExportHandlersMixin",
    "_assert_not_hardlinked_regular_path",
    "_reject_hardlinked_regular_stat",
    "_safe_mcp_target_basename",
]
