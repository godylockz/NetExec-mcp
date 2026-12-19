#!/usr/bin/env python3
# -- coding: utf-8 --

"""Check PostgreSQL tool wiring and mode gates without contacting a target."""

# Imports
import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from netexec_mcp.config import DEFAULT_PROTOCOLS
from netexec_mcp.guardrails import FIXED_GATE_TIER, MissingCredential, check_credential
from netexec_mcp.modules import psql


class ToolRegistry:
    def __init__(self):
        self.tools = {}

    def tool(self):
        def register(func):
            self.tools[func.__name__] = func
            return func
        return register


def test_psql_tools_have_explicit_mode_gates_and_login_check():
    assert "psql" in DEFAULT_PROTOCOLS
    assert FIXED_GATE_TIER["psql_query"] == "full"
    assert FIXED_GATE_TIER["psql_put_file"] == "full"
    assert FIXED_GATE_TIER["psql_get_file"] == "loot"
    with pytest.raises(MissingCredential):
        check_credential("psql_query", "psql", [], ["-q", "SELECT 1"])
    check_credential("psql_query", "psql", [], ["-u", "fixture", "-q", "SELECT 1"])


def test_psql_query_passes_sql_as_one_argument_and_requests_offensive_gate():
    registry = ToolRegistry()
    psql.register(registry, lambda: "config")
    calls = []

    async def execute(config, protocol, targets, flags, **kwargs):
        calls.append((config, protocol, targets, flags, kwargs))
        return SimpleNamespace(to_dict=lambda: {"stdout": ""})

    query = "SELECT 1; SELECT 2"
    with patch.object(psql, "execute", execute):
        asyncio.run(registry.tools["psql_query"](["192.0.2.10"], query, username="fixture"))

    assert calls == [("config", "psql", ["192.0.2.10"],
                      ["-u", "fixture", "-p", "", "-q", query],
                      {"offensive": True, "dump": False})]


def test_psql_download_requests_loot_gate_and_reports_selected_path():
    registry = ToolRegistry()
    psql.register(registry, lambda: "config")
    calls = []

    async def execute(config, protocol, targets, flags, **kwargs):
        calls.append((protocol, flags, kwargs))
        return SimpleNamespace(to_dict=lambda: {"stdout": ""})

    with patch.object(psql, "execute", execute), \
         patch.object(psql, "download_target", return_value=("/tmp/fixture", True, None)), \
         patch.object(psql, "report_download", side_effect=lambda result, cfg, path, rel, before:
                      {**result, "saved_to": path}):
        result = asyncio.run(registry.tools["psql_get_file"](["192.0.2.10"], "/remote/fixture"))

    assert result["saved_to"] == "/tmp/fixture"
    assert calls == [("psql", ["--get-file", "/remote/fixture", "/tmp/fixture"],
                      {"offensive": True, "dump": True})]
