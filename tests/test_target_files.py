#!/usr/bin/env python3
# -- coding: utf-8 --
"""Check that NetExec receives only target files validated by the scope gate."""

# Imports
import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest

from netexec_mcp.config import Config
from netexec_mcp import executor
from netexec_mcp.guardrails import ScopeError, TargetFileError


def config():
    return Config(
        base_command=["nxc"], protocols=["smb"], scope=["192.0.2.0/24"],
        allow_offensive=False, dry_run=False, timeout=5, max_targets=16,
        audit_log=None, workspace=None,
    )


def test_execute_uses_a_validated_snapshot(tmp_path):
    source = tmp_path / "targets.txt"
    source.write_text("192.0.2.10\n", encoding="utf-8")

    async def run_async(argv, timeout, **kwargs):
        snapshot = Path(argv[2])
        assert snapshot != source
        assert snapshot.read_text(encoding="utf-8") == "192.0.2.10\n"
        source.write_text("203.0.113.10\n", encoding="utf-8")
        assert snapshot.read_text(encoding="utf-8") == "192.0.2.10\n"
        return executor.CommandResult(argv, 0, "", "")

    with patch.object(executor, "run_async", run_async):
        asyncio.run(executor.execute(config(), "smb", [str(source)]))


def test_changed_file_is_rejected_before_netexec_runs(tmp_path):
    source = tmp_path / "targets.txt"
    source.write_text("192.0.2.10\n", encoding="utf-8")

    def replace_during_copy(_source, destination):
        Path(destination).write_text("203.0.113.10\n", encoding="utf-8")

    with patch.object(executor.shutil, "copyfile", replace_during_copy), patch.object(
        executor, "run_async"
    ) as run_async, pytest.raises(ScopeError):
        asyncio.run(executor.execute(config(), "smb", [str(source)]))
    run_async.assert_not_called()


def test_nmap_file_rejects_xml_entities(tmp_path):
    source = tmp_path / "targets.xml"
    source.write_text(
        '<!DOCTYPE nmaprun [<!ENTITY host "192.0.2.10">]>\n'
        '<nmaprun>\n<host><address addr="&host;" addrtype="ipv4"/></host></nmaprun>\n',
        encoding="utf-8",
    )

    with pytest.raises(TargetFileError, match="could not be parsed as XML"):
        executor._target_file_entries(str(source), 16)
