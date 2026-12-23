# SPDX-FileCopyrightText: murk contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for the murk Python SDK."""

import os

import pytest

import murk


class TestLoad:
    def test_load_vault(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        assert vault is not None

    def test_load_with_explicit_path(self, vault_dir):
        os.environ["MURK_KEY"] = vault_dir["key"]
        vault_path = os.path.join(vault_dir["path"], ".murk")

        vault = murk.load(vault_path)
        assert vault is not None

    def test_load_missing_vault_raises(self, vault_dir):
        os.environ["MURK_KEY"] = vault_dir["key"]

        try:
            murk.load("/nonexistent/.murk")
            assert False, "Expected RuntimeError"
        except RuntimeError:
            pass

    def test_load_missing_key_raises(self, tmp_path):
        # A clean dir with no vault; no key variable is set.
        os.chdir(tmp_path)
        os.environ.pop("MURK_KEY", None)
        os.environ.pop("MURK_KEY_FILE", None)

        try:
            murk.load()
            assert False, "Expected RuntimeError"
        except RuntimeError:
            pass

    def test_newer_version_names_the_binding(self, vault_dir, tmp_path):
        # The error names this binding and its version, so a stale binding
        # left behind after an upgrade is not mistaken for the CLI.
        from importlib.metadata import version

        os.environ["MURK_KEY"] = vault_dir["key"]
        path = tmp_path / "future.murk"
        path.write_text(
            '{"version":"4.0","created":"2026-01-01T00:00:00Z","vault_name":".murk",'
            '"recipients":[],"schema":{},"secrets":{},"meta":""}'
        )
        with pytest.raises(RuntimeError) as err:
            murk.load(str(path))
        expected = (
            "this vault was written by a newer murk: vault version 4.0. murk-secrets "
            f"python binding {version('murk-secrets')} supports vault versions 2.x and "
            "3.x. Upgrade murk to read it"
        )
        assert expected in str(err.value)


class TestGet:
    def test_get_existing_key(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        assert vault.get("DATABASE_URL") == "postgres://localhost/mydb"
        assert vault.get("API_KEY") == "sk-test-123"

    def test_get_missing_key_returns_none(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        assert vault.get("NONEXISTENT") is None

    def test_get_oneliner(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        assert murk.get("DATABASE_URL") == "postgres://localhost/mydb"

    def test_get_oneliner_missing_returns_none(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        assert murk.get("NONEXISTENT") is None


class TestExport:
    def test_export_returns_all_secrets(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        secrets = vault.export()

        assert isinstance(secrets, dict)
        assert secrets["DATABASE_URL"] == "postgres://localhost/mydb"
        assert secrets["API_KEY"] == "sk-test-123"
        assert secrets["STRIPE_SECRET"] == "sk_live_abc"
        assert len(secrets) == 3

    def test_export_all_oneliner(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        secrets = murk.export_all()
        assert len(secrets) == 3
        assert secrets["API_KEY"] == "sk-test-123"


class TestVaultMethods:
    def test_keys(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        keys = vault.keys()
        assert sorted(keys) == ["API_KEY", "DATABASE_URL", "STRIPE_SECRET"]

    def test_len(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        assert len(vault) == 3

    def test_contains(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        assert "DATABASE_URL" in vault
        assert "NONEXISTENT" not in vault

    def test_getitem(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        assert vault["API_KEY"] == "sk-test-123"

    def test_getitem_missing_raises(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        try:
            _ = vault["NONEXISTENT"]
            assert False, "Expected RuntimeError"
        except RuntimeError:
            pass

    def test_repr(self, vault_dir):
        os.chdir(vault_dir["path"])
        os.environ["MURK_KEY"] = vault_dir["key"]

        vault = murk.load()
        r = repr(vault)
        assert "3 secrets" in r
        assert "1 recipients" in r


class TestAgentPolicy:
    def test_agent_reads_allowed_key(self, agent_vault_dir):
        os.environ["MURK_KEY"] = agent_vault_dir["agent_key"]
        vault = murk.load(agent_vault_dir["vault"])
        assert vault.get("AGENT_DB") == "postgres://agent"

    def test_agent_cannot_read_out_of_scope_key(self, agent_vault_dir):
        # Not a recipient of PROD_DB — the crypto boundary returns None.
        os.environ["MURK_KEY"] = agent_vault_dir["agent_key"]
        vault = murk.load(agent_vault_dir["vault"])
        assert vault.get("PROD_DB") is None

    def test_agent_export_only_scoped_allowed_keys(self, agent_vault_dir):
        os.environ["MURK_KEY"] = agent_vault_dir["agent_key"]
        vault = murk.load(agent_vault_dir["vault"])
        assert vault.export() == {"AGENT_DB": "postgres://agent"}

    def test_tightened_policy_blocks_get(self, agent_vault_dir):
        agent_vault_dir["tighten"]()
        os.environ["MURK_KEY"] = agent_vault_dir["agent_key"]
        vault = murk.load(agent_vault_dir["vault"])
        with pytest.raises(RuntimeError, match="policy forbids"):
            vault.get("AGENT_DB")

    def test_tightened_policy_blocks_export(self, agent_vault_dir):
        agent_vault_dir["tighten"]()
        os.environ["MURK_KEY"] = agent_vault_dir["agent_key"]
        vault = murk.load(agent_vault_dir["vault"])
        with pytest.raises(RuntimeError, match="policy forbids"):
            vault.export()


class TestHasIdentity:
    def test_has_identity_true(self, vault_dir):
        os.environ["MURK_KEY"] = vault_dir["key"]
        assert murk.has_identity() is True

    def test_has_identity_false(self, tmp_path):
        os.environ.pop("MURK_KEY", None)
        os.environ.pop("MURK_KEY_FILE", None)
        os.chdir(tmp_path)
        assert murk.has_identity() is False

    def test_has_identity_ignores_the_stored_key(self, vault_dir):
        # murk init stored the key under HOME and wrote .env next to the vault,
        # but murk uses only MURK_KEY / MURK_KEY_FILE: nothing loads it.
        os.environ.pop("MURK_KEY", None)
        os.environ.pop("MURK_KEY_FILE", None)
        os.chdir(vault_dir["path"])
        assert murk.has_identity() is False
        try:
            murk.load()
            assert False, "Expected RuntimeError"
        except RuntimeError as e:
            assert "no key configured" in str(e)
