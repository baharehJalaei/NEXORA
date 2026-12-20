import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest.mock import patch

from src.nexora import cli


class LocalDatabaseSelection(unittest.TestCase):
    def run_cli(self, extra, env):
        argv = ["nexora", "--database", "--migrate", "--identity-admin", *extra]
        with patch.dict(os.environ, {"NEXORA_DB_PASSWORD": "fixture", **env}, clear=True), \
             patch("sys.argv", argv), patch.object(cli, "migrate") as migrate, \
             patch("src.nexora.app.create_app") as create, patch.object(cli.uvicorn, "run"), \
             redirect_stderr(StringIO()), redirect_stdout(StringIO()):
            self.assertEqual(cli.main(), 0)
            target = migrate.call_args.args[0]
            self.assertIs(create.call_args.args[0], target)
            return target.db_name

    def test_explicit_and_default(self):
        self.assertEqual(self.run_cli([], {}), "nexora_dev")
        self.assertEqual(self.run_cli([], {"NEXORA_DB_NAME": "nexora_db"}), "nexora_db")
        self.assertEqual(self.run_cli(["--db-name", "nexora_db"], {"NEXORA_DB_NAME": "nexora_dev"}), "nexora_db")

    def test_local_restrictions(self):
        for env in ({"NEXORA_DB_NAME": "postgres"}, {"NEXORA_DB_HOST": "remote.invalid"},
                    {"NEXORA_DB_USER": "postgres"}):
            with self.subTest(env=env), self.assertRaises(SystemExit) as exc:
                self.run_cli([], env)
            self.assertEqual(exc.exception.code, 2)
